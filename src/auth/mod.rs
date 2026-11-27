pub mod callback;
pub mod oidc;
pub mod store;
pub mod token;

use std::collections::HashSet;
use std::io::Write;

use url::Url;

use crate::cli::Interaction;
use crate::config::{Config, ResolvedDatabase};
use crate::error::AppError;

use callback::CallbackListener;
use oidc::{AuthorizationFlow, Metadata, OidcClient, TokenResponse};
use store::TokenStore;
use token::{CacheKey, CachedToken, unix_timestamp, validate_access_token, validate_id_token};

pub async fn login(
    config: &Config,
    database: &str,
    force: bool,
    interaction: Interaction,
    store: &TokenStore,
) -> Result<(), AppError> {
    let resolved = config.resolve(database)?;
    if force {
        if interaction == Interaction::NonInteractive {
            return Err(AppError::authentication(
                "forced login requires interactive mode",
            ));
        }
        authorize(config, &resolved, store, open_browser).await?;
    } else {
        ensure_token(config, &resolved, interaction, store).await?;
    }
    Ok(())
}

pub async fn access_token(
    config: &Config,
    resolved: &ResolvedDatabase,
    interaction: Interaction,
    store: &TokenStore,
) -> Result<String, AppError> {
    ensure_token(config, resolved, interaction, store)
        .await
        .map(|token| token.access_token().to_string())
}

pub async fn logout(
    config: &Config,
    database: Option<String>,
    all: bool,
    store: &TokenStore,
) -> Result<(), AppError> {
    let targets = if all {
        config
            .databases
            .keys()
            .map(|database| config.resolve(database))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let database =
            database.ok_or_else(|| AppError::invalid("logout requires a database or --all"))?;
        vec![config.resolve(&database)?]
    };
    let mut visited = HashSet::new();
    for resolved in targets {
        let key = cache_key(config, &resolved);
        if !visited.insert(key.id()) {
            continue;
        }
        let cached = store.read(&key)?;
        if let Some(token) = &cached
            && let Some(refresh_token) = token.refresh_token()
            && let Err(error) = revoke(config, refresh_token).await
        {
            eprintln!(
                "warning: could not revoke Refresh Token for '{}': {error}",
                resolved.database
            );
        }
        store.delete(&key)?;
    }
    Ok(())
}

pub async fn status(
    config: &Config,
    database: &str,
    store: &TokenStore,
    output: &mut impl Write,
) -> Result<(), AppError> {
    let resolved = config.resolve(database)?;
    let cached = store
        .read(&cache_key(config, &resolved))?
        .ok_or_else(|| AppError::authentication("not authenticated; run 'pgrst login'"))?;
    let client = OidcClient::new(&config.auth)?;
    let metadata = client.discover().await?;
    let jwks = client.jwks(&metadata).await?;
    let claims = validate_access_token(
        cached.access_token(),
        config.auth.issuer_id(),
        &resolved.audience,
        &jwks,
    )?;
    let status_output = format!(
        "Database: {}\nIssuer: {}\nAudience: {}\nSubject: {}\nRole: {}\nStatus: authenticated\nExpires in: {}\n",
        resolved.database,
        config.auth.issuer_id(),
        resolved.audience,
        claims.sub.as_deref().unwrap_or("unknown"),
        claims.role.as_deref().unwrap_or("unknown"),
        format_duration(cached.expires_in())
    );
    write_output(output, &status_output)
}

async fn ensure_token(
    config: &Config,
    resolved: &ResolvedDatabase,
    interaction: Interaction,
    store: &TokenStore,
) -> Result<CachedToken, AppError> {
    let key = cache_key(config, resolved);
    let cached = store.read(&key)?;
    if let Some(token) = cached {
        let client = OidcClient::new(&config.auth)?;
        let metadata = client.discover().await?;
        let jwks = client.jwks(&metadata).await?;
        if token_is_fresh(config, resolved, &token, &jwks) {
            return Ok(token);
        }
        if token.refresh_token().is_some() {
            let _lock = store.lock(&key).await?;
            let latest = store.read(&key)?.unwrap_or(token);
            if token_is_fresh(config, resolved, &latest, &jwks) {
                return Ok(latest);
            }
            if latest.refresh_token().is_some() {
                match refresh_and_save(config, resolved, &client, &metadata, &jwks, &latest, store)
                    .await
                {
                    Ok(token) => return Ok(token),
                    Err(error @ AppError::Network(_)) => return Err(error),
                    Err(AppError::Authentication(_)) if interaction == Interaction::Interactive => {
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    if interaction == Interaction::NonInteractive {
        return Err(AppError::authentication(
            "authentication is unavailable in non-interactive mode; run 'pgrst login' interactively",
        ));
    }
    authorize(config, resolved, store, open_browser).await
}

pub(crate) async fn authorize<F>(
    config: &Config,
    resolved: &ResolvedDatabase,
    store: &TokenStore,
    opener: F,
) -> Result<CachedToken, AppError>
where
    F: FnOnce(Url) -> Result<(), AppError>,
{
    let client = OidcClient::new(&config.auth)?;
    let metadata = client.discover().await?;
    let jwks = client.jwks(&metadata).await?;
    let listener = CallbackListener::bind().await?;
    let flow = AuthorizationFlow::new();
    let authorization_url = flow.authorization_url(
        &metadata,
        &config.auth.client_id,
        listener.redirect_uri(),
        &resolved.resource,
    );
    let redirect_uri = listener.redirect_uri().clone();
    opener(authorization_url)?;
    let code = listener.wait(&flow.state).await?;
    let response = client
        .exchange_code(
            &metadata,
            &code,
            flow.verifier(),
            &redirect_uri,
            &resolved.resource,
        )
        .await?;
    let id_token = response.id_token.as_deref().ok_or_else(|| {
        AppError::authentication("OIDC authorization response is missing the ID Token")
    })?;
    validate_id_token(
        id_token,
        config.auth.issuer_id(),
        &config.auth.client_id,
        &flow.nonce,
        &jwks,
    )?;
    let access_claims = validate_access_token(
        &response.access_token,
        config.auth.issuer_id(),
        &resolved.audience,
        &jwks,
    )?;
    let token = cached_from_response(
        config,
        resolved,
        &response,
        None,
        access_claims.exp,
        unix_timestamp(),
    )?;
    store.write(&cache_key(config, resolved), &token)?;
    Ok(token)
}

#[allow(clippy::too_many_arguments)]
async fn refresh_and_save(
    config: &Config,
    resolved: &ResolvedDatabase,
    client: &OidcClient,
    metadata: &Metadata,
    jwks: &jsonwebtoken::jwk::JwkSet,
    previous: &CachedToken,
    store: &TokenStore,
) -> Result<CachedToken, AppError> {
    let refresh_token = previous.refresh_token().ok_or_else(|| {
        AppError::authentication("no Refresh Token is available for automatic refresh")
    })?;
    let response = client
        .refresh(metadata, refresh_token, &resolved.resource)
        .await?;
    let access_claims = validate_access_token(
        &response.access_token,
        config.auth.issuer_id(),
        &resolved.audience,
        jwks,
    )?;
    let token = cached_from_response(
        config,
        resolved,
        &response,
        Some(previous),
        access_claims.exp,
        unix_timestamp(),
    )?;
    store.write(&cache_key(config, resolved), &token)?;
    Ok(token)
}

fn cached_from_response(
    config: &Config,
    resolved: &ResolvedDatabase,
    response: &TokenResponse,
    previous: Option<&CachedToken>,
    jwt_expires_at: u64,
    now: u64,
) -> Result<CachedToken, AppError> {
    let expires_at = match response.expires_in {
        Some(expires_in) => jwt_expires_at.min(now.saturating_add(expires_in)),
        None => jwt_expires_at,
    };
    let refresh_token = response
        .refresh_token
        .clone()
        .or_else(|| previous.and_then(|token| token.refresh_token().map(str::to_string)));
    let refresh_expires_at = match response.refresh_expires_in {
        Some(seconds) => Some(now.saturating_add(seconds)),
        None if response.refresh_token.is_some() => None,
        None => previous.and_then(|token| token.refresh_expires_at),
    };
    if refresh_expires_at.is_some_and(|expiration| expiration <= now) {
        return Err(AppError::authentication("Refresh Token is already expired"));
    }
    Ok(CachedToken::new(
        config.auth.issuer_id().to_string(),
        config.auth.client_id.clone(),
        resolved.resource.clone(),
        response.access_token.clone(),
        refresh_token,
        expires_at,
        refresh_expires_at,
    ))
}

fn token_is_fresh(
    config: &Config,
    resolved: &ResolvedDatabase,
    token: &CachedToken,
    jwks: &jsonwebtoken::jwk::JwkSet,
) -> bool {
    !token.needs_refresh() && validate_cached_access(config, resolved, token, jwks).is_ok()
}

fn validate_cached_access(
    config: &Config,
    resolved: &ResolvedDatabase,
    token: &CachedToken,
    jwks: &jsonwebtoken::jwk::JwkSet,
) -> Result<token::Claims, AppError> {
    validate_access_token(
        token.access_token(),
        config.auth.issuer_id(),
        &resolved.audience,
        jwks,
    )
}

async fn revoke(config: &Config, refresh_token: &str) -> Result<(), AppError> {
    let client = OidcClient::new(&config.auth)?;
    let metadata = client.discover().await?;
    client.revoke(&metadata, refresh_token).await
}

pub(crate) fn cache_key(config: &Config, resolved: &ResolvedDatabase) -> CacheKey {
    CacheKey::new(
        config.auth.issuer_id(),
        &config.auth.client_id,
        &resolved.resource,
    )
}

fn open_browser(url: Url) -> Result<(), AppError> {
    open::that(url.as_str())
        .map_err(|error| AppError::authentication(format!("cannot open browser: {error}")))
}

fn format_duration(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else {
        format!(
            "{}h {}m {}s",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        )
    }
}

fn write_output(writer: &mut impl Write, output: &str) -> Result<(), AppError> {
    writer.write_all(output.as_bytes()).or_else(|error| {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            Ok(())
        } else {
            Err(AppError::internal(format!("cannot write output: {error}")))
        }
    })
}

#[cfg(test)]
pub(crate) mod tests;
