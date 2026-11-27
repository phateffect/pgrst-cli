use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AppError;

pub const REFRESH_WINDOW_SECONDS: u64 = 60;

#[derive(Clone, Eq, PartialEq)]
pub struct CacheKey {
    pub issuer: String,
    pub client_id: String,
    pub resource: String,
}

impl CacheKey {
    pub fn new(issuer: &str, client_id: &str, resource: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            resource: resource.to_string(),
        }
    }

    pub fn id(&self) -> String {
        let mut hasher = Sha256::new();
        for part in [&self.issuer, &self.client_id, &self.resource] {
            hasher.update(part.len().to_le_bytes());
            hasher.update(part.as_bytes());
        }
        format!("{:x}", hasher.finalize())
    }
}

impl fmt::Debug for CacheKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CacheKey")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("resource", &self.resource)
            .finish()
    }
}

#[derive(Clone)]
pub struct CachedToken {
    pub issuer: String,
    pub client_id: String,
    pub resource: String,
    access_token: SecretString,
    refresh_token: Option<SecretString>,
    pub expires_at: u64,
    pub refresh_expires_at: Option<u64>,
}

impl CachedToken {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: String,
        client_id: String,
        resource: String,
        access_token: String,
        refresh_token: Option<String>,
        expires_at: u64,
        refresh_expires_at: Option<u64>,
    ) -> Self {
        Self {
            issuer,
            client_id,
            resource,
            access_token: SecretString::new(access_token),
            refresh_token: refresh_token.map(SecretString::new),
            expires_at,
            refresh_expires_at,
        }
    }

    pub fn access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token
            .as_ref()
            .map(|token| token.expose_secret().as_str())
    }

    pub fn cache_key(&self) -> CacheKey {
        CacheKey::new(&self.issuer, &self.client_id, &self.resource)
    }

    pub fn needs_refresh_at(&self, now: u64) -> bool {
        self.expires_at <= now.saturating_add(REFRESH_WINDOW_SECONDS)
    }

    pub fn needs_refresh(&self) -> bool {
        self.needs_refresh_at(unix_timestamp())
    }

    pub fn expires_in(&self) -> u64 {
        self.expires_at.saturating_sub(unix_timestamp())
    }

    pub(crate) fn to_stored(&self) -> StoredToken {
        StoredToken {
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            resource: self.resource.clone(),
            access_token: self.access_token.expose_secret().to_string(),
            refresh_token: self
                .refresh_token
                .as_ref()
                .map(|token| token.expose_secret().to_string()),
            expires_at: self.expires_at,
            refresh_expires_at: self.refresh_expires_at,
        }
    }

    pub(crate) fn from_stored(stored: StoredToken) -> Self {
        Self::new(
            stored.issuer,
            stored.client_id,
            stored.resource,
            stored.access_token,
            stored.refresh_token,
            stored.expires_at,
            stored.refresh_expires_at,
        )
    }
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CachedToken")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("resource", &self.resource)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredToken {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) resource: String,
    access_token: String,
    refresh_token: Option<String>,
    expires_at: u64,
    refresh_expires_at: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Claims {
    pub exp: u64,
    pub iss: String,
    pub aud: Audience,
    pub sub: Option<String>,
    pub role: Option<String>,
    pub nonce: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(audience) => audience == expected,
            Self::Many(audiences) => audiences.iter().any(|audience| audience == expected),
        }
    }
}

pub fn validate_id_token(
    token: &str,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    jwks: &JwkSet,
) -> Result<Claims, AppError> {
    let claims = validate_jwt(token, issuer, client_id, jwks, "ID Token")?;
    if claims.nonce.as_deref() != Some(nonce) {
        return Err(AppError::authentication("ID Token nonce mismatch"));
    }
    if claims.sub.as_deref().is_none_or(str::is_empty) {
        return Err(AppError::authentication("ID Token is missing subject"));
    }
    Ok(claims)
}

pub fn validate_access_token(
    token: &str,
    issuer: &str,
    audience: &str,
    jwks: &JwkSet,
) -> Result<Claims, AppError> {
    let claims = validate_jwt(token, issuer, audience, jwks, "Access Token")?;
    if claims.role.as_deref().is_none_or(str::is_empty) {
        return Err(AppError::authentication(
            "Access Token is missing the role claim",
        ));
    }
    Ok(claims)
}

fn validate_jwt(
    token: &str,
    issuer: &str,
    audience: &str,
    jwks: &JwkSet,
    kind: &str,
) -> Result<Claims, AppError> {
    let header = decode_header(token)
        .map_err(|error| AppError::authentication(format!("invalid {kind} header: {error}")))?;
    if !matches!(
        header.alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    ) {
        return Err(AppError::authentication(format!(
            "{kind} uses a disallowed signing algorithm"
        )));
    }
    let kid = header
        .kid
        .ok_or_else(|| AppError::authentication(format!("{kind} header is missing the key ID")))?;
    let jwk = jwks.find(&kid).ok_or_else(|| {
        AppError::authentication(format!("no JWKS key matches the {kind} key ID"))
    })?;
    let key = DecodingKey::from_jwk(jwk).map_err(|error| {
        AppError::authentication(format!("cannot construct JWKS verification key: {error}"))
    })?;
    let mut validation = Validation::new(header.alg);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    validation.validate_nbf = true;
    validation.leeway = 5;
    validation.algorithms = vec![header.alg];
    let claims = decode::<Claims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|error| AppError::authentication(format!("{kind} validation failed: {error}")))?;
    if !claims.aud.contains(audience) {
        return Err(AppError::authentication(format!(
            "{kind} audience mismatch"
        )));
    }
    Ok(claims)
}

pub fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_uses_all_boundaries() {
        let key = CacheKey::new("https://issuer", "client", "resource");
        assert_ne!(
            key.id(),
            CacheKey::new("https://issuer", "client", "other").id()
        );
        assert_ne!(
            key.id(),
            CacheKey::new("https://issuer", "other", "resource").id()
        );
        assert_ne!(
            key.id(),
            CacheKey::new("https://other", "client", "resource").id()
        );
        assert_ne!(
            CacheKey::new("ab", "c", "d").id(),
            CacheKey::new("a", "bc", "d").id()
        );
    }

    #[test]
    fn refresh_window_uses_issuer_expiration() {
        let token = CachedToken::new(
            "https://issuer".into(),
            "client".into(),
            "resource".into(),
            "access-secret".into(),
            Some("refresh-secret".into()),
            1_000,
            Some(2_000),
        );
        assert!(!token.needs_refresh_at(939));
        assert!(token.needs_refresh_at(940));
        assert!(token.needs_refresh_at(1_001));
        assert_eq!(token.expires_at, 1_000);
        assert_eq!(token.refresh_expires_at, Some(2_000));
    }

    #[test]
    fn debug_output_redacts_tokens() {
        let token = CachedToken::new(
            "https://issuer".into(),
            "client".into(),
            "resource".into(),
            "access-secret".into(),
            Some("refresh-secret".into()),
            1_000,
            None,
        );
        let output = format!("{token:?}");
        assert!(!output.contains("access-secret"));
        assert!(!output.contains("refresh-secret"));
        assert!(output.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_unsigned_or_symmetric_tokens() {
        let jwks = JwkSet { keys: vec![] };
        assert!(validate_access_token("not-a-jwt", "https://issuer", "foo", &jwks).is_err());
    }
}
