use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::JwkSet;
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::AuthConfig;
use crate::error::AppError;

#[derive(Clone, Debug, Deserialize)]
pub struct Metadata {
    pub issuer: Url,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub jwks_uri: Url,
    pub revocation_endpoint: Option<Url>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: Option<u64>,
    pub refresh_expires_in: Option<u64>,
    #[serde(rename = "token_type")]
    pub token_type: String,
}

pub struct AuthorizationFlow {
    pub state: String,
    pub nonce: String,
    verifier: String,
    challenge: String,
}

impl AuthorizationFlow {
    pub fn new() -> Self {
        let state = random_value();
        let nonce = random_value();
        let verifier = random_value();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Self {
            state,
            nonce,
            verifier,
            challenge,
        }
    }

    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    pub fn authorization_url(
        &self,
        metadata: &Metadata,
        client_id: &str,
        redirect_uri: &Url,
        resource: &str,
    ) -> Url {
        let mut url = metadata.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri.as_str())
            .append_pair("scope", "openid offline_access")
            .append_pair("state", &self.state)
            .append_pair("nonce", &self.nonce)
            .append_pair("code_challenge", &self.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", resource);
        url
    }
}

impl Default for AuthorizationFlow {
    fn default() -> Self {
        Self::new()
    }
}

pub struct OidcClient {
    http: reqwest::Client,
    issuer: Url,
    client_id: String,
}

impl OidcClient {
    pub fn new(config: &AuthConfig) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| AppError::internal(format!("cannot build OIDC client: {error}")))?;
        Ok(Self {
            http,
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
        })
    }

    pub async fn discover(&self) -> Result<Metadata, AppError> {
        let url = Url::parse(&format!(
            "{}/.well-known/openid-configuration",
            self.issuer.as_str().trim_end_matches('/')
        ))
        .map_err(|error| AppError::invalid(format!("invalid OIDC discovery URL: {error}")))?;
        let metadata: Metadata = self.get_json(url).await?;
        metadata.validate(&self.issuer)?;
        Ok(metadata)
    }

    pub async fn jwks(&self, metadata: &Metadata) -> Result<JwkSet, AppError> {
        self.get_json(metadata.jwks_uri.clone()).await
    }

    pub async fn exchange_code(
        &self,
        metadata: &Metadata,
        code: &str,
        verifier: &str,
        redirect_uri: &Url,
        resource: &str,
    ) -> Result<TokenResponse, AppError> {
        self.token_request(
            metadata,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("redirect_uri", redirect_uri.as_str()),
                ("client_id", &self.client_id),
                ("resource", resource),
            ],
        )
        .await
    }

    pub async fn refresh(
        &self,
        metadata: &Metadata,
        refresh_token: &str,
        resource: &str,
    ) -> Result<TokenResponse, AppError> {
        self.token_request(
            metadata,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", &self.client_id),
                ("resource", resource),
            ],
        )
        .await
    }

    pub async fn revoke(&self, metadata: &Metadata, refresh_token: &str) -> Result<(), AppError> {
        let Some(endpoint) = &metadata.revocation_endpoint else {
            return Ok(());
        };
        let response = self
            .http
            .post(endpoint.clone())
            .form(&[
                ("token", refresh_token),
                ("token_type_hint", "refresh_token"),
                ("client_id", &self.client_id),
            ])
            .send()
            .await
            .map_err(|error| AppError::network(format!("token revocation failed: {error}")))?;
        if !response.status().is_success() {
            return Err(AppError::authentication(format!(
                "token revocation returned HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }

    async fn token_request(
        &self,
        metadata: &Metadata,
        parameters: &[(&str, &str)],
    ) -> Result<TokenResponse, AppError> {
        let response = self
            .http
            .post(metadata.token_endpoint.clone())
            .form(parameters)
            .send()
            .await
            .map_err(|error| AppError::network(format!("OIDC token request failed: {error}")))?;
        if !response.status().is_success() {
            return Err(AppError::authentication(format!(
                "OIDC token endpoint returned HTTP {}",
                response.status()
            )));
        }
        let token = response.json::<TokenResponse>().await.map_err(|error| {
            AppError::authentication(format!("invalid OIDC token response: {error}"))
        })?;
        if token.access_token.is_empty() || !token.token_type.eq_ignore_ascii_case("bearer") {
            return Err(AppError::authentication(
                "OIDC response must contain a Bearer Access Token",
            ));
        }
        Ok(token)
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: Url) -> Result<T, AppError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| AppError::network(format!("OIDC request failed: {error}")))?;
        if !response.status().is_success() {
            return Err(AppError::authentication(format!(
                "OIDC metadata endpoint returned HTTP {}",
                response.status()
            )));
        }
        response
            .json::<T>()
            .await
            .map_err(|error| AppError::authentication(format!("invalid OIDC response: {error}")))
    }
}

impl Metadata {
    fn validate(&self, configured_issuer: &Url) -> Result<(), AppError> {
        if &self.issuer != configured_issuer {
            return Err(AppError::authentication("OIDC discovery issuer mismatch"));
        }
        for (name, url) in [
            ("authorization endpoint", &self.authorization_endpoint),
            ("token endpoint", &self.token_endpoint),
            ("JWKS URI", &self.jwks_uri),
        ] {
            validate_endpoint(name, url)?;
        }
        if let Some(endpoint) = &self.revocation_endpoint {
            validate_endpoint("revocation endpoint", endpoint)?;
        }
        Ok(())
    }
}

fn validate_endpoint(name: &str, url: &Url) -> Result<(), AppError> {
    if url.scheme() != "https" && !(cfg!(test) && url.scheme() == "http") {
        return Err(AppError::authentication(format!(
            "OIDC {name} must use HTTPS"
        )));
    }
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::authentication(format!(
            "OIDC {name} cannot contain a fragment or userinfo"
        )));
    }
    Ok(())
}

fn random_value() -> String {
    let mut bytes = [0_u8; 48];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_url_contains_pkce_and_resource() {
        let issuer = Url::parse("https://issuer.example.com").unwrap();
        let metadata = Metadata {
            issuer: issuer.clone(),
            authorization_endpoint: Url::parse("https://issuer.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://issuer.example.com/token").unwrap(),
            jwks_uri: Url::parse("https://issuer.example.com/jwks").unwrap(),
            revocation_endpoint: None,
        };
        let flow = AuthorizationFlow::new();
        let redirect = Url::parse("http://127.0.0.1:12345/callback").unwrap();
        let url = flow.authorization_url(
            &metadata,
            "pgrst-cli",
            &redirect,
            "urn:postgrest:resource:foo",
        );
        let pairs = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(pairs.get("response_type").unwrap(), "code");
        assert_eq!(pairs.get("code_challenge_method").unwrap(), "S256");
        assert_eq!(pairs.get("resource").unwrap(), "urn:postgrest:resource:foo");
        assert_eq!(pairs.get("state").unwrap(), &flow.state.as_str());
        assert_eq!(pairs.get("nonce").unwrap(), &flow.nonce.as_str());
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier().as_bytes()));
        assert_eq!(pairs.get("code_challenge").unwrap(), &expected.as_str());
    }

    #[test]
    fn flows_use_unique_high_entropy_values() {
        let first = AuthorizationFlow::new();
        let second = AuthorizationFlow::new();
        assert_ne!(first.state, second.state);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.verifier(), second.verifier());
        assert!(first.verifier().len() >= 43);
    }

    #[test]
    fn discovery_rejects_issuer_mismatch_and_unsafe_endpoints() {
        let issuer = Url::parse("https://issuer.example.com").unwrap();
        let metadata = Metadata {
            issuer: issuer.clone(),
            authorization_endpoint: Url::parse("https://issuer.example.com/authorize").unwrap(),
            token_endpoint: Url::parse("https://issuer.example.com/token").unwrap(),
            jwks_uri: Url::parse("https://issuer.example.com/jwks").unwrap(),
            revocation_endpoint: None,
        };
        metadata.validate(&issuer).unwrap();
        let wrong_issuer = Metadata {
            issuer: Url::parse("https://other.example.com").unwrap(),
            ..metadata.clone()
        };
        assert!(wrong_issuer.validate(&issuer).is_err());
        let unsafe_endpoint = Metadata {
            token_endpoint: Url::parse("https://user@issuer.example.com/token").unwrap(),
            ..metadata
        };
        assert!(unsafe_endpoint.validate(&issuer).is_err());
    }
}
