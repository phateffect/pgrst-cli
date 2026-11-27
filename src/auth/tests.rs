use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Form, Query, State};
use axum::response::Redirect;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rand::rngs::OsRng;
use reqwest::StatusCode;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;

struct Signing {
    encoding: EncodingKey,
    jwks: JwkSet,
}

impl Signing {
    fn new() -> Self {
        let private = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public = RsaPublicKey::from(&private);
        let der = private.to_pkcs1_der().unwrap();
        let encoding = EncodingKey::from_rsa_der(der.as_bytes());
        let jwks = serde_json::from_value(json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "mock-key",
                "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())
            }]
        }))
        .unwrap();
        Self { encoding, jwks }
    }

    fn jwt(&self, claims: Value) -> String {
        jsonwebtoken::encode(
            &Header {
                alg: Algorithm::RS256,
                kid: Some("mock-key".into()),
                ..Header::default()
            },
            &claims,
            &self.encoding,
        )
        .unwrap()
    }
}

fn shared_signing() -> Arc<Signing> {
    static SIGNING: OnceLock<Arc<Signing>> = OnceLock::new();
    SIGNING.get_or_init(|| Arc::new(Signing::new())).clone()
}

#[derive(Clone)]
struct Grant {
    challenge: String,
    nonce: String,
    redirect_uri: String,
    resource: String,
}

pub(crate) struct MockState {
    pub(crate) issuer: String,
    signing: Arc<Signing>,
    grants: Mutex<HashMap<String, Grant>>,
    refresh_tokens: Mutex<HashMap<String, String>>,
    sequence: AtomicU64,
    pub(crate) access_ttl: AtomicU64,
    invalid_nonce: AtomicBool,
    pub(crate) authorizations: AtomicUsize,
    pub(crate) refreshes: AtomicUsize,
    pub(crate) revocations: AtomicUsize,
}

impl MockState {
    fn next(&self, kind: &str) -> String {
        format!("{kind}-{}", self.sequence.fetch_add(1, Ordering::SeqCst))
    }

    fn issue(&self, resource: &str, nonce: Option<&str>) -> Value {
        let database = resource.strip_prefix("urn:postgrest:resource:").unwrap();
        let now = unix_timestamp();
        let ttl = self.access_ttl.load(Ordering::SeqCst);
        let access_token = self.signing.jwt(json!({
            "iss": self.issuer,
            "sub": "alice",
            "aud": database,
            "role": format!("{database}_readonly"),
            "exp": now + ttl,
            "iat": now
        }));
        let id_token = nonce.map(|nonce| {
            let nonce = if self.invalid_nonce.load(Ordering::SeqCst) {
                "wrong-nonce"
            } else {
                nonce
            };
            self.signing.jwt(json!({
                "iss": self.issuer,
                "sub": "alice",
                "aud": "pgrst-cli",
                "nonce": nonce,
                "exp": now + 300,
                "iat": now
            }))
        });
        let refresh_token = self.next("refresh");
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(refresh_token.clone(), resource.to_string());
        json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "id_token": id_token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "refresh_expires_in": 1_200
        })
    }
}

pub(crate) struct MockOidc {
    pub(crate) state: Arc<MockState>,
    task: tokio::task::JoinHandle<()>,
}

impl MockOidc {
    pub(crate) async fn spawn() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(MockState {
            issuer: issuer.clone(),
            signing: shared_signing(),
            grants: Mutex::new(HashMap::new()),
            refresh_tokens: Mutex::new(HashMap::new()),
            sequence: AtomicU64::new(0),
            access_ttl: AtomicU64::new(600),
            invalid_nonce: AtomicBool::new(false),
            authorizations: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
            revocations: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize_endpoint))
            .route("/token", post(token_endpoint))
            .route("/revoke", post(revoke_endpoint))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { state, task }
    }
}

impl Drop for MockOidc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn discovery(State(state): State<Arc<MockState>>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
        "revocation_endpoint": format!("{}/revoke", state.issuer)
    }))
}

async fn jwks(State(state): State<Arc<MockState>>) -> Json<JwkSet> {
    Json(state.signing.jwks.clone())
}

async fn authorize_endpoint(
    State(state): State<Arc<MockState>>,
    Query(parameters): Query<HashMap<String, String>>,
) -> Result<Redirect, StatusCode> {
    state.authorizations.fetch_add(1, Ordering::SeqCst);
    let required = |name: &str| parameters.get(name).cloned().ok_or(StatusCode::BAD_REQUEST);
    let client_id = required("client_id")?;
    let response_type = required("response_type")?;
    let challenge = required("code_challenge")?;
    let method = required("code_challenge_method")?;
    let nonce = required("nonce")?;
    let redirect_uri = required("redirect_uri")?;
    let resource = required("resource")?;
    let state_value = required("state")?;
    if client_id != "pgrst-cli"
        || response_type != "code"
        || method != "S256"
        || !resource.starts_with("urn:postgrest:resource:")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let code = state.next("code");
    state.grants.lock().unwrap().insert(
        code.clone(),
        Grant {
            challenge,
            nonce,
            redirect_uri: redirect_uri.clone(),
            resource,
        },
    );
    let mut callback = Url::parse(&redirect_uri).map_err(|_| StatusCode::BAD_REQUEST)?;
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &state_value);
    Ok(Redirect::to(callback.as_str()))
}

async fn token_endpoint(
    State(state): State<Arc<MockState>>,
    Form(parameters): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    match parameters.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let code = parameters.get("code").cloned().unwrap_or_default();
            let Some(grant) = state.grants.lock().unwrap().remove(&code) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant"})),
                );
            };
            let verifier = parameters.get("code_verifier").cloned().unwrap_or_default();
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if challenge != grant.challenge
                || parameters.get("redirect_uri") != Some(&grant.redirect_uri)
                || parameters.get("resource") != Some(&grant.resource)
                || parameters.get("client_id").map(String::as_str) != Some("pgrst-cli")
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant"})),
                );
            }
            (
                StatusCode::OK,
                Json(state.issue(&grant.resource, Some(&grant.nonce))),
            )
        }
        Some("refresh_token") => {
            let refresh_token = parameters.get("refresh_token").cloned().unwrap_or_default();
            let resource = state.refresh_tokens.lock().unwrap().remove(&refresh_token);
            let Some(resource) = resource else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant"})),
                );
            };
            if parameters.get("resource") != Some(&resource) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_target"})),
                );
            }
            state.refreshes.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, Json(state.issue(&resource, None)))
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        ),
    }
}

async fn revoke_endpoint(
    State(state): State<Arc<MockState>>,
    Form(parameters): Form<HashMap<String, String>>,
) -> StatusCode {
    if let Some(token) = parameters.get("token") {
        state.refresh_tokens.lock().unwrap().remove(token);
    }
    state.revocations.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

fn test_config(issuer: &str) -> Config {
    Config::parse(&format!(
        r#"
[auth]
issuer = "{issuer}"
client_id = "pgrst-cli"
resource_prefix = "urn:postgrest:resource"

[servers.local]
url = "http://127.0.0.1:9"

[databases]
foo = "local"
bar = "local"
"#
    ))
    .unwrap()
}

async fn setup() -> (MockOidc, Config, ResolvedDatabase, TokenStore, TempDir) {
    let mock = MockOidc::spawn().await;
    let config = test_config(&mock.state.issuer);
    let resolved = config.resolve("foo").unwrap();
    let temp = TempDir::new().unwrap();
    let store = TokenStore::new(temp.path());
    (mock, config, resolved, store, temp)
}

pub(crate) fn browser_opener(url: Url) -> Result<(), AppError> {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response = client.get(url).send().await.unwrap();
        assert!(response.status().is_redirection());
        let callback = response.headers()[reqwest::header::LOCATION]
            .to_str()
            .unwrap()
            .to_string();
        let callback = client.get(callback).send().await.unwrap();
        assert_eq!(callback.status(), StatusCode::OK);
    });
    Ok(())
}

#[tokio::test]
async fn authorization_code_pkce_login_and_cache_reuse() {
    let (mock, config, resolved, store, _temp) = setup().await;
    let token = authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    validate_access_token(
        token.access_token(),
        config.auth.issuer_id(),
        "foo",
        &mock.state.signing.jwks,
    )
    .unwrap();
    assert_eq!(mock.state.authorizations.load(Ordering::SeqCst), 1);
    let cached = store.read(&cache_key(&config, &resolved)).unwrap().unwrap();
    assert_eq!(cached.access_token(), token.access_token());
    let reused = ensure_token(&config, &resolved, Interaction::NonInteractive, &store)
        .await
        .unwrap();
    assert_eq!(reused.access_token(), token.access_token());
    assert_eq!(mock.state.authorizations.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.refreshes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rejects_invalid_id_token_nonce() {
    let (mock, config, resolved, store, _temp) = setup().await;
    mock.state.invalid_nonce.store(true, Ordering::SeqCst);
    let result = authorize(&config, &resolved, &store, browser_opener).await;
    assert!(matches!(result, Err(AppError::Authentication(_))));
    assert!(
        store
            .read(&cache_key(&config, &resolved))
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn refreshes_near_expiry_and_rotates_refresh_token() {
    let (mock, config, resolved, store, _temp) = setup().await;
    mock.state.access_ttl.store(30, Ordering::SeqCst);
    let original = authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    assert!(original.needs_refresh());
    mock.state.access_ttl.store(600, Ordering::SeqCst);
    let refreshed = ensure_token(&config, &resolved, Interaction::NonInteractive, &store)
        .await
        .unwrap();
    assert_ne!(refreshed.access_token(), original.access_token());
    assert_ne!(refreshed.refresh_token(), original.refresh_token());
    assert_eq!(mock.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.authorizations.load(Ordering::SeqCst), 1);
    assert!(!refreshed.needs_refresh());
}

#[tokio::test]
async fn concurrent_refresh_preserves_rotation() {
    let (mock, config, resolved, store, _temp) = setup().await;
    mock.state.access_ttl.store(30, Ordering::SeqCst);
    authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    mock.state.access_ttl.store(600, Ordering::SeqCst);
    let config = Arc::new(config);
    let resolved = Arc::new(resolved);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let config = config.clone();
        let resolved = resolved.clone();
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            ensure_token(&config, &resolved, Interaction::NonInteractive, &store)
                .await
                .unwrap()
                .access_token()
                .to_string()
        }));
    }
    let mut tokens = Vec::new();
    for task in tasks {
        tokens.push(task.await.unwrap());
    }
    assert!(tokens.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(mock.state.refreshes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn non_interactive_refresh_failure_does_not_login() {
    let (mock, config, resolved, store, _temp) = setup().await;
    mock.state.access_ttl.store(30, Ordering::SeqCst);
    authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    mock.state.refresh_tokens.lock().unwrap().clear();
    let result = ensure_token(&config, &resolved, Interaction::NonInteractive, &store).await;
    assert_eq!(result.unwrap_err().exit_code(), 3);
    assert_eq!(mock.state.authorizations.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn non_interactive_without_cache_fails_immediately() {
    let (_mock, config, resolved, store, _temp) = setup().await;
    let result = ensure_token(&config, &resolved, Interaction::NonInteractive, &store).await;
    assert_eq!(result.unwrap_err().exit_code(), 3);
}

#[tokio::test]
async fn tokens_cannot_cross_resources() {
    let (mock, config, resolved, store, _temp) = setup().await;
    let token = authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    assert!(
        validate_access_token(
            token.access_token(),
            config.auth.issuer_id(),
            "bar",
            &mock.state.signing.jwks
        )
        .is_err()
    );
    let bar = config.resolve("bar").unwrap();
    assert!(store.read(&cache_key(&config, &bar)).unwrap().is_none());
}

#[test]
fn expiration_uses_jwt_and_endpoint_values_without_fixed_lifetime() {
    let config = test_config("https://issuer.example.com");
    let resolved = config.resolve("foo").unwrap();
    let response = TokenResponse {
        access_token: "access".into(),
        refresh_token: Some("refresh".into()),
        id_token: None,
        expires_in: Some(120),
        refresh_expires_in: Some(900),
        token_type: "Bearer".into(),
    };
    let token = cached_from_response(&config, &resolved, &response, None, 1_300, 1_000).unwrap();
    assert_eq!(token.expires_at, 1_120);
    assert_eq!(token.refresh_expires_at, Some(1_900));
    let response = TokenResponse {
        expires_in: Some(600),
        ..response
    };
    let token = cached_from_response(&config, &resolved, &response, None, 1_300, 1_000).unwrap();
    assert_eq!(token.expires_at, 1_300);
}

#[test]
fn validation_rejects_missing_audience_role_and_bad_signature() {
    let signing = shared_signing();
    let issuer = "https://issuer.example.com";
    let missing_audience =
        signing.jwt(json!({"iss": issuer, "exp": unix_timestamp() + 600, "role": "foo_readonly"}));
    assert!(validate_access_token(&missing_audience, issuer, "foo", &signing.jwks).is_err());
    let missing_role =
        signing.jwt(json!({"iss": issuer, "aud": "foo", "exp": unix_timestamp() + 600}));
    assert!(validate_access_token(&missing_role, issuer, "foo", &signing.jwks).is_err());
    let valid = signing.jwt(
        json!({"iss": issuer, "aud": "foo", "role": "foo_readonly", "exp": unix_timestamp() + 600}),
    );
    let other = Signing::new();
    assert!(validate_access_token(&valid, issuer, "foo", &other.jwks).is_err());
}
