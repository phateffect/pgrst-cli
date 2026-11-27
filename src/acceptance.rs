use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::Ordering;

use crate::auth::store::TokenStore;
use crate::auth::tests::{MockOidc, browser_opener};
use crate::auth::{authorize, cache_key};
use crate::config::Config;
use crate::error::AppError;
use crate::run_from_with_store;
use crate::transport::tests::{ERROR_BODY, MockHttp, MockSocks};

async fn command(
    store: &TokenStore,
    config: &Path,
    arguments: &[&str],
) -> (Result<(), AppError>, String) {
    let mut args = vec![
        OsString::from("pgrst"),
        OsString::from("--config"),
        config.as_os_str().to_owned(),
    ];
    args.extend(arguments.iter().map(OsString::from));
    let mut output = Vec::new();
    let result = run_from_with_store(args, None, store, &mut output).await;
    (result, String::from_utf8(output).unwrap())
}

#[tokio::test]
async fn complete_local_cli_acceptance() {
    let oidc = MockOidc::spawn().await;
    let http = MockHttp::spawn().await;
    let socks = MockSocks::spawn(http.address).await;
    let temp = tempfile::TempDir::new().unwrap();
    let config_path = temp.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[auth]
issuer = "{}"
client_id = "pgrst-cli"
resource_prefix = "urn:postgrest:resource"

[servers.proxied]
url = "http://service.test:{}"
proxy = "{}"

[servers.direct]
url = "http://{}"

[databases]
foo = "proxied"
bar = "direct"
"#,
            oidc.state.issuer,
            http.address.port(),
            socks.url(),
            http.address
        ),
    )
    .unwrap();
    let config = Config::load(&config_path).unwrap();
    let resolved = config.resolve("foo").unwrap();
    let store = TokenStore::new(temp.path().join("home/.config/pgrst"));

    oidc.state.access_ttl.store(30, Ordering::SeqCst);
    let initial = authorize(&config, &resolved, &store, browser_opener)
        .await
        .unwrap();
    assert!(initial.needs_refresh());
    oidc.state.access_ttl.store(600, Ordering::SeqCst);

    let (result, output) = command(&store, &config_path, &["databases"]).await;
    result.unwrap();
    assert!(output.starts_with("DATABASE  SERVER  URL\n"));
    assert!(output.contains("foo"));
    assert!(output.contains(&format!("http://service.test:{}/foo", http.address.port())));
    assert_eq!(http.request_count(), 0);

    let (result, output) = command(&store, &config_path, &["databases", "--json"]).await;
    result.unwrap();
    let databases: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(databases.as_array().unwrap().len(), 2);

    let (result, output) =
        command(&store, &config_path, &["--non-interactive", "login", "foo"]).await;
    result.unwrap();
    assert!(output.is_empty());
    assert_eq!(oidc.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(oidc.state.authorizations.load(Ordering::SeqCst), 1);
    let cached = store.read(&cache_key(&config, &resolved)).unwrap().unwrap();
    assert_ne!(cached.access_token(), initial.access_token());
    assert!(!cached.needs_refresh());

    let (result, output) = command(
        &store,
        &config_path,
        &["--non-interactive", "foo", "GET", "/sellers?limit=10"],
    )
    .await;
    result.unwrap();
    assert_eq!(output, "{\"ok\":true,\"path\":\"/foo/sellers\"}");

    let (result, output) = command(
        &store,
        &config_path,
        &[
            "--non-interactive",
            "foo",
            "POST",
            "/rpc/refresh",
            "-d",
            "{\"seller_id\":123}",
        ],
    )
    .await;
    result.unwrap();
    assert_eq!(output, "{\"ok\":true,\"path\":\"/foo/rpc/refresh\"}");

    let (result, output) = command(&store, &config_path, &["auth", "status", "foo"]).await;
    result.unwrap();
    assert!(output.contains("Database: foo\n"));
    assert!(output.contains("Audience: foo\n"));
    assert!(output.contains("Subject: alice\n"));
    assert!(output.contains("Role: foo_readonly\n"));
    assert!(output.contains("Status: authenticated\n"));
    assert!(!output.contains(cached.access_token()));
    assert!(!output.contains(cached.refresh_token().unwrap()));

    let (result, output) = command(
        &store,
        &config_path,
        &["--non-interactive", "foo", "GET", "/error"],
    )
    .await;
    assert_eq!(result.unwrap_err().exit_code(), 5);
    assert_eq!(output, ERROR_BODY);

    let requests_before_invalid = http.request_count();
    let (result, _) = command(
        &store,
        &config_path,
        &[
            "--non-interactive",
            "foo",
            "GET",
            "/sellers",
            "-H",
            "Authorization: Bearer attacker-controlled",
        ],
    )
    .await;
    assert_eq!(result.unwrap_err().exit_code(), 2);
    assert_eq!(http.request_count(), requests_before_invalid);

    let seen = http.seen();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].query.as_deref(), Some("limit=10"));
    let expected_authorization = format!("Bearer {}", cached.access_token());
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(expected_authorization.as_str())
    );
    assert_eq!(seen[1].body, b"{\"seller_id\":123}");
    assert_eq!(seen[1].content_type.as_deref(), Some("application/json"));
    let targets = socks.targets();
    assert_eq!(targets.len(), 3);
    assert!(targets.iter().all(|target| target.host == "service.test"));

    let (result, output) = command(&store, &config_path, &["logout", "--all"]).await;
    result.unwrap();
    assert!(output.is_empty());
    assert_eq!(oidc.state.revocations.load(Ordering::SeqCst), 1);
    assert!(
        store
            .read(&cache_key(&config, &resolved))
            .unwrap()
            .is_none()
    );

    let requests_before_failure = http.request_count();
    let (result, _) = command(
        &store,
        &config_path,
        &["--non-interactive", "foo", "GET", "/sellers"],
    )
    .await;
    assert_eq!(result.unwrap_err().exit_code(), 3);
    assert_eq!(http.request_count(), requests_before_failure);
}
