use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use percent_encoding::percent_decode_str;
use serde::Deserialize;
use url::Url;

use crate::error::AppError;

pub const RESERVED_COMMANDS: [&str; 5] = ["login", "logout", "databases", "auth", "help"];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub auth: AuthConfig,
    pub servers: BTreeMap<String, ServerConfig>,
    pub databases: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub issuer: Url,
    pub client_id: String,
    pub resource_prefix: String,
}

impl AuthConfig {
    pub fn issuer_id(&self) -> &str {
        if self.issuer.path() == "/" {
            self.issuer
                .as_str()
                .strip_suffix('/')
                .unwrap_or(self.issuer.as_str())
        } else {
            self.issuer.as_str()
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub url: Url,
    pub proxy: Option<Url>,
}

#[derive(Clone, Debug)]
pub struct ResolvedDatabase {
    pub database: String,
    pub server: String,
    pub base_url: Url,
    pub proxy: Option<Url>,
    pub resource: String,
    pub audience: String,
}

impl ResolvedDatabase {
    pub fn database_url(&self) -> Url {
        Url::parse(&format!(
            "{}/{}",
            self.base_url.as_str().trim_end_matches('/'),
            self.database
        ))
        .expect("validated database URL")
    }

    pub fn request_url(&self, request_path: &str) -> Result<Url, AppError> {
        validate_request_path(request_path)?;
        let target = format!(
            "{}/{}{}",
            self.base_url.as_str().trim_end_matches('/'),
            self.database,
            request_path
        );
        let url = Url::parse(&target)
            .map_err(|error| AppError::invalid(format!("invalid request path: {error}")))?;
        let expected_prefix = format!("/{}/", self.database);
        if url.origin() != self.base_url.origin() || !url.path().starts_with(&expected_prefix) {
            return Err(AppError::invalid(
                "request path escapes the database prefix or changes the origin",
            ));
        }
        Ok(url)
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, AppError> {
        let source = std::fs::read_to_string(path).map_err(|error| {
            AppError::invalid(format!("cannot read config {}: {error}", path.display()))
        })?;
        Self::parse(&source)
    }

    pub fn parse(source: &str) -> Result<Self, AppError> {
        let config: Self = toml::from_str(source)
            .map_err(|error| AppError::invalid(format!("invalid configuration: {error}")))?;
        config.validate()?;
        Ok(config)
    }

    pub fn resolve(&self, database: &str) -> Result<ResolvedDatabase, AppError> {
        let server = self
            .databases
            .get(database)
            .ok_or_else(|| AppError::invalid(format!("database '{database}' is not configured")))?;
        let server_config = self.servers.get(server).ok_or_else(|| {
            AppError::invalid(format!(
                "server '{server}' for database '{database}' is missing"
            ))
        })?;
        Ok(ResolvedDatabase {
            database: database.to_string(),
            server: server.clone(),
            base_url: server_config.url.clone(),
            proxy: server_config.proxy.clone(),
            resource: format!("{}:{database}", self.auth.resource_prefix),
            audience: database.to_string(),
        })
    }

    pub fn emit_warnings(&self) {
        for (name, server) in &self.servers {
            if server.url.scheme() == "http" {
                eprintln!(
                    "warning: server '{name}' uses HTTP; Bearer Tokens will be transmitted without TLS"
                );
            }
        }
    }

    fn validate(&self) -> Result<(), AppError> {
        if self.auth.issuer.scheme() != "https"
            && !(cfg!(test) && self.auth.issuer.scheme() == "http")
        {
            return Err(AppError::invalid("auth.issuer must be an HTTPS URL"));
        }
        if self.auth.issuer.query().is_some()
            || self.auth.issuer.fragment().is_some()
            || !self.auth.issuer.username().is_empty()
            || self.auth.issuer.password().is_some()
        {
            return Err(AppError::invalid(
                "auth.issuer cannot contain query, fragment, or userinfo",
            ));
        }
        if self.auth.client_id.trim().is_empty() {
            return Err(AppError::invalid("auth.client_id cannot be empty"));
        }
        validate_resource_prefix(&self.auth.resource_prefix)?;

        for (name, server) in &self.servers {
            validate_server(name, server)?;
        }
        for (database, server) in &self.databases {
            validate_database_name(database)?;
            if !self.servers.contains_key(server) {
                return Err(AppError::invalid(format!(
                    "database '{database}' references unknown server '{server}'"
                )));
            }
        }
        Ok(())
    }
}

pub fn config_path(
    cli_path: Option<&Path>,
    env_path: Option<OsString>,
) -> Result<PathBuf, AppError> {
    if let Some(path) = cli_path {
        if path.as_os_str().is_empty() {
            return Err(AppError::invalid("--config cannot be empty"));
        }
        return Ok(path.to_path_buf());
    }
    if let Some(path) = env_path {
        if path.is_empty() {
            return Err(AppError::invalid("PGRST_CONFIG cannot be empty"));
        }
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = std::env::var_os("XDG_CONFIG_HOME")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path).join("pgrst/config.toml"));
    }
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::invalid("HOME is not set; cannot locate config"))?;
    Ok(PathBuf::from(home).join(".config/pgrst/config.toml"))
}

fn validate_resource_prefix(prefix: &str) -> Result<(), AppError> {
    let url = Url::parse(prefix)
        .map_err(|error| AppError::invalid(format!("invalid auth.resource_prefix: {error}")))?;
    if url.scheme() != "urn"
        || url.path().is_empty()
        || url.path().ends_with(':')
        || url.query().is_some()
        || url.fragment().is_some()
        || prefix.chars().any(char::is_whitespace)
    {
        return Err(AppError::invalid(
            "auth.resource_prefix must be a URN without a trailing colon, whitespace, query, or fragment",
        ));
    }
    Ok(())
}

fn validate_database_name(database: &str) -> Result<(), AppError> {
    let mut bytes = database.bytes();
    let valid_first = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
    if !valid_first
        || !bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
        || RESERVED_COMMANDS.contains(&database)
    {
        return Err(AppError::invalid(format!(
            "invalid database name '{database}': expected [a-z][a-z0-9_-]* and not a reserved command"
        )));
    }
    Ok(())
}

fn validate_server(name: &str, server: &ServerConfig) -> Result<(), AppError> {
    let url = &server.url;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AppError::invalid(format!(
            "server '{name}' URL must use HTTP or HTTPS"
        )));
    }
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(AppError::invalid(format!(
            "server '{name}' URL must have a root path and no query, fragment, or userinfo"
        )));
    }
    if let Some(proxy) = &server.proxy {
        if !matches!(proxy.scheme(), "socks5" | "socks5h") {
            return Err(AppError::invalid(format!(
                "server '{name}' proxy must use socks5 or socks5h"
            )));
        }
        if proxy.query().is_some() || proxy.fragment().is_some() || proxy.host_str().is_none() {
            return Err(AppError::invalid(format!(
                "server '{name}' proxy must have a host and no query or fragment"
            )));
        }
    }
    Ok(())
}

fn validate_request_path(path: &str) -> Result<(), AppError> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(AppError::invalid(
            "request path must start with exactly one '/' and cannot be an external URL",
        ));
    }
    if path.contains('#') || path.chars().any(char::is_control) {
        return Err(AppError::invalid(
            "request path cannot contain fragments or control characters",
        ));
    }
    let raw_path = path.split_once('?').map_or(path, |(path, _)| path);
    if raw_path.contains('\\') {
        return Err(AppError::invalid("request path cannot contain backslashes"));
    }
    for segment in raw_path.split('/') {
        validate_path_segment(segment)?;
    }
    Ok(())
}

fn validate_path_segment(segment: &str) -> Result<(), AppError> {
    let mut current = segment.to_string();
    for _ in 0..8 {
        validate_percent_encoding(&current)?;
        let decoded = percent_decode_str(&current)
            .decode_utf8()
            .map_err(|_| AppError::invalid("request path contains invalid UTF-8 encoding"))?;
        if decoded == "." || decoded == ".." {
            return Err(AppError::invalid(
                "request path cannot contain dot segments",
            ));
        }
        if decoded.contains('/') || decoded.contains('\\') || decoded.chars().any(char::is_control)
        {
            return Err(AppError::invalid(
                "request path contains an encoded separator or control character",
            ));
        }
        if decoded == current {
            return Ok(());
        }
        current = decoded.into_owned();
    }
    Err(AppError::invalid(
        "request path has excessive nested percent-encoding",
    ))
}

fn validate_percent_encoding(value: &str) -> Result<(), AppError> {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(AppError::invalid(
                    "request path contains malformed percent-encoding",
                ));
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> &'static str {
        r#"
[auth]
issuer = "https://issuer.example.com"
client_id = "pgrst-cli"
resource_prefix = "urn:postgrest:resource"

[servers.a]
url = "https://pgrst-a.example.com"
proxy = "socks5h://127.0.0.1:1080"

[servers.b]
url = "http://127.0.0.1:3000"

[databases]
foo = "a"
bar = "b"
"#
    }

    #[test]
    fn parses_and_resolves_database() {
        let config = Config::parse(source()).unwrap();
        let resolved = config.resolve("foo").unwrap();
        assert_eq!(resolved.server, "a");
        assert_eq!(resolved.resource, "urn:postgrest:resource:foo");
        assert_eq!(resolved.audience, "foo");
        assert_eq!(
            resolved.database_url().as_str(),
            "https://pgrst-a.example.com/foo"
        );
        assert_eq!(resolved.proxy.unwrap().scheme(), "socks5h");
    }

    #[test]
    fn resource_prefix_is_configurable_and_validated() {
        let custom = source().replace("urn:postgrest:resource", "urn:example:auth");
        let config = Config::parse(&custom).unwrap();
        assert_eq!(
            config.resolve("foo").unwrap().resource,
            "urn:example:auth:foo"
        );
        let missing = source().replace("resource_prefix = \"urn:postgrest:resource\"\n", "");
        assert!(Config::parse(&missing).is_err());
        for prefix in [
            "https://example.com/resource",
            "urn:",
            "urn:example:",
            "urn:example:resource?x=1",
            "urn:example:resource#fragment",
            "urn:example:resource ",
        ] {
            let invalid = source().replace("urn:postgrest:resource", prefix);
            assert!(Config::parse(&invalid).is_err(), "accepted {prefix}");
        }
    }

    #[test]
    fn rejects_unknown_fields_and_missing_servers() {
        let unknown = source().replace(
            "client_id = \"pgrst-cli\"",
            "client_id = \"pgrst-cli\"\nunknown = true",
        );
        assert!(Config::parse(&unknown).is_err());
        let missing = source().replace("foo = \"a\"", "foo = \"missing\"");
        assert!(Config::parse(&missing).is_err());
    }

    #[test]
    fn rejects_unsafe_database_names() {
        for database in ["Login", "login", "1foo", "foo.bar", "foo/bar", ""] {
            let source = source().replace("foo = \"a\"", &format!("\"{database}\" = \"a\""));
            assert!(Config::parse(&source).is_err(), "accepted {database:?}");
        }
    }

    #[test]
    fn validates_server_and_proxy_urls() {
        for url in [
            "ftp://example.com",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://user@example.com",
            "https://example.com#fragment",
        ] {
            let source = source().replace("https://pgrst-a.example.com", url);
            assert!(Config::parse(&source).is_err(), "accepted {url}");
        }
        for proxy in [
            "http://127.0.0.1:1080",
            "socks5h://127.0.0.1:1080?x=1",
            "socks5h://127.0.0.1:1080#x",
        ] {
            let source = source().replace("socks5h://127.0.0.1:1080", proxy);
            assert!(Config::parse(&source).is_err(), "accepted {proxy}");
        }
    }

    #[test]
    fn builds_request_url_without_losing_postgrest_query() {
        let config = Config::parse(source()).unwrap();
        let resolved = config.resolve("foo").unwrap();
        assert_eq!(
            resolved.request_url("/").unwrap().as_str(),
            "https://pgrst-a.example.com/foo/"
        );
        assert_eq!(
            resolved
                .request_url("/sellers?select=id,name&id=eq.123&limit=10")
                .unwrap()
                .as_str(),
            "https://pgrst-a.example.com/foo/sellers?select=id,name&id=eq.123&limit=10"
        );
    }

    #[test]
    fn rejects_external_urls_and_prefix_escapes() {
        let config = Config::parse(source()).unwrap();
        let resolved = config.resolve("foo").unwrap();
        for path in [
            "https://evil.example.com/x",
            "//evil.example.com/x",
            "../bar",
            "/../bar",
            "/a/../../bar",
            "/%2e%2e/bar",
            "/%252e%252e/bar",
            "/a%2f..%2fbar",
            "/a\\..\\bar",
            "/sellers#fragment",
            "/bad%zz",
        ] {
            assert!(resolved.request_url(path).is_err(), "accepted {path}");
        }
    }

    #[test]
    fn explicit_config_paths_have_priority() {
        let cli = PathBuf::from("/tmp/cli.toml");
        let env = OsString::from("/tmp/env.toml");
        assert_eq!(config_path(Some(&cli), Some(env.clone())).unwrap(), cli);
        assert_eq!(
            config_path(None, Some(env.clone())).unwrap(),
            PathBuf::from(env)
        );
    }
}
