use std::io::{IsTerminal, Read, Write};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Response, StatusCode, Version};

use crate::cli::Interaction;
use crate::config::ServerConfig;
use crate::error::AppError;

pub fn parse_method(method: &str) -> Result<Method, AppError> {
    let normalized = method.to_ascii_uppercase();
    if !matches!(
        normalized.as_str(),
        "GET" | "HEAD" | "POST" | "PATCH" | "PUT" | "DELETE" | "OPTIONS"
    ) {
        return Err(AppError::invalid(format!(
            "unsupported HTTP method '{method}'"
        )));
    }
    Method::from_bytes(normalized.as_bytes())
        .map_err(|error| AppError::invalid(format!("invalid HTTP method: {error}")))
}

pub fn parse_headers(values: &[String], has_body: bool) -> Result<HeaderMap, AppError> {
    let mut headers = HeaderMap::new();
    for value in values {
        let (name, value) = value
            .split_once(':')
            .ok_or_else(|| AppError::invalid("headers must use the 'Name: value' format"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|error| AppError::invalid(format!("invalid header name: {error}")))?;
        if matches!(
            name.as_str(),
            "authorization"
                | "host"
                | "proxy-authorization"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
        ) {
            return Err(AppError::invalid(format!(
                "header '{name}' is managed by pgrst and cannot be overridden"
            )));
        }
        let value = HeaderValue::from_str(value.trim_start())
            .map_err(|error| AppError::invalid(format!("invalid header value: {error}")))?;
        headers.append(name, value);
    }
    if has_body && !headers.contains_key(reqwest::header::CONTENT_TYPE) {
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    Ok(headers)
}

pub async fn read_body(
    data: Option<&str>,
    interaction: Interaction,
) -> Result<Option<Vec<u8>>, AppError> {
    let Some(data) = data else {
        return Ok(None);
    };
    let Some(source) = data.strip_prefix('@') else {
        return Ok(Some(data.as_bytes().to_vec()));
    };
    if source == "-" {
        if interaction == Interaction::NonInteractive && std::io::stdin().is_terminal() {
            return Err(AppError::invalid(
                "reading '-d @-' from a terminal is not allowed in non-interactive mode",
            ));
        }
        let bytes = tokio::task::spawn_blocking(|| {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .read_to_end(&mut bytes)
                .map(|_| bytes)
        })
        .await
        .map_err(|error| AppError::internal(format!("stdin task failed: {error}")))?
        .map_err(|error| {
            AppError::invalid(format!("cannot read request body from stdin: {error}"))
        })?;
        return Ok(Some(bytes));
    }
    if source.is_empty() {
        return Err(AppError::invalid("request body file path cannot be empty"));
    }
    tokio::fs::read(source).await.map(Some).map_err(|error| {
        AppError::invalid(format!("cannot read request body file '{source}': {error}"))
    })
}

pub fn build_client(server: &ServerConfig) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30));
    if let Some(proxy) = &server.proxy {
        let proxy = reqwest::Proxy::all(proxy.as_str())
            .map_err(|error| AppError::invalid(format!("invalid SOCKS5 proxy: {error}")))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|error| AppError::internal(format!("cannot build HTTP client: {error}")))
}

pub async fn write_response(response: Response, include: bool) -> Result<StatusCode, AppError> {
    let mut stdout = std::io::stdout().lock();
    write_response_to(response, include, &mut stdout).await
}

pub async fn write_response_to(
    response: Response,
    include: bool,
    output: &mut impl Write,
) -> Result<StatusCode, AppError> {
    let status = response.status();
    if include {
        let version = match response.version() {
            Version::HTTP_09 => "HTTP/0.9",
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_11 => "HTTP/1.1",
            Version::HTTP_2 => "HTTP/2",
            Version::HTTP_3 => "HTTP/3",
            _ => "HTTP/?",
        };
        write_stdout(
            output,
            format!(
                "{version} {} {}\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("")
            )
            .as_bytes(),
        )?;
        for (name, value) in response.headers() {
            write_stdout(output, name.as_str().as_bytes())?;
            write_stdout(output, b": ")?;
            write_stdout(output, value.as_bytes())?;
            write_stdout(output, b"\n")?;
        }
        write_stdout(output, b"\n")?;
    }
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        AppError::network(format!("failed while reading HTTP response body: {error}"))
    })? {
        write_stdout(output, &chunk)?;
    }
    write_stdout(output, b"")?;
    Ok(status)
}

fn write_stdout(stdout: &mut impl Write, bytes: &[u8]) -> Result<(), AppError> {
    if bytes.is_empty() {
        return stdout.flush().map_err(output_error);
    }
    stdout.write_all(bytes).map_err(output_error)
}

fn output_error(error: std::io::Error) -> AppError {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        AppError::BrokenPipe
    } else {
        AppError::internal(format!("cannot write response: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_are_case_insensitive_and_restricted() {
        assert_eq!(parse_method("get").unwrap(), Method::GET);
        assert_eq!(parse_method("PaTcH").unwrap(), Method::PATCH);
        assert!(parse_method("TRACE").is_err());
        assert!(parse_method("").is_err());
    }

    #[test]
    fn parses_headers_and_sets_body_content_type() {
        let headers = parse_headers(
            &["Accept: application/json".into(), "X-Test: one".into()],
            true,
        )
        .unwrap();
        assert_eq!(headers["accept"], "application/json");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers["x-test"], "one");
    }

    #[test]
    fn rejects_managed_and_invalid_headers() {
        for header in [
            "Authorization: Bearer other",
            "Host: evil.example.com",
            "Proxy-Authorization: secret",
            "Content-Length: 100",
            "Bad Header",
            "X-Test: line\r\nInjected: true",
        ] {
            assert!(
                parse_headers(&[header.into()], false).is_err(),
                "accepted {header}"
            );
        }
    }

    #[tokio::test]
    async fn reads_literal_and_file_bodies() {
        assert_eq!(
            read_body(Some("{\"ok\":true}"), Interaction::NonInteractive)
                .await
                .unwrap(),
            Some(b"{\"ok\":true}".to_vec())
        );
        let temp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp.path(), b"payload").unwrap();
        let argument = format!("@{}", temp.path().display());
        assert_eq!(
            read_body(Some(&argument), Interaction::NonInteractive)
                .await
                .unwrap(),
            Some(b"payload".to_vec())
        );
        assert_eq!(
            read_body(None, Interaction::Interactive).await.unwrap(),
            None
        );
    }
}
