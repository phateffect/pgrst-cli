use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::error::AppError;

const CALLBACK_PATH: &str = "/callback";
const MAX_REQUEST_BYTES: usize = 16 * 1024;

pub struct CallbackListener {
    listener: TcpListener,
    redirect_uri: Url,
}

impl CallbackListener {
    pub async fn bind() -> Result<Self, AppError> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|error| {
            AppError::network(format!("cannot bind loopback callback: {error}"))
        })?;
        let address = listener.local_addr().map_err(|error| {
            AppError::network(format!("cannot inspect callback address: {error}"))
        })?;
        let redirect_uri = Url::parse(&format!("http://{address}{CALLBACK_PATH}"))
            .map_err(|error| AppError::internal(format!("invalid callback URL: {error}")))?;
        Ok(Self {
            listener,
            redirect_uri,
        })
    }

    pub fn redirect_uri(&self) -> &Url {
        &self.redirect_uri
    }

    pub async fn wait(self, expected_state: &str) -> Result<String, AppError> {
        tokio::time::timeout(Duration::from_secs(180), self.wait_inner(expected_state))
            .await
            .map_err(|_| AppError::authentication("timed out waiting for OIDC callback"))?
    }

    async fn wait_inner(self, expected_state: &str) -> Result<String, AppError> {
        loop {
            let (mut stream, _) =
                self.listener.accept().await.map_err(|error| {
                    AppError::network(format!("callback accept failed: {error}"))
                })?;
            match read_request(&mut stream).await {
                Ok(request) => {
                    let url = match parse_callback_url(&request, self.redirect_uri.port()) {
                        Ok(url) => url,
                        Err(error) => {
                            send_response(&mut stream, 400, "Invalid callback request").await?;
                            return Err(error);
                        }
                    };
                    if url.path() != CALLBACK_PATH {
                        send_response(&mut stream, 404, "Not found").await?;
                        continue;
                    }
                    return process_callback(&mut stream, &url, expected_state).await;
                }
                Err(error) => {
                    let _ = send_response(&mut stream, 400, "Invalid HTTP request").await;
                    return Err(error);
                }
            }
        }
    }
}

async fn process_callback(
    stream: &mut TcpStream,
    url: &Url,
    expected_state: &str,
) -> Result<String, AppError> {
    let pairs = url.query_pairs().collect::<Vec<_>>();
    if let Some(error) = pairs.iter().find(|(name, _)| name == "error") {
        send_response(stream, 400, "Authentication failed").await?;
        let description = pairs
            .iter()
            .find(|(name, _)| name == "error_description")
            .map(|(_, value)| value.as_ref())
            .unwrap_or("no description");
        return Err(AppError::authentication(format!(
            "OIDC authorization failed: {} ({description})",
            error.1
        )));
    }
    let states = pairs
        .iter()
        .filter(|(name, _)| name == "state")
        .map(|(_, value)| value.as_ref())
        .collect::<Vec<_>>();
    if states.len() != 1 || states[0] != expected_state {
        send_response(stream, 400, "Invalid state").await?;
        return Err(AppError::authentication("OIDC callback state mismatch"));
    }
    let codes = pairs
        .iter()
        .filter(|(name, _)| name == "code")
        .map(|(_, value)| value.as_ref())
        .collect::<Vec<_>>();
    if codes.len() != 1 || codes[0].is_empty() {
        send_response(stream, 400, "Missing authorization code").await?;
        return Err(AppError::authentication(
            "OIDC callback must contain exactly one authorization code",
        ));
    }
    let code = codes[0].to_string();
    send_response(
        stream,
        200,
        "Authentication complete. You can close this window.",
    )
    .await?;
    Ok(code)
}

async fn read_request(stream: &mut TcpStream) -> Result<String, AppError> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let count = stream
            .read(&mut buffer)
            .await
            .map_err(|error| AppError::network(format!("callback read failed: {error}")))?;
        if count == 0 {
            return Err(AppError::authentication(
                "OIDC callback closed before sending a request",
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(AppError::authentication(
                "OIDC callback request is too large",
            ));
        }
    }
    let request = std::str::from_utf8(&bytes)
        .map_err(|_| AppError::authentication("OIDC callback request is not UTF-8"))?;
    let first_line = request
        .split("\r\n")
        .next()
        .ok_or_else(|| AppError::authentication("OIDC callback request is empty"))?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method != "GET"
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
        || !target.starts_with('/')
        || target.starts_with("//")
    {
        return Err(AppError::authentication(
            "invalid OIDC callback HTTP request",
        ));
    }
    Ok(target.to_string())
}

fn parse_callback_url(target: &str, port: Option<u16>) -> Result<Url, AppError> {
    Url::parse(&format!(
        "http://127.0.0.1:{}{target}",
        port.unwrap_or_default()
    ))
    .map_err(|error| AppError::authentication(format!("invalid OIDC callback URL: {error}")))
}

async fn send_response(stream: &mut TcpStream, status: u16, message: &str) -> Result<(), AppError> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Bad Request",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{message}",
        message.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|error| AppError::network(format!("callback response failed: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepts_expected_callback() {
        let listener = CallbackListener::bind().await.unwrap();
        let redirect = listener.redirect_uri().clone();
        let waiter = tokio::spawn(listener.wait("expected-state"));
        let target = format!("{redirect}?code=authorization-code&state=expected-state");
        let response = reqwest::get(target).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(waiter.await.unwrap().unwrap(), "authorization-code");
    }

    #[tokio::test]
    async fn rejects_state_mismatch() {
        let listener = CallbackListener::bind().await.unwrap();
        let redirect = listener.redirect_uri().clone();
        let waiter = tokio::spawn(listener.wait("expected-state"));
        let response = reqwest::get(format!("{redirect}?code=code&state=wrong"))
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        assert!(waiter.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_unexpected_path_before_accepting_callback() {
        let listener = CallbackListener::bind().await.unwrap();
        let redirect = listener.redirect_uri().clone();
        let waiter = tokio::spawn(listener.wait("state"));
        let wrong = reqwest::get(format!(
            "http://{}:{}/wrong",
            redirect.host_str().unwrap(),
            redirect.port().unwrap()
        ))
        .await
        .unwrap();
        assert_eq!(wrong.status(), 404);
        let response = reqwest::get(format!("{redirect}?code=code&state=state"))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(waiter.await.unwrap().unwrap(), "code");
    }
}
