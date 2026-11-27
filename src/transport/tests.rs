use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::request::{build_client, parse_headers, write_response_to};

pub(crate) const ERROR_BODY: &str = "{\"code\":\"PGRST\",\"message\":\"bad request\"}";

#[derive(Clone, Debug)]
pub(crate) struct SeenRequest {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) authorization: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) body: Vec<u8>,
}

struct HttpState {
    address: SocketAddr,
    requests: Mutex<Vec<SeenRequest>>,
}

pub(crate) struct MockHttp {
    pub(crate) address: SocketAddr,
    state: Arc<HttpState>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttp {
    pub(crate) async fn spawn() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(HttpState {
            address,
            requests: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .fallback(any(http_handler))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            address,
            state,
            task,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.address, path)
    }

    pub(crate) fn request_count(&self) -> usize {
        self.state.requests.lock().unwrap().len()
    }

    pub(crate) fn seen(&self) -> Vec<SeenRequest> {
        self.state.requests.lock().unwrap().clone()
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn http_handler(
    State(state): State<Arc<HttpState>>,
    method: Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    state.requests.lock().unwrap().push(SeenRequest {
        method,
        path: uri.path().to_string(),
        query: uri.query().map(str::to_string),
        authorization: headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        content_type: headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        body: body.to_vec(),
    });
    match uri.path() {
        "/foo/redirect" => (
            StatusCode::FOUND,
            [(LOCATION, format!("http://{}/foo/landed", state.address))],
            "redirect",
        )
            .into_response(),
        "/foo/error" => (
            StatusCode::BAD_REQUEST,
            [(CONTENT_TYPE, "application/json")],
            ERROR_BODY,
        )
            .into_response(),
        _ => axum::Json(serde_json::json!({"ok": true, "path": uri.path()})).into_response(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SocksTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
}

pub(crate) struct MockSocks {
    address: SocketAddr,
    targets: Arc<Mutex<Vec<SocksTarget>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockSocks {
    pub(crate) async fn spawn(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let targets = targets.clone();
            async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let targets = targets.clone();
                    tokio::spawn(async move {
                        let _ = handle_socks(stream, upstream, targets).await;
                    });
                }
            }
        });
        Self {
            address,
            targets,
            task,
        }
    }

    pub(crate) fn url(&self) -> Url {
        Url::parse(&format!("socks5h://{}", self.address)).unwrap()
    }

    pub(crate) fn targets(&self) -> Vec<SocksTarget> {
        self.targets.lock().unwrap().clone()
    }
}

impl Drop for MockSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_socks(
    mut stream: TcpStream,
    upstream: SocketAddr,
    targets: Arc<Mutex<Vec<SocksTarget>>>,
) -> Result<(), std::io::Error> {
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1]);
    let mut method = [0_u8; 1];
    stream.read_exact(&mut method).await?;
    assert_eq!(method, [0]);
    stream.write_all(&[5, 0]).await?;

    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    assert_eq!(&header[..3], &[5, 1, 0]);
    let host = match header[3] {
        1 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).await?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0_u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            String::from_utf8(host).unwrap()
        }
        _ => panic!("unsupported test address type"),
    };
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).await?;
    targets.lock().unwrap().push(SocksTarget {
        host,
        port: u16::from_be_bytes(port),
    });

    let mut upstream_stream = TcpStream::connect(upstream).await?;
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut upstream_stream).await?;
    Ok(())
}

fn proxied_client(proxy: Url) -> reqwest::Client {
    build_client(&crate::config::ServerConfig {
        url: Url::parse("http://unused.example.com").unwrap(),
        proxy: Some(proxy),
    })
    .unwrap()
}

fn direct_client() -> reqwest::Client {
    build_client(&crate::config::ServerConfig {
        url: Url::parse("http://unused.example.com").unwrap(),
        proxy: None,
    })
    .unwrap()
}

#[tokio::test]
async fn direct_requests_and_postgrest_queries_reach_server() {
    let http = MockHttp::spawn().await;
    let response = direct_client()
        .get(http.url("/foo/sellers"))
        .query(&[("select", "id,name"), ("limit", "10")])
        .bearer_auth("resource-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = http.state.requests.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::GET);
    assert_eq!(seen[0].path, "/foo/sellers");
    assert_eq!(seen[0].query.as_deref(), Some("select=id%2Cname&limit=10"));
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer resource-token")
    );
}

#[tokio::test]
async fn body_and_default_content_type_reach_rpc() {
    let http = MockHttp::spawn().await;
    let headers = parse_headers(&[], true).unwrap();
    let response = direct_client()
        .post(http.url("/foo/rpc/refresh"))
        .headers(headers)
        .body("{\"seller_id\":123}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = http.state.requests.lock().unwrap().clone();
    assert_eq!(seen[0].method, Method::POST);
    assert_eq!(seen[0].path, "/foo/rpc/refresh");
    assert_eq!(seen[0].content_type.as_deref(), Some("application/json"));
    assert_eq!(seen[0].body, b"{\"seller_id\":123}");
}

#[tokio::test]
async fn different_servers_use_their_own_socks5h_proxy() {
    let http = MockHttp::spawn().await;
    let first = MockSocks::spawn(http.address).await;
    let second = MockSocks::spawn(http.address).await;
    for (host, proxy) in [("service-a.test", &first), ("service-b.test", &second)] {
        let response = proxied_client(proxy.url())
            .get(format!("http://{host}:{}/foo/sellers", http.address.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(
        first.targets(),
        [SocksTarget {
            host: "service-a.test".into(),
            port: http.address.port()
        }]
    );
    assert_eq!(
        second.targets(),
        [SocksTarget {
            host: "service-b.test".into(),
            port: http.address.port()
        }]
    );
}

#[tokio::test]
async fn proxy_failure_never_falls_back_to_direct() {
    let http = MockHttp::spawn().await;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let unavailable = listener.local_addr().unwrap();
    drop(listener);
    let proxy = Url::parse(&format!("socks5h://{unavailable}")).unwrap();
    let result = proxied_client(proxy)
        .get(http.url("/foo/sellers"))
        .send()
        .await;
    assert!(result.is_err());
    assert_eq!(http.request_count(), 0);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let http = MockHttp::spawn().await;
    let response = direct_client()
        .get(http.url("/foo/redirect"))
        .bearer_auth("secret-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(http.request_count(), 1);
    assert!(
        response.headers()[LOCATION]
            .to_str()
            .unwrap()
            .contains("/foo/landed")
    );
}

#[tokio::test]
async fn http_error_body_is_preserved() {
    let http = MockHttp::spawn().await;
    let response = direct_client()
        .get(http.url("/foo/error"))
        .send()
        .await
        .unwrap();
    let mut output = Vec::new();
    let status = write_response_to(response, false, &mut output)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(output, ERROR_BODY.as_bytes());
}

#[tokio::test]
async fn include_writes_status_headers_and_raw_body() {
    let http = MockHttp::spawn().await;
    let response = direct_client()
        .get(http.url("/foo/sellers"))
        .send()
        .await
        .unwrap();
    let mut output = Vec::new();
    let status = write_response_to(response, true, &mut output)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let output = String::from_utf8(output).unwrap();
    assert!(output.starts_with("HTTP/1.1 200 OK\n"));
    assert!(output.contains("content-type: application/json\n"));
    assert!(output.ends_with("{\"ok\":true,\"path\":\"/foo/sellers\"}"));
}

#[test]
fn environment_proxy_variables_do_not_affect_direct_requests() {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let unavailable = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "transport::tests::environment_proxy_child",
            "--exact",
            "--test-threads=1",
        ])
        .env("PGRST_TEST_PROXY_CHILD", "1")
        .env("HTTP_PROXY", &unavailable)
        .env("HTTPS_PROXY", &unavailable)
        .env("ALL_PROXY", &unavailable)
        .env("http_proxy", &unavailable)
        .env("https_proxy", &unavailable)
        .env("all_proxy", &unavailable)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child stdout:\n{}\nchild stderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn environment_proxy_child() {
    if std::env::var_os("PGRST_TEST_PROXY_CHILD").is_none() {
        return;
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let http = MockHttp::spawn().await;
        let response = direct_client()
            .get(http.url("/foo/sellers"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(http.request_count(), 1);
    });
}
