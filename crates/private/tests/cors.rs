//! Browsers can call the private endpoint from any site: the preflight is answered, and replies
//! carry the CORS header (requests are sealed and carry no credentials).

use megarpc_private::testing::TestEndpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn exchange(url: &str, request: &str) -> String {
    let addr = url.trim_start_matches("http://").trim_end_matches('/');
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.replace("{host}", addr).as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    String::from_utf8_lossy(&reply).to_ascii_lowercase()
}

#[tokio::test]
async fn browsers_on_any_site_can_call_it() {
    let endpoint = TestEndpoint::start(31337).await;

    let preflight = exchange(
        &endpoint.url,
        "OPTIONS /v1 HTTP/1.1\r\nHost: {host}\r\nOrigin: https://wallet.example\r\n\
         Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\n\
         Connection: close\r\n\r\n",
    )
    .await;
    assert!(preflight.starts_with("http/1.1 200"), "{preflight}");
    assert!(preflight.contains("access-control-allow-origin: *"), "{preflight}");
    assert!(preflight.contains("access-control-allow-methods: get,post"), "{preflight}");
    assert!(preflight.contains("access-control-allow-headers: content-type"), "{preflight}");
    assert!(!preflight.contains("access-control-allow-credentials"), "{preflight}");

    let info = exchange(
        &endpoint.url,
        "GET /v1/info HTTP/1.1\r\nHost: {host}\r\nOrigin: https://wallet.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(info.starts_with("http/1.1 200"), "{info}");
    assert!(info.contains("access-control-allow-origin: *"), "{info}");
}
