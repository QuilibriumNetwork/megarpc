//! A private endpoint over a simulated node, for the mobile and browser tests:
//!
//!   cargo run -p megarpc-private --features testing --example test-endpoint -- 127.0.0.1:8549
//!
//! It holds an account with a balance, a nonce and an ERC-20, closes issuance epochs every second
//! (so tokens can be proved at once), and prints one JSON line: its URL, verifying key (hex), API
//! key, chain and that account, then serves until killed.

use std::time::Duration;

use alloy_primitives::Address;
use megarpc_private::testing::TestEndpoint;

#[tokio::main]
async fn main() {
    let address = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:0".to_owned());
    let endpoint = TestEndpoint::start_on(31337, &address).await;
    let (holder, token) = (Address::repeat_byte(0x11), Address::repeat_byte(0xa0));
    endpoint.block(1, &[(holder, 1_000_000, 7)], &[(holder, token, 4_200)]).await;
    let key: String = endpoint.verifying_key.iter().map(|b| format!("{b:02x}")).collect();
    println!(
        "{}",
        serde_json::json!({
            "url": endpoint.url,
            "verifying_key": key,
            "api_key": endpoint.api_key,
            "chain_id": endpoint.chain_id,
            "holder": format!("{holder:?}"),
            "token": format!("{token:?}"),
        })
    );
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        endpoint.close_issuance();
    }
}
