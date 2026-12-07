//! The sequencer's feed (Nitro v2.0.8 `broadcastclient`, `broadcaster`): a WebSocket that
//! sends each message as the sequencer orders it, ahead of its batch on L1. A client names the
//! feed version it speaks (2) and the message it wants next; the server sends its backlog from
//! there, then each new message, and now and then the latest message the sequencer confirmed.
//! The feed is trusted only until L1 confirms its messages.

use std::time::Duration;

use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as Frame;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::inbox::MessageWithMetadata;

/// `FeedClientVersion`.
pub const FEED_CLIENT_VERSION: u64 = 2;
pub const ARBITRUM_ONE_FEED: &str = "wss://arb1.arbitrum.io/feed";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastMessage {
    pub version: u64,
    #[serde(default)]
    pub messages: Vec<BroadcastFeedMessage>,
    pub confirmed_sequence_number_message: Option<ConfirmedSequenceNumber>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastFeedMessage {
    /// The message's number (its block is Nitro's genesis plus this).
    pub sequence_number: u64,
    pub message: MessageWithMetadata,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedSequenceNumber {
    pub sequence_number: u64,
}

/// What the feed sends.
#[derive(Debug, Clone)]
pub enum FeedEvent {
    Message(Box<BroadcastFeedMessage>),
    Confirmed(u64),
}

/// Reads the feed at `url` from message `next`, reconnecting (from the next message not yet
/// sent) when it drops, until `events` closes.
pub async fn subscribe(url: String, mut next: u64, events: mpsc::Sender<FeedEvent>) -> eyre::Result<()> {
    let mut backoff = Duration::from_millis(250);
    loop {
        match read(&url, &mut next, &events).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), next, "the sequencer feed dropped; reconnecting");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
        }
    }
}

/// TLS with ring and the system's trust store (the build has more than one crypto provider, so
/// none is picked by default).
fn tls() -> eyre::Result<tokio_tungstenite::Connector> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(config)))
}

async fn read(url: &str, next: &mut u64, events: &mpsc::Sender<FeedEvent>) -> eyre::Result<()> {
    let mut request = url.into_client_request()?;
    let headers = request.headers_mut();
    headers.insert("Arbitrum-Feed-Client-Version", FEED_CLIENT_VERSION.to_string().parse()?);
    headers.insert("Arbitrum-Requested-Sequence-Number", next.to_string().parse()?);
    let (mut socket, _) = tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(tls()?)).await?;
    tracing::info!(url, next = *next, "sequencer feed connected");
    while let Some(frame) = socket.next().await {
        let text = match frame? {
            Frame::Text(text) => text.to_string(),
            Frame::Binary(bytes) => String::from_utf8(bytes.to_vec())?,
            Frame::Ping(payload) => {
                socket.send(Frame::Pong(payload)).await?;
                continue;
            }
            Frame::Close(_) => return Err(eyre::eyre!("the feed closed the connection")),
            _ => continue,
        };
        let message: BroadcastMessage = serde_json::from_str(&text)?;
        for feed in message.messages {
            if feed.sequence_number < *next {
                continue;
            }
            *next = feed.sequence_number + 1;
            if events.send(FeedEvent::Message(Box::new(feed))).await.is_err() {
                return Ok(());
            }
        }
        if let Some(confirmed) = message.confirmed_sequence_number_message
            && events.send(FeedEvent::Confirmed(confirmed.sequence_number)).await.is_err()
        {
            return Ok(());
        }
    }
    Err(eyre::eyre!("the feed ended"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_messages_parse_as_nitro_writes_them() {
        // A sequencer message as the feed sends it: Go's `*big.Int` base fee as a bare number.
        let json = r#"{"version":1,"messages":[{"sequenceNumber":12,"message":{"message":{"header":{"kind":3,"sender":"0xa4b000000000000000000073657175656e636572","blockNumber":15447728,"timestamp":1661967803,"requestId":null,"baseFeeL1":null},"l2Msg":"AwAAAAAAAAAB"},"delayedMessagesRead":2},"signature":null,"blockHash":"0x0000000000000000000000000000000000000000000000000000000000000001"}],"confirmedSequenceNumberMessage":{"sequenceNumber":10}}"#;
        let message: BroadcastMessage = serde_json::from_str(json).unwrap();
        let feed = &message.messages[0];
        assert_eq!((feed.sequence_number, feed.message.delayed_messages_read), (12, 2));
        assert_eq!(feed.message.message.header.block_number, 15_447_728);
        assert_eq!(feed.message.message.l2_msg.as_ref(), &[3, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(message.confirmed_sequence_number_message.unwrap().sequence_number, 10);
        let delayed = r#"{"header":{"kind":12,"sender":"0x1111000000000000000000000000000000001111","blockNumber":1,"timestamp":2,"requestId":"0x0000000000000000000000000000000000000000000000000000000000000005","baseFeeL1":31000000000},"l2Msg":""}"#;
        let message: crate::message::L1IncomingMessage = serde_json::from_str(delayed).unwrap();
        assert_eq!(message.header.l1_base_fee, Some(alloy_primitives::U256::from(31_000_000_000u64)));
    }
}
