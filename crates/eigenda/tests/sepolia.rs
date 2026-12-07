//! Celo Sepolia's vectors: each certificate from its batcher transaction's calldata (Ethereum
//! Sepolia), checked against its known values; E's and H's payloads (as Celo's hosted proxy serves
//! them) against their commitments and encodings; and H resolved end to end with the shipped bucket
//! refusing reads and the hosted proxy as the payload source.

use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, Bytes, address, b256, hex, keccak256};
use megarpc_eigenda::cert::{CertV2, Request, request};
use megarpc_eigenda::kzg::{self, Srs};
use megarpc_eigenda::{Config, EigenDa, L1Reader, Outcome, abi};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn calldata(vector: &str) -> (Bytes, u64) {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("fixtures/sepolia-vectors.json")).unwrap();
    let v = &vectors[vector];
    assert_eq!(v["from"].as_str().unwrap(), "0xe80d3f16e4d44a5127e1bd6ad9ed4e17a96475f0", "vector {vector}'s sender is the batcher");
    assert_eq!(v["to"].as_str().unwrap(), "0x00076c1f80cdb1d670046465c5ccd04e9e78c1f0", "vector {vector} goes to the inbox");
    (v["input"].as_str().unwrap().parse().unwrap(), v["block"].as_u64().unwrap())
}

fn cert(vector: &str) -> (u8, Vec<u8>) {
    let (data, _) = calldata(vector);
    match request(&data) {
        Request::Cert { version, cert } => (version, cert.to_vec()),
        other => panic!("vector {vector}: {other:?}"),
    }
}

/// (vector, inclusion block, version, cert length, bucket key, RBN, quorums, length, blob key,
/// abiEncodedCert keccak, commitment x, commitment y)
type Row = (&'static str, u64, u8, usize, B256, u32, &'static [u8], u32, B256, B256, B256, B256);

const VECTORS: [Row; 9] = [
    (
        "A", 8_825_935, 1, 868,
        b256!("7d3cc183f83b0c8024167c1c5d8299cdaf320eea6e8d1e8583d803d53e2e5fc0"), 8_825_931, &[0, 1], 2_048,
        b256!("c2759858e50d851e744a36ef639502326548cc557d3f258bfafd8a8fcf40c9a8"),
        b256!("cbb0d4696735d16c87ed861606f8fbc769f5b5aa5981782c1b54bbd8bf7d9ce5"),
        b256!("2e4223a415b424174dc37649edd151807ae4ea88ca3f279b8a8b4d715f90545d"),
        b256!("294f4b8d4173734cdad1f929ec597a7dd9a0c7fb0ead7e79189b567690403c73"),
    ),
    (
        "B", 10_505_552, 1, 869,
        b256!("4f87cfe2dd35dbdcf64e1b8909de39b5060ad91a60851607c9c7947cbff9389e"), 10_505_545, &[0, 1], 8_192,
        b256!("ac3a74607c6bde7642645ef4576322ba483b76c5bbdf3a47ed1af81c8cfb6393"),
        b256!("2489095f8b8ee1aa9c296d4d6979b05e3fd85882001e9699a8760fe7c2119b8f"),
        b256!("148680fbae6302cce6e7f687eef5b5e14d3caeb50b0c8ac92fb50c098ebb4888"),
        b256!("254ade9b11b7269c017f10fc333464549fe5df65ce15b7c4dbd7c1532ca2e424"),
    ),
    (
        "C", 10_505_770, 2, 901,
        b256!("a7f355dd872cf2d29360086c8d44a2eeab5f2134299b16ea5cdccb2fe9c7e065"), 10_505_766, &[0, 1], 16_384,
        b256!("c6360aab599c704f095537cb9109e5298cee5442aabdd246c8947546795c819f"),
        b256!("e60af91338cf89ba83b1eb4b54367be24ac79a9631ce7162e80ac2fe346b0d01"),
        b256!("1de1b220d5f1b204b456ca3e23654b796a0a9f3959aeea74da52c2f31896114f"),
        b256!("22f2a498630cf3a469855eaa7fa683e10c2c0145493316d307ddf5c4501657f1"),
    ),
    (
        "D1", 11_312_003, 2, 869,
        b256!("70d9b9364dac0d6a6fd4dad642c15faf012b024434a312d71c97aaa485e46dbd"), 11_311_987, &[0, 1], 256,
        b256!("aea37a1def88fa6be8814d396a2e8520af302aa3f7a4dee51d08de40a46698ff"),
        b256!("13b75edf84c1982d150d105dae528328d3dd68365042e886d88472037a6e25ea"),
        b256!("2c89f74a894f8652055c5401de905d1026f83f6aadf7e55380f533fa8fb83906"),
        b256!("2e36e0aa374d9fff78be90e3390f43860d68fcdaf260945d9c44b1a50b2113e0"),
    ),
    (
        "D2", 11_312_014, 2, 867,
        b256!("8971a251d852a1b09eb52218cd6e1b4b2f93c36b8d21044dd015e29dc65dcba6"), 11_312_007, &[1], 512,
        b256!("0f16720660cd8be9a8ac578719d97e431c51c41d08ecb128af0664f87e1e235b"),
        b256!("f96f74fddb4bfd944699959774382ef0d8435cb22d286c19847f4072d979200c"),
        b256!("0892282d54bf1244a23ae8226dd2c0f977ce5a950bdfe97a4a6b8cf62f669ff1"),
        b256!("0dd6c78b204a84ee629d6c6f74b1dfddade68db77b05d4de0be1b3f923fd8eb1"),
    ),
    (
        "E", 12_057_250, 2, 865,
        b256!("e40f94419e3ed7fdc799c43ddff5fbdf940caf35992562403d23ee56750d4ea1"), 12_057_232, &[1], 16,
        b256!("2038a55c5962003ac5cb02e1539a369c16a2da1138b2158a232f0c66a89b742f"),
        b256!("abf0ed72adc8affffbf0a4c9c7624c3ef070c23a9e5a634f1607ebea194b6c6c"),
        b256!("0725a17f896a91ae5fa1f13bae5f5e3194c70b975ddcc26da5501a40b53a4b8f"),
        b256!("22c40b31d8b72263ed01396f4e0bbd720a368c85e72d547320be57791138739b"),
    ),
    (
        "F", 12_175_860, 2, 867,
        b256!("ef589a3a2d325118eacecf2f514949a521d36e0f009f86d396382bfefb808c2f"), 12_175_848, &[1], 2_048,
        b256!("c4f1a18ca6cfbc691fa21015e7b01dfe21588deacd99f1635544b90a383d389e"),
        b256!("c658b81b805cde5c1c3e88755e537cfd73d9421fd97d7515c27c464a3e38fd7e"),
        b256!("19694f37c23693e6de8918a1561c079698c448c95bca62910cf506c71aa56ac5"),
        b256!("0a2ffe248ff2ad7fe4f4e6c32a2923930d0a9acad935ca37a08ae12a49c5d0b8"),
    ),
    (
        "G", 12_242_099, 2, 1_152,
        b256!("d4b8edbea4c8ec1716a1c4671561507109424754c592b553d8e7037d8017eed5"), 12_242_083, &[1], 256,
        b256!("593136fba3337ffb31f4467fb7ef52c9ef9eff05c0e0ec2b211b8e0632e2576a"),
        b256!("1c0433cb8f2bd856ead099cc0beae4cb8f5806937260c16b4f7fd31a6b883e76"),
        b256!("1918d1a2f6531a589f5cbfab409da60cb0fcf3e981a6e1b4a1060dc4c06058db"),
        b256!("24c30e1f49e54f54011dc7a7d12040dd17e3c2566142ad2361b4ebc055c79681"),
    ),
    (
        "H", 12_242_999, 2, 865,
        b256!("6f78b58c64a024848d6b3fc87bfb417b39a802962410b2578c2b17f5d115ecc4"), 12_242_982, &[1], 16,
        b256!("618cd13f23211e6e3c34488d5f8a7ae54ca8e60f2fcc17c681350dc8e31b715e"),
        b256!("b2da05ee40a233c07f7078e7eb67224911bc8a75cf879f9017a9965a354d8198"),
        b256!("0a12f414192e695b78127651863a94c11f165fa3d675470f84789427054990f6"),
        b256!("047d84de752cf09b4d755ed573a75e3959c37964feeffeed1d51f17731b3c4da"),
    ),
];

#[test]
fn sepolia_vectors() {
    for (vector, block, version, len, key, rbn, quorums, length, blob_key, abi_hash, x, y) in VECTORS {
        let (_, inclusion) = calldata(vector);
        assert_eq!(inclusion, block, "vector {vector}'s inclusion block");
        let (v, bytes) = cert(vector);
        assert_eq!((v, bytes.len()), (version, len), "vector {vector}'s version and length");
        assert_eq!(keccak256(&bytes), key, "vector {vector}'s bucket key");
        let cert = CertV2::parse(version, &bytes).unwrap();
        assert_eq!(cert.rbn(), rbn, "vector {vector}'s RBN");
        assert_eq!(cert.commitment().length, length, "vector {vector}'s length");
        assert_eq!(cert.blob_inclusion_info.blob_certificate.blob_header.quorum_numbers.as_ref(), quorums);
        assert_eq!(cert.signed_quorum_numbers.as_ref(), &[0, 1], "vector {vector}'s signed quorums");
        assert_eq!(cert.relay_keys(), &[0], "vector {vector}'s relays");
        assert_eq!(cert.offchain_derivation_version, None);
        assert_eq!(abi::blob_key(&cert), Some(blob_key), "vector {vector}'s blob key");
        assert_eq!(keccak256(abi::abi_encoded_cert(&cert)), abi_hash, "vector {vector}'s abiEncodedCert");
        let point = kzg::g1_point(&cert.commitment().commitment).unwrap();
        let words = kzg::g1_words(&point);
        assert_eq!((B256::from(words[0]), B256::from(words[1])), (x, y), "vector {vector}'s commitment");
    }
    // G carries four non-signers; E was posted twice (nonces 106,704 and 106,705), identically
    let (_, g) = cert("G");
    assert_eq!(CertV2::parse(2, &g).unwrap().non_signer_stakes_and_signature.non_signer_pubkeys.len(), 4);
    // H's calldata
    let (h, _) = calldata("H");
    assert!(hex::encode(&h).starts_with("01010002f9035ee5a0cecfce3fda340957fac7d8ef45fd522a4519863add4e3ac3c20f4064015d1733"));
}

fn srs64() -> Arc<Srs> {
    Arc::new(Srs::from_bytes_unchecked(include_bytes!("fixtures/g1-64.point")).unwrap())
}

/// E's and H's payloads from Celo's hosted proxy match their certificates' commitments, and their
/// encodings are the known ones.
#[test]
fn sepolia_payloads_match_their_commitments() {
    for (vector, payload, keccak, enc_keccak, enc_start, blob_keccak, blob_start) in [
        (
            "E",
            &include_bytes!("fixtures/sepolia-E.bin")[..],
            b256!("844ca7b6f2e6be65c1cca22983acdaf638b7ceb83c540f755e3123e2d1f23150"),
            b256!("670a718f61f73e17bda3892755f46532832d7f0055676010a35d5b3bbc44f5a7"),
            hex!("00000000016f0000"),
            b256!("076c9d7846aa18691a545173f2b5da1b9dd92df5c3a04d9b40a03b4a2ab26bf0"),
            hex!("1877f7ec4874388684a152caab0bc0cb5ae573c4fb4d1ba5e163581252192790"),
        ),
        (
            "H",
            &include_bytes!("fixtures/sepolia-H.bin")[..],
            b256!("c8e3a817f1a3da0fd548ce386f44918d3c39909533e9d019b835038567a730b9"),
            b256!("defd878ef04a4fa31045d768de83a3c62a41e9e03108f24e616eeed35bd2368d"),
            hex!("0000000001290000"),
            b256!("bcf1f09598af1bf92d3ec1be7994d2d2235d23f082ba36b2939a409342a7171d"),
            hex!("2dc7f8801e8c2768d1b71d50b63de4f55d84fd6721a083d4950bcac919dea581"),
        ),
    ] {
        assert_eq!(keccak256(payload), keccak, "vector {vector}'s payload");
        let evaluations = kzg::encode(payload);
        let enc: Vec<u8> = evaluations.iter().flat_map(kzg::fr_bytes).collect();
        assert_eq!(keccak256(&enc), enc_keccak, "vector {vector}'s encoding");
        assert_eq!(&enc[..8], &enc_start);
        let blob = kzg::to_coefficients(evaluations);
        let blob_bytes: Vec<u8> = blob.iter().flat_map(kzg::fr_bytes).collect();
        assert_eq!(keccak256(&blob_bytes), blob_keccak, "vector {vector}'s blob");
        assert_eq!(&blob_bytes[..32], &blob_start);
        let (point, n) = kzg::payload_commitment(&srs64(), payload).unwrap();
        assert_eq!(n, 16);
        let (_, bytes) = cert(vector);
        let cert = CertV2::parse(2, &bytes).unwrap();
        assert_eq!(kzg::g1_point(&cert.commitment().commitment), Some(point), "vector {vector}'s commitment");
        assert_eq!(kzg::decode_strict(blob).unwrap(), payload.to_vec());
    }
}

/// L1: `checkDACert` returns 1; the relay registry lookup fails (no relays in tests).
#[derive(Debug)]
struct StubL1 {
    calls: Mutex<Vec<Address>>,
}

#[async_trait::async_trait]
impl L1Reader for StubL1 {
    async fn call(&self, to: Address, data: Bytes, _block: Option<u64>) -> Result<Bytes, String> {
        self.calls.lock().unwrap().push(to);
        if data[..4] == hex!("9077193b") {
            let mut word = [0u8; 32];
            word[31] = 1;
            return Ok(Bytes::copy_from_slice(&word));
        }
        Err("unexpected call".to_owned())
    }

    async fn block_number(&self) -> Result<u64, String> {
        Ok(12_300_000)
    }
}

/// How the stand-in hosted proxy answers H.
#[derive(Clone, Copy)]
enum Proxy {
    Serves,
    Corrupted,
    Teapot,
}

/// A server standing in for both the bucket (403 for everything, as Celo Sepolia's) and Celo's
/// hosted proxy (H's payload, at the path the op-node requests).
async fn server(proxy: Proxy) -> String {
    let (h, inclusion) = calldata("H");
    let path = format!("/get/0x{}?l1_inclusion_block_number={inclusion}", hex::encode(&h[1..]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let mut payload = include_bytes!("fixtures/sepolia-H.bin").to_vec();
            let response = if request.starts_with(&format!("GET {path} ")) {
                match proxy {
                    Proxy::Teapot => b"HTTP/1.1 418 I'm a teapot\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
                    Proxy::Serves | Proxy::Corrupted => {
                        if matches!(proxy, Proxy::Corrupted) {
                            payload[50] ^= 1;
                        }
                        let mut r = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", payload.len())
                            .into_bytes();
                        r.extend_from_slice(&payload);
                        r
                    }
                }
            } else if request.starts_with("GET /blobs/") {
                b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
            };
            let _ = socket.write_all(&response).await;
        }
    });
    format!("http://{addr}")
}

fn resolver(base: &str, cache: Option<std::path::PathBuf>) -> EigenDa {
    let mut config = Config::celo_sepolia(cache);
    config.bucket = format!("{base}/blobs/");
    config.hosted_proxy = Some(base.to_owned());
    EigenDa::new(config, Arc::new(StubL1 { calls: Mutex::new(vec![]) })).unwrap().with_srs(srs64())
}

#[tokio::test]
async fn h_resolves_through_the_hosted_proxy() {
    let config = Config::celo_sepolia(None);
    assert_eq!(config.router, address!("0xf4f934A0b5c09d302d9C6f60040754fEebdd6073"));
    assert_eq!(config.directory, address!("0x9620dC4B3564198554e4D2b06dEFB7A369D90257"));
    assert_eq!(config.hosted_proxy.as_deref(), Some("https://eigenda-proxy.celo-sepolia.celo-testnet.org"));

    let (data, inclusion) = calldata("H");
    let payload = Bytes::from_static(include_bytes!("fixtures/sepolia-H.bin"));
    let dir = std::env::temp_dir().join(format!("eigenda-sepolia-test-{}", std::process::id()));
    let base = server(Proxy::Serves).await;
    assert_eq!(resolver(&base, Some(dir.clone())).resolve(&data, inclusion).await, Outcome::Data(payload.clone()));
    // kept: a resolver with no sources reads the node's copy
    assert_eq!(resolver("http://127.0.0.1:1", Some(dir.clone())).resolve(&data, inclusion).await, Outcome::Data(payload));
    let _ = std::fs::remove_dir_all(dir);
    // a body that doesn't match the commitment, or a 418, leaves the source unavailable: Retry,
    // never a drop
    for proxy in [Proxy::Corrupted, Proxy::Teapot] {
        let base = server(proxy).await;
        assert!(matches!(resolver(&base, None).resolve(&data, inclusion).await, Outcome::Retry(_)));
    }
}
