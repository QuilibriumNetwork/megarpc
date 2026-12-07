//! Celo mainnet's vectors: each certificate from its batcher transaction's calldata (Ethereum
//! mainnet), checked against its known values, and vector F resolved end to end against a stand-in
//! bucket and L1.

use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, Bytes, b256, hex, keccak256};
use megarpc_eigenda::cert::{BlobInfo, CertV2, Request, request};
use megarpc_eigenda::kzg::{self, Srs};
use megarpc_eigenda::{Config, EigenDa, L1Reader, Outcome, abi};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn calldata(vector: &str) -> (Bytes, u64) {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("fixtures/vectors.json")).unwrap();
    let v = &vectors[vector];
    (v["input"].as_str().unwrap().parse().unwrap(), v["block"].as_u64().unwrap())
}

fn cert(vector: &str) -> (u8, Vec<u8>) {
    let (data, _) = calldata(vector);
    match request(&data) {
        Request::Cert { version, cert } => (version, cert.to_vec()),
        other => panic!("vector {vector}: {other:?}"),
    }
}

#[test]
fn v1_vectors() {
    for (vector, len, key, m, batch_id, index, data_length) in [
        (
            "A",
            509,
            b256!("0x32eb2f93db4a9767c4c3539e41a9392a67f0eb3cfb645302c3165e1a85c36f0d"),
            b256!("0x129a284aac7fbab730c16d974711f7d6163eecc66438c11c7d8a0096c30a029c"),
            88_239,
            153,
            8_192,
        ),
        (
            "B",
            314,
            b256!("0xe1a8be1a2d566e83a84505b43de47722f69b16010ea8364c9b624e08f2f4cf04"),
            b256!("0x11aa2f9990366547e59f92b40bd92a335701e370744a22860eb66d068e4094a1"),
            122_881,
            5,
            32_768,
        ),
    ] {
        let (version, bytes) = cert(vector);
        assert_eq!((version, bytes.len()), (0, len), "vector {vector}");
        assert_eq!(keccak256(&bytes), key, "vector {vector}'s bucket key");
        let info = BlobInfo::parse(&bytes).unwrap();
        assert_eq!((info.batch_id, info.blob_index, info.data_length), (batch_id, index, data_length));
        assert_eq!(abi::v1_metadata_hash(&info), Some(m), "vector {vector}'s metadata hash");
        assert_eq!(
            abi::v1_merkle_root(&info).unwrap().as_slice(),
            info.batch_metadata.batch_header.batch_root.as_ref(),
            "vector {vector}'s inclusion proof"
        );
        // batch_header_hash = keccak(abi.encode(batch_root, reference_block_number))
        let header = &info.batch_metadata.batch_header;
        let mut preimage = header.batch_root.to_vec();
        preimage.extend_from_slice(&[0; 28]);
        preimage.extend_from_slice(&header.reference_block_number.to_be_bytes());
        assert_eq!(keccak256(&preimage).as_slice(), info.batch_metadata.batch_header_hash.as_ref());
    }
}

#[test]
fn v2_vectors() {
    for (vector, version, len, key, rbn, length, blob_key, abi_hash) in [
        (
            "C",
            1,
            2_567,
            b256!("0x3f7437b8251a02ca1df4dd05d83228ae3f41c691bdd9e056fce33f4786cff2a5"),
            23_333_463,
            32_768,
            b256!("0x2bdf3b4b4270c15d4d2e4f02c9b720e730afedbec6d24c22e70c3c1a0d255586"),
            Some(b256!("0x9db03716846b52c01600b644f4740d58753c27daae14d96484e5e77a3e9798ae")),
        ),
        (
            "D",
            1,
            1_584,
            b256!("0x28e92713e5082bc43539273da09b275650c578918e65ed7ddc1f3bb935498429"),
            24_784_680,
            131_072,
            b256!("0xf7d7ca044494d62346305e2fa7d539508afb690d733ccf5cd902905b1ceff13f"),
            Some(b256!("0xc0733fb6b576da3d07fdc344d92040b9957ecd88947ca1ad665ead5752cd5c09")),
        ),
        (
            "E",
            2,
            1_795,
            b256!("0x9f61fedb51dc7ae44e0c33babc99dadf5894de2c837d7df782b442f2a589f8dc"),
            24_784_745,
            131_072,
            b256!("0xc2f21456c34db3e874d8ed1059c9b8aab2b60b082ddd6b0225cd01f65b779073"),
            Some(b256!("0x056548ca827fb225496f6d174ab38b5dc5d1494cf1ee5e43c9ed1e89e2e2aefc")),
        ),
        (
            "F",
            2,
            1_870,
            b256!("0x64008b91ca8584706c1c617ad27d246e28a1d1a4493beaf1f86aef622cf603b8"),
            26_416_646,
            64,
            b256!("0xec2ea56b2dffe491b044c3db94cb3d47d7449d09f3659f26e3e7b29e8418f361"),
            Some(b256!("0x8feb536d188f835479a539992abe5580d21511b2c6a278d2aa6350c67a80fb7b")),
        ),
        (
            "G",
            2,
            2_230,
            b256!("0x253deb585efd942a3a52e6ba624ba800f497fb836140b6e227b8bd0c5ebcdf88"),
            26_526_190,
            65_536,
            b256!("0x7165858a9a1a101f8ef939be95084c4dc71b27f8c2ff937ed90142d559681e5b"),
            Some(b256!("0x6127ee8513e1a48f02dc69fd0f86dbcf860bf46c65ee9ff524b49682e6fc90be")),
        ),
        (
            "H",
            1,
            2_211,
            b256!("0xcf9c72f512ba521ad874c463d7492c275b897d92756e87f321902c5d188054c5"),
            0,
            32_768,
            b256!("0x783c25c7afa59e58b34a4f462241c36565542a5087b114099c4db9dd0ef6a35a"),
            None,
        ),
        (
            "I",
            1,
            2_149,
            b256!("0xed51f82be4dfbb906285369e8682adf83e21df78a2cf52e381a1c1bccae5cb06"),
            23_578_323,
            32_768,
            b256!("0x32d6db5be4a9470d0d1df1d4fb13acd340947ada12cfbd366e2f0a7ccd4ebe77"),
            Some(b256!("0x651d3dc65cdd187d9b59aa4c2847ccfa426c3ec4a7999a3404d146f0b0d626e2")),
        ),
    ] {
        let (v, bytes) = cert(vector);
        assert_eq!(v, version, "vector {vector}'s version");
        assert_eq!(keccak256(&bytes), key, "vector {vector}'s bucket key");
        if vector != "H" {
            assert_eq!(bytes.len(), len, "vector {vector}'s cert length");
        }
        let cert = CertV2::parse(version, &bytes).unwrap();
        if rbn != 0 {
            assert_eq!(cert.rbn(), rbn, "vector {vector}'s RBN");
        }
        assert_eq!(cert.commitment().length, length, "vector {vector}'s length");
        assert_eq!(cert.relay_keys(), &[0], "vector {vector}'s relays");
        assert_eq!(abi::blob_key(&cert), Some(blob_key), "vector {vector}'s blob key");
        if let Some(abi_hash) = abi_hash {
            let encoded = abi::abi_encoded_cert(&cert);
            assert_eq!(keccak256(&encoded), abi_hash, "vector {vector}'s abiEncodedCert");
            assert_eq!(&encoded[..32], &{
                let mut w = [0u8; 32];
                w[31] = 0x20;
                w
            });
            assert_eq!(&encoded[64 + 28..96], &cert.rbn().to_be_bytes());
        }
        // a cert that doesn't parse
        assert!(CertV2::parse(version, &bytes[..bytes.len() - 1]).is_err());
    }
}

fn srs64() -> Arc<Srs> {
    Arc::new(Srs::from_bytes_unchecked(include_bytes!("fixtures/g1-64.point")).unwrap())
}

#[test]
fn vector_f_commits() {
    let object = include_bytes!("fixtures/F.bin");
    assert_eq!(keccak256(object), b256!("0x446bfe26cf2e4dce1c6b2879a3b4bd3dc1b3aa2b0c328f27bb33d3de0d6ce349"));
    let evaluations = kzg::encode(object);
    let enc: Vec<u8> = evaluations.iter().flat_map(kzg::fr_bytes).collect();
    assert_eq!(keccak256(&enc), b256!("0xfa3ca86596c60057a05471e8ea192b652c43875dd4afa7fba5566431475ecb87"));
    assert_eq!(&enc[..8], &hex!("0000000007270000"));
    let blob = kzg::to_coefficients(evaluations);
    let (point, n) = kzg::payload_commitment(&srs64(), object).unwrap();
    assert_eq!(n, 64);
    let words = kzg::g1_words(&point);
    assert_eq!(words[0].to_be_bytes::<32>(), hex!("21d1803ccee182503e3f58d7a7d42b87954ceee253687ffbaa373e52cea79e6d"));
    assert_eq!(words[1].to_be_bytes::<32>(), hex!("29fceca9566b3d15a44e2517be80cdbc76b2d5372f80a829d1ad8096fed270ce"));
    let (_, bytes) = cert("F");
    let cert = CertV2::parse(2, &bytes).unwrap();
    assert_eq!(kzg::g1_point(&cert.commitment().commitment), Some(point));
    // the relay's blob is the re-encoding: its first symbol, and it decodes strictly
    let blob_bytes: Vec<u8> = blob.iter().flat_map(kzg::fr_bytes).collect();
    assert_eq!(keccak256(&blob_bytes), b256!("0x8cb0030d45aa2a537962bc2cacb35a1c532543ecb348431191dbb1453dc58d4a"));
    assert_eq!(kzg::decode_strict(blob).unwrap(), object.to_vec());
}

/// L1 answers by selector: `checkDACert` returns `status`.
#[derive(Debug)]
struct StubL1 {
    status: u8,
    calls: Mutex<Vec<Address>>,
}

#[async_trait::async_trait]
impl L1Reader for StubL1 {
    async fn call(&self, to: Address, data: Bytes, _block: Option<u64>) -> Result<Bytes, String> {
        self.calls.lock().unwrap().push(to);
        if data[..4] == hex!("9077193b") {
            let mut word = [0u8; 32];
            word[31] = self.status;
            return Ok(Bytes::copy_from_slice(&word));
        }
        Err("unexpected call".to_owned())
    }

    async fn block_number(&self) -> Result<u64, String> {
        Ok(30_000_000)
    }
}

/// A bucket holding vector F's object (and, if `wrong`, a corrupted one).
async fn bucket(wrong: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            let mut object = include_bytes!("fixtures/F.bin").to_vec();
            if wrong {
                object[100] ^= 1;
            }
            let response = if request.contains("64008b91ca8584706c1c617ad27d246e28a1d1a4493beaf1f86aef622cf603b8") {
                let mut r = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", object.len()).into_bytes();
                r.extend_from_slice(&object);
                r
            } else {
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
            };
            let _ = socket.write_all(&response).await;
        }
    });
    format!("http://{addr}/blobs/")
}

fn resolver(bucket: String, status: u8, cache: Option<std::path::PathBuf>) -> EigenDa {
    let mut config = Config::celo_mainnet(cache);
    config.bucket = bucket;
    // the relay registry isn't reachable from tests: the directory call fails, so relays are skipped
    EigenDa::new(config, Arc::new(StubL1 { status, calls: Mutex::new(vec![]) })).unwrap().with_srs(srs64())
}

#[tokio::test]
async fn vector_f_resolves() {
    let (data, inclusion) = calldata("F");
    let object = Bytes::from_static(include_bytes!("fixtures/F.bin"));
    let dir = std::env::temp_dir().join(format!("eigenda-test-{}", std::process::id()));
    let r = resolver(bucket(false).await, 1, Some(dir.clone()));
    assert_eq!(r.resolve(&data, inclusion).await, Outcome::Data(object.clone()));
    // kept: a second resolver with no bucket reads the node's copy
    let r = resolver("http://127.0.0.1:1/blobs/".to_owned(), 1, Some(dir.clone()));
    assert_eq!(r.resolve(&data, inclusion).await, Outcome::Data(object));
    let _ = std::fs::remove_dir_all(dir);

    // checkDACert: invalid drops, 0 retries
    assert_eq!(resolver(bucket(false).await, 7, None).resolve(&data, inclusion).await, Outcome::Drop(3));
    assert!(matches!(resolver(bucket(false).await, 0, None).resolve(&data, inclusion).await, Outcome::Retry(_)));
    // an object that doesn't match the commitment isn't taken (and the relays can't be asked)
    assert!(matches!(resolver(bucket(true).await, 1, None).resolve(&data, inclusion).await, Outcome::Retry(_)));
    // a cert that doesn't parse is dropped
    let mut broken = data.to_vec();
    broken.pop();
    assert_eq!(resolver(bucket(false).await, 1, None).resolve(&broken.into(), inclusion).await, Outcome::Drop(1));
    // Ethereum-DA calldata is batch data itself; short commitments skip or halt
    let r = resolver(bucket(false).await, 1, None);
    let frames = Bytes::from_static(&[0x00, 0x01, 0x02]);
    assert_eq!(r.resolve(&frames, inclusion).await, Outcome::Data(frames.clone()));
    assert_eq!(r.resolve(&Bytes::from_static(&[0x01, 0x01]), inclusion).await, Outcome::Skip);
    assert!(matches!(r.resolve(&Bytes::from_static(&[0x01, 0x01, 0x00, 0x02]), inclusion).await, Outcome::Halt(_)));
    let _ = B256::ZERO;
}
