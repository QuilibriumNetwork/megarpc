//! The private query layer rests only on lattices and hashes: no crate on its paths (server,
//! client, WebAssembly build, local proxy, phone library) implements an elliptic-curve, RSA or
//! pairing scheme.
//!
//! One exception, by design: the direct HTTP transport (testing, refused unless allowed) speaks TLS
//! through rustls on aws-lc-rs, whose key exchanges are classical or hybrid. Nothing relies on it:
//! requests are sealed with ML-KEM-768 and answers checked against ML-DSA-65 signatures whatever
//! carries them.

use std::process::Command;

/// Crates implementing classical public-key cryptography.
const BANNED: &[&str] = &[
    "k256",
    "p256",
    "p384",
    "p521",
    "secp256k1",
    "secp256k1-sys",
    "libsecp256k1",
    "ecdsa",
    "elliptic-curve",
    "primeorder",
    "ed25519",
    "ed25519-dalek",
    "ed448-goldilocks",
    "x25519-dalek",
    "curve25519-dalek",
    "schnorrkel",
    "rsa",
    "bls12_381",
    "blst",
    "pairing",
    "group",
    "ff",
    "ark-ec",
    "ark-bn254",
    "ark-bls12-381",
    "pasta_curves",
    "jubjub",
];

const LAYER: &[&str] = &[
    "megarpc-pir",
    "megarpc-pq-token",
    "megarpc-private-proto",
    "megarpc-private-client",
    "megarpc-private-wasm",
    "megarpc-private",
    "megarpc-private-proxy",
    "megarpc-private-mobile",
];

#[test]
fn the_private_layer_has_no_classical_public_key_crypto() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    for package in LAYER {
        let out = Command::new(&cargo)
            .args(["tree", "-p", package, "-e", "normal", "--prefix", "none", "--target", "all", "--offline"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo tree runs");
        assert!(out.status.success(), "cargo tree -p {package}: {}", String::from_utf8_lossy(&out.stderr));
        let tree = String::from_utf8(out.stdout).unwrap();
        let names: std::collections::BTreeSet<&str> =
            tree.lines().filter_map(|l| l.split_whitespace().next()).collect();
        assert!(names.len() > 5, "{package}'s tree is empty?");
        let found: Vec<&&str> = BANNED.iter().filter(|b| names.contains(**b)).collect();
        assert!(found.is_empty(), "{package} depends on {found:?}");
    }
}

/// The client side, Apache-2.0 so wallets and SDKs can embed it.
const CLIENT: &[&str] = &[
    "megarpc-pir",
    "megarpc-pq-token",
    "megarpc-private-proto",
    "megarpc-private-client",
    "megarpc-private-wasm",
    "megarpc-private-mobile",
    "megarpc-private-proxy",
];

#[test]
fn the_client_side_is_apache_and_links_no_agpl_crate() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    for package in CLIENT {
        let out = Command::new(&cargo)
            .args(["tree", "-p", package, "-e", "normal", "--prefix", "none", "--target", "all", "--offline"])
            .args(["--format", "{p} {l}"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo tree runs");
        assert!(out.status.success(), "cargo tree -p {package}: {}", String::from_utf8_lossy(&out.stderr));
        let tree = String::from_utf8(out.stdout).unwrap();
        for line in tree.lines() {
            let name = line.split_whitespace().next().unwrap_or_default();
            if name.starts_with("megarpc") {
                assert!(CLIENT.contains(&name), "{package} links {name}, which isn't on the client side");
                assert!(line.ends_with(" Apache-2.0"), "{name} isn't Apache-2.0: {line}");
            }
            assert!(!line.contains("AGPL") && !line.contains("GPL-3"), "{package} links {line}");
        }
    }
}
