//! Embeds the system contracts' bytecodes (`system_contracts/<fork>/<network>/<contract>`, hex, as
//! reth-bsc ships them) as a table the crate looks up by (fork, network, contract).

use std::fmt::Write as _;
use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("system_contracts");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut entries = Vec::new();
    for fork in std::fs::read_dir(&root).expect("system_contracts exists") {
        let fork = fork.expect("readable").path();
        if !fork.is_dir() {
            continue;
        }
        for network in std::fs::read_dir(&fork).expect("readable") {
            let network = network.expect("readable").path();
            for contract in std::fs::read_dir(&network).expect("readable") {
                let contract = contract.expect("readable").path();
                let name = |p: &Path| p.file_name().expect("named").to_string_lossy().into_owned();
                entries.push((name(&fork), name(&network), name(&contract), contract.display().to_string()));
            }
        }
    }
    entries.sort();
    let mut code = String::from("/// (fork, network, contract, hex bytecode), sorted.\npub(crate) static EMBEDDED: &[(&str, &str, &str, &str)] = &[\n");
    for (fork, network, contract, path) in &entries {
        writeln!(code, "    ({fork:?}, {network:?}, {contract:?}, include_str!({path:?})),").expect("string");
    }
    code.push_str("];\n");
    let out = Path::new(&std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("system_contracts.rs");
    std::fs::write(out, code).expect("writable");
}
