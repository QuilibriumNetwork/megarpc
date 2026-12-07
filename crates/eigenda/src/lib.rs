//! Celo's batch data from EigenDA certificates: a batcher transaction's alt-DA commitment resolves
//! to the batch data the OP pipeline consumes, a drop, a retry or a halt, exactly as Celo's op-node
//! with eigenda-proxy v2.6.0 decides.
//!
//! - [`cert`]: commitments and certificates over a strict RLP reader ([`rlp`]).
//! - [`abi`]: `checkDACert`'s input, the relays' blob key, V1's metadata hash and Merkle proof.
//! - [`kzg`]: EigenDA's SRS, blob encoding and decoding, and the KZG commitment check.
//! - [`resolver`]: resolving a commitment, over the node's own copies, the public bucket and the
//!   relays, with L1 reads through [`resolver::L1Reader`].

pub mod abi;
pub mod cert;
pub mod kzg;
pub mod resolver;
pub mod rlp;

pub use resolver::{Config, EigenDa, L1Reader, Outcome};
