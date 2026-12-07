//! `0x65`: a key's value in the Beacon Chain's state, proven against an app hash
//! (tendermint-rs-parlia's `lite/iavl_proof.rs`): an IAVL range proof for the store, then a
//! multistore proof for the app (until Planck; Moran refuses proofs of more than one leaf and inner
//! nodes with both children), or ICS-23 existence proofs for both (Planck, which still accepts the
//! old form, and Plato, which doesn't).
//!
//! Input: payload length (32-byte word) ‖ store name (32, NUL padded) ‖ key length (32-byte
//! word) ‖ key ‖ value length (32-byte word) ‖ value ‖ app hash (32) ‖ the proof's operations
//! (protobuf `ProofOps`). Output: a 32-byte word, 1.

use std::cmp::Ordering;

use super::*;

const META: usize = 32;
const WORD: usize = 32;
const APP_HASH_LENGTH: usize = 32;

/// Which of the precompile's versions runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Original,
    Moran,
    Planck,
    Plato,
}

struct ProofOp {
    kind: String,
    data: Vec<u8>,
}

struct KeyValueMerkleProof {
    key: Vec<u8>,
    value: Vec<u8>,
    store_name: Vec<u8>,
    app_hash: Vec<u8>,
    ops: Vec<ProofOp>,
}

fn decode_proof_ops(buf: &[u8]) -> Result<Vec<ProofOp>, Fail> {
    let mut r = Reader::new(buf);
    let mut ops = Vec::new();
    while let Some((field, wire)) = r.key()? {
        if field != 1 {
            r.skip(wire)?;
            continue;
        }
        let mut o = Reader::new(bytes_field(&mut r, wire)?);
        let mut op = ProofOp { kind: String::new(), data: Vec::new() };
        while let Some((field, wire)) = o.key()? {
            match field {
                1 => op.kind = string_field(&mut o, wire)?,
                2 => drop(bytes_field(&mut o, wire)?),
                3 => op.data = bytes_field(&mut o, wire)?.to_vec(),
                _ => o.skip(wire)?,
            }
        }
        ops.push(op);
    }
    Ok(ops)
}

fn decode_input(input: &[u8]) -> Result<KeyValueMerkleProof, Fail> {
    let len = input.len();
    if len <= WORD * 3 + APP_HASH_LENGTH {
        return Err("no enough input length");
    }
    let store_name = trim_nul(&input[..WORD]).to_vec();
    let key_length = usize::try_from(word_u64(&input[WORD..2 * WORD])).map_err(|_| "invalid input, keyLength is too long")?;
    let mut pos = 2 * WORD;
    let after_key = (2 * WORD).checked_add(key_length).ok_or("invalid input, keyLength is too long")?;
    if len <= after_key + WORD {
        return Err("invalid input, keyLength is too long");
    }
    let key = input[pos..pos + key_length].to_vec();
    pos += key_length;
    let value_length = usize::try_from(word_u64(&input[pos..pos + WORD])).map_err(|_| "invalid input, valueLength is too long")?;
    pos += WORD;
    let end = pos.checked_add(value_length).and_then(|e| e.checked_add(APP_HASH_LENGTH));
    if end.is_none_or(|end| len <= end) {
        return Err("invalid input, valueLength is too long");
    }
    let value = input[pos..pos + value_length].to_vec();
    pos += value_length;
    let app_hash = input[pos..pos + APP_HASH_LENGTH].to_vec();
    pos += APP_HASH_LENGTH;
    let ops = decode_proof_ops(&input[pos..]).map_err(|_| "Decode proof failed")?;
    Ok(KeyValueMerkleProof { key, value, store_name, app_hash, ops })
}

// The IAVL range proof (amino).

#[derive(Clone, Debug, Default)]
struct InnerNode {
    height: i32,
    size: i64,
    version: i64,
    left: Vec<u8>,
    right: Vec<u8>,
}

impl InnerNode {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut n = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                // sint32: zigzag
                1 => {
                    let raw = varint_field(&mut r, wire)? as u32;
                    n.height = ((raw >> 1) as i32) ^ -((raw & 1) as i32);
                }
                2 => n.size = varint_field(&mut r, wire)? as i64,
                3 => n.version = varint_field(&mut r, wire)? as i64,
                4 => n.left = bytes_field(&mut r, wire)?.to_vec(),
                5 => n.right = bytes_field(&mut r, wire)?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        Ok(n)
    }

    /// The node's hash over a child's: height, size and version (zigzag varints), then the two
    /// children, `left` if it's set (and `right` ignored), else the child then `right`.
    fn hash(&self, child: &Hash) -> Hash {
        let mut buf = Vec::with_capacity(100);
        put_varint(&mut buf, zigzag(i64::from(self.height)));
        put_varint(&mut buf, zigzag(self.size));
        put_varint(&mut buf, zigzag(self.version));
        let (first, second): (&[u8], &[u8]) =
            if self.left.is_empty() { (child, &self.right) } else { (&self.left, child) };
        put_varint(&mut buf, first.len() as u64);
        buf.extend_from_slice(first);
        put_varint(&mut buf, second.len() as u64);
        buf.extend_from_slice(second);
        sha256(&buf)
    }
}

#[derive(Clone, Debug, Default)]
struct Leaf {
    key: Vec<u8>,
    value_hash: Vec<u8>,
    version: i64,
}

impl Leaf {
    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut l = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => l.key = bytes_field(&mut r, wire)?.to_vec(),
                2 => l.value_hash = bytes_field(&mut r, wire)?.to_vec(),
                3 => l.version = varint_field(&mut r, wire)? as i64,
                _ => r.skip(wire)?,
            }
        }
        Ok(l)
    }

    /// Height 0, size 1, the version, the key and the value's hash.
    fn hash(&self) -> Hash {
        let mut buf = Vec::with_capacity(100);
        put_varint(&mut buf, 0);
        put_varint(&mut buf, zigzag(1));
        put_varint(&mut buf, zigzag(self.version));
        put_varint(&mut buf, self.key.len() as u64);
        buf.extend_from_slice(&self.key);
        put_varint(&mut buf, self.value_hash.len() as u64);
        buf.extend_from_slice(&self.value_hash);
        sha256(&buf)
    }
}

fn decode_path(buf: &[u8]) -> Result<Vec<InnerNode>, Fail> {
    let mut r = Reader::new(buf);
    let mut path = Vec::new();
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => path.push(InnerNode::decode(bytes_field(&mut r, wire)?)?),
            _ => r.skip(wire)?,
        }
    }
    Ok(path)
}

#[derive(Clone, Debug, Default)]
struct RangeProof {
    left_path: Vec<InnerNode>,
    inner_nodes: Vec<Vec<InnerNode>>,
    leaves: Vec<Leaf>,
}

impl RangeProof {
    /// An `IavlValueProofOp`'s data: length-delimited, its field 1 the range proof.
    fn decode_op(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::length_delimited(buf)?;
        let mut proof = None;
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => proof = Some(Self::decode(bytes_field(&mut r, wire)?)?),
                _ => r.skip(wire)?,
            }
        }
        proof.ok_or("the IAVL operation has no proof")
    }

    fn decode(buf: &[u8]) -> Result<Self, Fail> {
        let mut r = Reader::new(buf);
        let mut p = Self::default();
        while let Some((field, wire)) = r.key()? {
            match field {
                1 => p.left_path.push(InnerNode::decode(bytes_field(&mut r, wire)?)?),
                2 => p.inner_nodes.push(decode_path(bytes_field(&mut r, wire)?)?),
                3 => p.leaves.push(Leaf::decode(bytes_field(&mut r, wire)?)?),
                _ => r.skip(wire)?,
            }
        }
        Ok(p)
    }

    fn path_hash(path: &[InnerNode], leaf: &Leaf) -> Hash {
        path.iter().rev().fold(leaf.hash(), |hash, node| node.hash(&hash))
    }

    /// The port's walk (each level reusing its own remaining leaves and paths).
    fn walk(leaves: &[Leaf], innersq: &[Vec<InnerNode>], mut path: Vec<InnerNode>) -> (Result<Hash, Fail>, bool) {
        let hash = Self::path_hash(&path, &leaves[0]);
        let rest = &leaves[1..];
        if rest.is_empty() {
            return (Ok(hash), true);
        }
        while let Some(node) = path.pop() {
            if node.right.is_empty() {
                continue;
            }
            let Some((inners, rinnersq)) = innersq.split_first() else {
                return (Err("the proof has too few inner paths"), false);
            };
            let (derived, done) = Self::walk(rest, rinnersq, inners.clone());
            let derived = match derived {
                Ok(derived) => derived,
                Err(e) => return (Err(e), false),
            };
            if derived[..] != node.right[..] {
                return (Err("intermediate root hash doesn't match"), false);
            }
            if done {
                return (Ok(hash), true);
            }
        }
        (Ok(hash), false)
    }

    fn root_hash(&self) -> Result<Hash, Fail> {
        if self.leaves.is_empty() {
            return Err("no leaves");
        }
        if self.inner_nodes.len() + 1 != self.leaves.len() {
            return Err("InnerNodes vs Leaves length mismatch, leaves should be 1 more.");
        }
        match Self::walk(&self.leaves, &self.inner_nodes, self.left_path.clone()) {
            (Ok(root), true) => Ok(root),
            (Ok(_), false) => Err("left over leaves -- malformed proof"),
            (Err(e), _) => Err(e),
        }
    }

    fn verify_item(&self, key: &[u8], value: &[u8]) -> Result<(), Fail> {
        let i = match self.leaves.binary_search_by(|probe| probe.key.as_slice().cmp(key)) {
            Ok(i) | Err(i) => i,
        };
        let leaf = self.leaves.get(i).ok_or("not found by index")?;
        if leaf.key != key {
            return Err("leaf key not found in proof");
        }
        if leaf.value_hash[..] != sha256(value)[..] {
            return Err("leaf value hash not same");
        }
        Ok(())
    }

    fn verify_item_moran(&self, key: &[u8], value: &[u8]) -> Result<(), Fail> {
        if self.leaves.len() != 1 {
            return Err("range proof suspended");
        }
        if self.left_path.iter().any(|n| !n.left.is_empty() && !n.right.is_empty()) {
            return Err("both right and left hash exist!");
        }
        self.verify_item(key, value)
    }
}

// The multistore proof (amino).

struct StoreInfo {
    name: String,
    /// The store's commit id (version, hash), if it has a core.
    core: Option<Option<(i64, Vec<u8>)>>,
}

fn decode_multistore_op(buf: &[u8]) -> Result<Vec<StoreInfo>, Fail> {
    let mut r = Reader::length_delimited(buf)?;
    let mut proof = None;
    while let Some((field, wire)) = r.key()? {
        if field != 1 {
            r.skip(wire)?;
            continue;
        }
        let mut p = Reader::new(bytes_field(&mut r, wire)?);
        let mut stores = Vec::new();
        while let Some((field, wire)) = p.key()? {
            if field != 1 {
                p.skip(wire)?;
                continue;
            }
            let mut s = Reader::new(bytes_field(&mut p, wire)?);
            let mut store = StoreInfo { name: String::new(), core: None };
            while let Some((field, wire)) = s.key()? {
                match field {
                    1 => store.name = string_field(&mut s, wire)?,
                    2 => {
                        let mut c = Reader::new(bytes_field(&mut s, wire)?);
                        let mut commit = None;
                        while let Some((field, wire)) = c.key()? {
                            if field != 1 {
                                c.skip(wire)?;
                                continue;
                            }
                            let mut i = Reader::new(bytes_field(&mut c, wire)?);
                            let (mut version, mut hash) = (0i64, Vec::new());
                            while let Some((field, wire)) = i.key()? {
                                match field {
                                    1 => version = varint_field(&mut i, wire)? as i64,
                                    2 => hash = bytes_field(&mut i, wire)?.to_vec(),
                                    _ => i.skip(wire)?,
                                }
                            }
                            commit = Some((version, hash));
                        }
                        store.core = Some(commit);
                    }
                    _ => s.skip(wire)?,
                }
            }
            stores.push(store);
        }
        proof = Some(stores);
    }
    proof.ok_or("the multistore operation has no proof")
}

/// The app hash the stores make: a simple tree over (name, SHA-256 of the store's hash) pairs,
/// sorted, the store's hash being the SHA-256 of its core, amino, length-delimited.
fn multistore_root(stores: &[StoreInfo]) -> Result<Hash, Fail> {
    let mut pairs = Vec::with_capacity(stores.len());
    for store in stores {
        let core = store.core.as_ref().ok_or("a store has no core")?;
        let mut body = Vec::new();
        if let Some((version, hash)) = core {
            let mut commit = Vec::new();
            put_varint_field(&mut commit, 1, *version as u64);
            put_bytes_field(&mut commit, 2, hash);
            put_message_field(&mut body, 1, &commit);
        }
        let mut wire = Vec::with_capacity(body.len() + 1);
        put_varint(&mut wire, body.len() as u64);
        wire.extend_from_slice(&body);
        pairs.push((store.name.as_bytes().to_vec(), sha256(&sha256(&wire)).to_vec()));
    }
    pairs.sort_by(|a, b| match a.0.cmp(&b.0) {
        Ordering::Equal => a.1.cmp(&b.1),
        other => other,
    });
    let items: Vec<Vec<u8>> = pairs
        .into_iter()
        .map(|(key, value)| {
            let mut kv = Vec::new();
            put_varint(&mut kv, key.len() as u64);
            kv.extend_from_slice(&key);
            put_varint(&mut kv, value.len() as u64);
            kv.extend_from_slice(&value);
            kv
        })
        .collect();
    Ok(simple_hash(&items))
}

fn run_multistore(stores: &[StoreInfo], value: &[u8], key: &[u8]) -> Result<Hash, Fail> {
    let root = multistore_root(stores)?;
    for store in stores {
        if store.name.as_bytes() == key {
            let commit = store.core.as_ref().and_then(Option::as_ref).ok_or("a store has no commit id")?;
            return if commit.1 == value { Ok(root) } else { Err("hash mismatch for substore") };
        }
    }
    Err("key not found in multistore proof")
}

// ICS-23 existence proofs (protobuf), as ics23 0.6.0 checks them.

const SHA256: i32 = 1;
const NO_HASH: i32 = 0;
const VAR_PROTO: i32 = 1;

#[derive(Clone, Debug, Default)]
struct LeafOp {
    hash: i32,
    prehash_key: i32,
    prehash_value: i32,
    length: i32,
    prefix: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct InnerOp {
    hash: i32,
    prefix: Vec<u8>,
    suffix: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct ExistenceProof {
    key: Vec<u8>,
    value: Vec<u8>,
    leaf: Option<LeafOp>,
    path: Vec<InnerOp>,
}

/// A commitment proof: an existence proof, or which other kind it is (by field).
fn decode_commitment(buf: &[u8]) -> Result<Result<ExistenceProof, u32>, Fail> {
    let mut r = Reader::new(buf);
    let mut proof: Result<ExistenceProof, u32> = Err(0);
    while let Some((field, wire)) = r.key()? {
        match field {
            1 => {
                let mut e = Reader::new(bytes_field(&mut r, wire)?);
                // (a repeated singular message merges into the one before)
                let mut ex = proof.clone().unwrap_or_default();
                while let Some((field, wire)) = e.key()? {
                    match field {
                        1 => ex.key = bytes_field(&mut e, wire)?.to_vec(),
                        2 => ex.value = bytes_field(&mut e, wire)?.to_vec(),
                        3 => {
                            let mut l = Reader::new(bytes_field(&mut e, wire)?);
                            let mut leaf = ex.leaf.clone().unwrap_or_default();
                            while let Some((field, wire)) = l.key()? {
                                match field {
                                    1 => leaf.hash = varint_field(&mut l, wire)? as i32,
                                    2 => leaf.prehash_key = varint_field(&mut l, wire)? as i32,
                                    3 => leaf.prehash_value = varint_field(&mut l, wire)? as i32,
                                    4 => leaf.length = varint_field(&mut l, wire)? as i32,
                                    5 => leaf.prefix = bytes_field(&mut l, wire)?.to_vec(),
                                    _ => l.skip(wire)?,
                                }
                            }
                            ex.leaf = Some(leaf);
                        }
                        4 => {
                            let mut i = Reader::new(bytes_field(&mut e, wire)?);
                            let mut inner = InnerOp::default();
                            while let Some((field, wire)) = i.key()? {
                                match field {
                                    1 => inner.hash = varint_field(&mut i, wire)? as i32,
                                    2 => inner.prefix = bytes_field(&mut i, wire)?.to_vec(),
                                    3 => inner.suffix = bytes_field(&mut i, wire)?.to_vec(),
                                    _ => i.skip(wire)?,
                                }
                            }
                            ex.path.push(inner);
                        }
                        _ => e.skip(wire)?,
                    }
                }
                proof = Ok(ex);
            }
            // Non-existence, batch and compressed proofs aren't accepted (whether or not their
            // contents decode, the precompile refuses them).
            2..=4 => {
                bytes_field(&mut r, wire)?;
                proof = Err(field);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(proof)
}

fn do_hash(op: i32, data: &[u8]) -> Result<Vec<u8>, Fail> {
    // (Only SHA-256 passes the specs' checks; any other operation fails them, wherever its root
    // was computed.)
    match op {
        NO_HASH => Ok(data.to_vec()),
        SHA256 => Ok(sha256(data).to_vec()),
        _ => Err("unsupported hash operation"),
    }
}

fn prepare(prehash: i32, length: i32, data: &[u8]) -> Result<Vec<u8>, Fail> {
    if data.is_empty() {
        return Err("Input to prepare_leaf_data missing");
    }
    let hashed = do_hash(prehash, data)?;
    match length {
        0 => Ok(hashed),
        VAR_PROTO => {
            let mut out = Vec::with_capacity(hashed.len() + 2);
            put_varint(&mut out, hashed.len() as u64);
            out.extend_from_slice(&hashed);
            Ok(out)
        }
        7 if hashed.len() == 32 => Ok(hashed),
        8 if hashed.len() == 64 => Ok(hashed),
        7 | 8 => Err("Invalid length"),
        _ => Err("Unsupported LengthOp"),
    }
}

fn existence_root(proof: &ExistenceProof) -> Result<Vec<u8>, Fail> {
    if proof.key.is_empty() {
        return Err("Existence proof must have key set");
    }
    if proof.value.is_empty() {
        return Err("Existence proof must have value set");
    }
    let leaf = proof.leaf.as_ref().ok_or("No leaf operation set")?;
    let mut image = leaf.prefix.clone();
    image.extend(prepare(leaf.prehash_key, leaf.length, &proof.key)?);
    image.extend(prepare(leaf.prehash_value, leaf.length, &proof.value)?);
    let mut hash = do_hash(leaf.hash, &image)?;
    for step in &proof.path {
        if hash.is_empty() {
            return Err("Missing child hash");
        }
        let mut image = step.prefix.clone();
        image.extend_from_slice(&hash);
        image.extend_from_slice(&step.suffix);
        hash = do_hash(step.hash, &image)?;
    }
    Ok(hash)
}

/// ICS-23's IAVL spec (inner prefixes of 4 to 12 bytes, 33-byte children) or Tendermint's simple
/// one (1-byte prefixes, 32-byte children); both hash leaves SHA-256 over a `0x00` prefix, the key
/// raw and the value hashed, each length-prefixed.
struct Spec {
    min_prefix: usize,
    max_prefix: usize,
    child_size: usize,
}

const IAVL_SPEC: Spec = Spec { min_prefix: 4, max_prefix: 12, child_size: 33 };
const TENDERMINT_SPEC: Spec = Spec { min_prefix: 1, max_prefix: 1, child_size: 32 };

fn verify_existence(proof: &ExistenceProof, spec: &Spec, root: &[u8], key: &[u8], value: &[u8]) -> Result<(), Fail> {
    let leaf = proof.leaf.as_ref().ok_or("Leaf and Leaf Spec must be set")?;
    if leaf.hash != SHA256 || leaf.prehash_key != NO_HASH || leaf.prehash_value != SHA256 || leaf.length != VAR_PROTO {
        return Err("Unexpected leaf operation");
    }
    if leaf.prefix.first() != Some(&0) {
        return Err("Incorrect prefix on leaf");
    }
    for step in &proof.path {
        if step.hash != SHA256 {
            return Err("Unexpected hashOp");
        }
        if step.prefix.first() == Some(&0) {
            return Err("Inner node with leaf prefix");
        }
        // (two children: the left one's bytes may precede the child)
        if step.prefix.len() < spec.min_prefix || step.prefix.len() > spec.max_prefix + spec.child_size {
            return Err("Inner prefix too short");
        }
    }
    if proof.key != key {
        return Err("Provided key doesn't match proof");
    }
    if proof.value != value {
        return Err("Provided value doesn't match proof");
    }
    if existence_root(proof)? != root {
        return Err("Root hash doesn't match");
    }
    Ok(())
}

/// An `ics23:iavl` or `ics23:simple` operation: the root its existence proof makes, checked by
/// `verify_membership`.
fn run_commitment(op: &ProofOp, value: &[u8], key: &[u8]) -> Result<Hash, Fail> {
    let spec = match op.kind.as_str() {
        "ics23:iavl" => &IAVL_SPEC,
        "ics23:simple" => &TENDERMINT_SPEC,
        _ => return Err("unexpected ProofOp.Type"),
    };
    let existence = match decode_commitment(&op.data)? {
        Ok(existence) => existence,
        Err(0) => return Err("invalid merkle proof"),
        Err(_) => return Err("only exist proof supported"),
    };
    let root = existence_root(&existence).map_err(|_| "cannot calculate root for poof")?;
    verify_existence(&existence, spec, &root, key, value).map_err(|_| "proof cannot be verified for exsitence")?;
    root.as_slice().try_into().map_err(|_| "the root isn't 32 bytes")
}

impl KeyValueMerkleProof {
    fn validate(&self, moran: bool) -> bool {
        self.validate_iavl(moran).is_ok()
    }

    fn validate_iavl(&self, moran: bool) -> Result<(), Fail> {
        if self.value.is_empty() || self.ops.len() != 2 || self.ops[0].kind != "iavl:v" {
            return Err("unexpected operations");
        }
        let proof = RangeProof::decode_op(&self.ops[0].data)?;
        let iavl_root = proof.root_hash()?;
        if moran {
            proof.verify_item_moran(&self.key, &self.value)?;
        } else {
            proof.verify_item(&self.key, &self.value)?;
        }
        if self.ops[1].kind != "multistore" {
            return Err("unexpected operations");
        }
        let stores = decode_multistore_op(&self.ops[1].data)?;
        let root = run_multistore(&stores, &iavl_root, &self.store_name)?;
        if root[..] != self.app_hash[..] {
            return Err("app hash mismatch");
        }
        Ok(())
    }

    fn validate_ics23(&self) -> bool {
        let run = || -> Result<(), Fail> {
            if self.value.is_empty() || self.ops.len() != 2 || self.ops[0].kind != "ics23:iavl" {
                return Err("unexpected operations");
            }
            let iavl_root = run_commitment(&self.ops[0], &self.value, &self.key)?;
            if self.ops[1].kind != "ics23:simple" {
                return Err("unexpected operations");
            }
            let root = run_commitment(&self.ops[1], &iavl_root, &self.store_name)?;
            if root[..] != self.app_hash[..] {
                return Err("app hash mismatch");
            }
            Ok(())
        };
        run().is_ok()
    }
}

/// The precompile's work: its 32-byte answer, or why the proof is refused.
pub fn execute(input: &[u8], version: Version) -> Result<[u8; 32], Fail> {
    if input.len() <= META {
        return Err("invalid input: input should include 32 bytes payload length and payload");
    }
    let payload = word_u64(&input[..META]);
    if input.len() as u64 != payload.wrapping_add(META as u64) {
        return Err("invalid input: input size do not match");
    }
    let proof = decode_input(&input[META..])?;
    let valid = match version {
        Version::Plato => proof.validate_ics23(),
        Version::Planck => proof.validate_ics23() || proof.validate(true),
        Version::Moran => proof.validate(true),
        Version::Original => proof.validate(false),
    };
    if !valid {
        return Err("invalid merkle proof");
    }
    let mut out = [0u8; 32];
    out[31] = 1;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// reth-bsc's vectors (bsc's): Beacon Chain packages' proofs, the October 2022 exploit's two
    /// forged ones (valid before Moran, refused after), and ICS-23 proofs.
    #[test]
    fn reth_bsc_s_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/lightclient-vectors.json")).unwrap();
        for vector in vectors["iavl"].as_array().unwrap() {
            let input = alloy_primitives::hex::decode(vector["input"].as_str().unwrap()).unwrap();
            for expect in vector["expect"].as_array().unwrap() {
                let version = match expect["version"].as_str().unwrap() {
                    "Original" => Version::Original,
                    "Moran" => Version::Moran,
                    "Planck" => Version::Planck,
                    _ => Version::Plato,
                };
                let outcome = execute(&input, version);
                match expect["outcome"].as_str().unwrap() {
                    "ok" => assert_eq!(outcome.map(|o| o[31]), Ok(1), "{} under {version:?}", vector["name"]),
                    _ => assert!(outcome.is_err(), "{} under {version:?}", vector["name"]),
                }
            }
        }
    }

    #[test]
    fn a_tampered_proof_fails() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/lightclient-vectors.json")).unwrap();
        let mut input = alloy_primitives::hex::decode(vectors["iavl"][0]["input"].as_str().unwrap()).unwrap();
        assert!(execute(&input, Version::Original).is_ok());
        let at = input.len() - 40;
        input[at] ^= 1;
        assert!(execute(&input, Version::Original).is_err());
    }
}
