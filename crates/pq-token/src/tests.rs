use rand::{RngCore, SeedableRng};

use super::*;

fn randomness(rng: &mut impl RngCore) -> [u8; 32] {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    seed
}

fn issued(rng: &mut impl RngCore, n: usize) -> (Vec<Secret>, Tree) {
    let secrets: Vec<Secret> = (0..n).map(|_| Secret::from_randomness(randomness(rng))).collect();
    let tree = Tree::from_leaves(secrets.iter().map(Secret::leaf)).unwrap();
    (secrets, tree)
}

#[test]
fn a_spend_verifies_and_reveals_only_its_nullifier_and_root() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(5);
    let (secrets, tree) = issued(&mut rng, 9);
    let root = tree.root();
    for i in [0usize, 5, 8] {
        let spend = prove(&secrets[i], &tree.path(i as u32).unwrap(), &root, randomness(&mut rng)).unwrap();
        assert_eq!(spend.nullifier, secrets[i].nullifier());
        assert_eq!(spend.root, root);
        verify(&spend).unwrap();
        // nothing in the proof's bytes is the leaf, the secret or the leaf's index
        let leaf = secrets[i].leaf().to_bytes();
        let secret = secrets[i].to_bytes();
        assert!(!spend.proof.windows(32).any(|w| w == leaf || w == secret));
    }
}

#[test]
fn a_spend_is_bound_to_its_nullifier_and_root() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(6);
    let (secrets, tree) = issued(&mut rng, 4);
    let root = tree.root();
    let spend = prove(&secrets[2], &tree.path(2).unwrap(), &root, randomness(&mut rng)).unwrap();
    // another token's nullifier with this proof
    let mut stolen = spend.clone();
    stolen.nullifier = secrets[1].nullifier();
    assert!(verify(&stolen).is_err());
    // another root
    let mut moved = spend.clone();
    moved.root = Tree::from_leaves([secrets[2].leaf()]).unwrap().root();
    assert!(verify(&moved).is_err());
    // a corrupted proof
    let mut corrupted = spend.clone();
    let mid = corrupted.proof.len() / 2;
    corrupted.proof[mid] ^= 1;
    assert!(verify(&corrupted).is_err());
    // a secret not in the tree can't be proved
    let outsider = Secret::from_randomness(randomness(&mut rng));
    assert!(matches!(prove(&outsider, &tree.path(2).unwrap(), &root, randomness(&mut rng)), Err(Error::NotInTree)));
}

#[test]
fn two_spends_of_one_token_share_a_nullifier_and_nothing_else() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let (secrets, tree) = issued(&mut rng, 3);
    let path = tree.path(1).unwrap();
    let a = prove(&secrets[1], &path, &tree.root(), randomness(&mut rng)).unwrap();
    let b = prove(&secrets[1], &path, &tree.root(), randomness(&mut rng)).unwrap();
    assert_eq!(a.nullifier, b.nullifier, "the double spend is detectable");
    assert_ne!(a.proof, b.proof, "the proofs are freshly blinded");
}

#[test]
fn the_air_matches_the_native_hash() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(8);
    let (secrets, tree) = issued(&mut rng, 2);
    let path = tree.path(1).unwrap();
    let siblings: Vec<_> = path.siblings.iter().map(Digest::elems).collect();
    let trace = air().trace(&secrets[1].0, &siblings, 1);
    let public = public_values(&secrets[1].nullifier(), &tree.root());
    // every constraint holds on the honest trace
    p3_air::check_constraints(air(), &trace, &public);
}
