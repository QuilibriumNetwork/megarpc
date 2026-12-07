//! The spend statement and its zero-knowledge STARK (Plonky3's uni-STARK with hiding FRI).
//!
//! Statement, for public `nullifier` and `root`: the prover knows a secret `s` and a path such
//! that `nullifier = H(s, NULLIFIER_TAG)` and `H(s, LEAF_TAG)` is a leaf the path leads from to
//! `root`.
//!
//! Trace: one Poseidon2 permutation per row (Plonky3's Poseidon2 AIR on the first columns), then
//! a direction bit and a sibling. Row 0 computes the nullifier, row 1 the leaf (from the same
//! secret), rows 2..=TREE_DEPTH + 1 the path's nodes, and the remaining rows are padding
//! permutations. Which row does what is fixed, so it is given by periodic columns whose period
//! is the trace's height.

use std::borrow::Borrow;
use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    KOALABEAR_POSEIDON2_RC_16_INTERNAL, Poseidon2KoalaBear,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2::ExternalLayerConstants;
use p3_poseidon2_air::{Poseidon2Air, Poseidon2Cols, RoundConstants, generate_trace_rows, num_cols};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{StarkConfig, SubAirBuilder};
use rand_p3::SeedableRng;
use rand_p3::rngs::StdRng;

use crate::hash::{DIGEST_ELEMS, F, LEAF_TAG, NULLIFIER_TAG, node_input, permutation, tagged_input, truncated};
use crate::tree::TREE_DEPTH;

const WIDTH: usize = 16;
const SBOX_DEGREE: u64 = 3;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16;

type P2Air =
    Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;
type P2Cols<T> = Poseidon2Cols<T, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>;

/// Columns of the Poseidon2 sub-trace.
const P2_COLS: usize = num_cols::<WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>();
const BIT: usize = P2_COLS;
const SIBLING: usize = P2_COLS + 1;
const COLS: usize = SIBLING + DIGEST_ELEMS;

/// FRI queries.
pub(crate) const NUM_QUERIES: usize = 44;
/// log2 of the FRI blowup.
pub(crate) const LOG_BLOWUP: usize = 3;
/// Proof-of-work bits before the query phase.
pub(crate) const QUERY_POW_BITS: usize = 16;
/// The challenge field's degree over KoalaBear.
pub(crate) const EXTENSION_DEGREE: usize = 5;
/// Random codewords masking the extension-field batching (at least the extension degree).
const RANDOM_CODEWORDS: usize = EXTENSION_DEGREE;
/// Trace height: the hiding budget needs at least 2 * (queries + degree * 2 opening points) rows.
pub(crate) const ROWS: usize = (2 * (NUM_QUERIES + EXTENSION_DEGREE * 2)).next_power_of_two();

const _: () = assert!(ROWS >= TREE_DEPTH + 2, "the statement fits the trace");

/// Public values: the nullifier, then the root.
pub(crate) const PUBLIC_VALUES: usize = 2 * DIGEST_ELEMS;

/// Periodic selector columns (period = the trace's height).
#[derive(Clone, Copy)]
enum Sel {
    /// Row 0: the nullifier.
    Nullifier = 0,
    /// Row 1: the leaf.
    Leaf,
    /// Rows 1..=TREE_DEPTH: the next row is a node fed by this row's output.
    Feeds,
    /// Rows 2..=TREE_DEPTH + 1: a node.
    Node,
    /// Row TREE_DEPTH + 1: the root.
    Root,
}
const SELECTORS: usize = 5;

pub(crate) type Challenge = QuinticTrinomialExtensionField<F>;
type Perm = Poseidon2KoalaBear<16>;
type Hasher = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compressor = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs = MerkleTreeHidingMmcs<<F as Field>::Packing, <F as Field>::Packing, Hasher, Compressor, StdRng, 2, 8, 4>;
type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
type Dft = Radix2DitParallel<F>;
type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = DuplexChallenger<F, Perm, 16, 8>;
pub(crate) type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// The FRI parameters (shared by prover and verifier).
pub(crate) fn fri_parameters<M>(mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs,
    }
}

/// A configuration whose hiding randomness comes from `seed` (the prover's must be fresh and
/// unpredictable; the verifier's is unused).
pub(crate) fn config(seed: [u8; 32]) -> Config {
    let perm = permutation().clone();
    let mut rng = StdRng::from_seed(seed);
    let mmcs_rng = StdRng::from_rng(&mut rng);
    let val_mmcs = ValMmcs::new(Hasher::new(perm.clone()), Compressor::new(perm.clone()), 0, mmcs_rng);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_parameters(challenge_mmcs), RANDOM_CODEWORDS, rng);
    Config::new(pcs, Challenger::new(perm))
}

/// The spend statement's AIR.
pub(crate) struct SpendAir {
    p2: P2Air,
    constants: RoundConstants<F, WIDTH, HALF_FULL, PARTIAL>,
    periodic: Vec<Vec<F>>,
}

impl SpendAir {
    pub(crate) fn new() -> Self {
        let constants = RoundConstants::try_from_layers(
            &ExternalLayerConstants::new(
                KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.to_vec(),
                KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.to_vec(),
            ),
            &KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        )
        .expect("Plonky3's published constants have the permutation's shape");
        let column = |f: &dyn Fn(usize) -> bool| -> Vec<F> { (0..ROWS).map(|r| F::from_bool(f(r))).collect() };
        let mut periodic = vec![Vec::new(); SELECTORS];
        periodic[Sel::Nullifier as usize] = column(&|r| r == 0);
        periodic[Sel::Leaf as usize] = column(&|r| r == 1);
        periodic[Sel::Feeds as usize] = column(&|r| (1..=TREE_DEPTH).contains(&r));
        periodic[Sel::Node as usize] = column(&|r| (2..=TREE_DEPTH + 1).contains(&r));
        periodic[Sel::Root as usize] = column(&|r| r == TREE_DEPTH + 1);
        Self { p2: P2Air::new(constants.clone()), constants, periodic }
    }

    /// The trace for a spend: `secret`, the leaf's `siblings` and position bits.
    pub(crate) fn trace(
        &self,
        secret: &[F; DIGEST_ELEMS],
        siblings: &[[F; DIGEST_ELEMS]],
        index: u32,
    ) -> RowMajorMatrix<F> {
        let mut inputs = Vec::with_capacity(ROWS);
        let mut bits = vec![F::ZERO; ROWS];
        let mut sibling_cols = vec![[F::ZERO; DIGEST_ELEMS]; ROWS];
        inputs.push(tagged_input(secret, NULLIFIER_TAG));
        let leaf_input = tagged_input(secret, LEAF_TAG);
        inputs.push(leaf_input);
        let mut node = truncated(leaf_input);
        for (level, sibling) in siblings.iter().enumerate() {
            let right = (index >> level) & 1 == 1;
            let input = if right { node_input(sibling, &node) } else { node_input(&node, sibling) };
            let row = inputs.len();
            bits[row] = F::from_bool(right);
            sibling_cols[row] = *sibling;
            inputs.push(input);
            node = truncated(input);
        }
        while inputs.len() < ROWS {
            inputs.push([F::ZERO; WIDTH]);
        }
        let p2 = generate_trace_rows::<
            F,
            GenericPoseidon2LinearLayersKoalaBear,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL,
            PARTIAL,
        >(inputs, &self.constants, 0);
        let mut values = Vec::with_capacity(ROWS * COLS);
        for (r, row) in p2.values.as_chunks::<P2_COLS>().0.iter().enumerate() {
            values.extend_from_slice(row);
            values.push(bits[r]);
            values.extend_from_slice(&sibling_cols[r]);
        }
        RowMajorMatrix::new(values, COLS)
    }
}

impl BaseAir<F> for SpendAir {
    fn width(&self) -> usize {
        COLS
    }

    fn num_periodic_columns(&self) -> usize {
        SELECTORS
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUES
    }
}

/// The permutation's output (its first `DIGEST_ELEMS` elements) in a row.
fn output<T: Copy>(cols: &P2Cols<T>) -> [T; DIGEST_ELEMS] {
    let post = &cols.ending_full_rounds[HALF_FULL - 1].post;
    std::array::from_fn(|i| post[i])
}

impl<AB: AirBuilder<F = F>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        // every row is a valid permutation
        {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, 0..P2_COLS);
            self.p2.eval(&mut sub);
        }
        let (local, next) = {
            let main = builder.main();
            (main.current_slice().to_vec(), main.next_slice().to_vec())
        };
        let lp: &P2Cols<AB::Var> = local[..P2_COLS].borrow();
        let np: &P2Cols<AB::Var> = next[..P2_COLS].borrow();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let sel: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let sel = |s: Sel| sel[s as usize].clone();
        let out = output(lp);

        // the nullifier: H(s, NULLIFIER_TAG)
        for i in 0..DIGEST_ELEMS {
            builder.assert_zero(sel(Sel::Nullifier) * (out[i].into() - public[i].clone()));
            let tag = if i == 0 { AB::Expr::from_u32(NULLIFIER_TAG) } else { AB::Expr::ZERO };
            builder.assert_zero(sel(Sel::Nullifier) * (lp.inputs[DIGEST_ELEMS + i].into() - tag));
            // the leaf row hashes the same secret
            builder.assert_zero(sel(Sel::Nullifier) * (np.inputs[i].into() - lp.inputs[i].into()));
        }
        // the leaf: H(s, LEAF_TAG)
        for i in 0..DIGEST_ELEMS {
            let tag = if i == 0 { AB::Expr::from_u32(LEAF_TAG) } else { AB::Expr::ZERO };
            builder.assert_zero(sel(Sel::Leaf) * (lp.inputs[DIGEST_ELEMS + i].into() - tag));
        }
        // each node hashes the previous output with its sibling, in the order its bit says
        let bit: AB::Expr = local[BIT].into();
        builder.assert_zero(sel(Sel::Node) * bit.clone() * (AB::Expr::ONE - bit));
        let next_bit: AB::Expr = next[BIT].into();
        for i in 0..DIGEST_ELEMS {
            let prev: AB::Expr = out[i].into();
            let sibling: AB::Expr = next[SIBLING + i].into();
            let left = prev.clone() + next_bit.clone() * (sibling.clone() - prev.clone());
            let right = sibling.clone() + next_bit.clone() * (prev - sibling);
            builder.assert_zero(sel(Sel::Feeds) * (np.inputs[i].into() - left));
            builder.assert_zero(sel(Sel::Feeds) * (np.inputs[DIGEST_ELEMS + i].into() - right));
        }
        // the last node is the root
        for i in 0..DIGEST_ELEMS {
            builder.assert_zero(sel(Sel::Root) * (out[i].into() - public[DIGEST_ELEMS + i].clone()));
        }
    }
}
