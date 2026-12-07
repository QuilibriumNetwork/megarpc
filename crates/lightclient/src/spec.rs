//! Beacon chain presets beyond Helios's own.

use helios_consensus_core::consensus_spec::ConsensusSpec;
use serde::{Deserialize, Serialize};

/// Gnosis's beacon chain preset: 16-slot epochs and 512-epoch sync
/// committee periods (from gnosischain/configs `presets/gnosis`); the
/// other limits are mainnet's except eight withdrawals per payload.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct GnosisConsensusSpec;

impl ConsensusSpec for GnosisConsensusSpec {
    type MaxProposerSlashings = typenum::U16;
    type MaxAttesterSlashings = typenum::U2;
    type MaxAttesterSlashingsElectra = typenum::U1;
    type MaxAttestations = typenum::U128;
    type MaxAttestationsElectra = typenum::U8;
    type MaxCommitteesPerSlot = typenum::U64;
    type MaxValidatorsPerSlot = typenum::U131072;
    type MaxDeposits = typenum::U16;
    type MaxVoluntaryExits = typenum::U16;
    type MaxBlsToExecutionChanged = typenum::U16;
    type MaxBlobKzgCommitments = typenum::U4096;
    type MaxWithdrawals = typenum::U8;
    type MaxValidatorsPerCommittee = typenum::U2048;
    type SlotsPerEpoch = typenum::U16;
    type EpochsPerSyncCommitteePeriod = typenum::U512;
    type SyncCommitteeSize = typenum::U512;
    type MaxDepositRequests = typenum::U8192;
    type MaxWithdrawalRequests = typenum::U16;
    type MaxConsolidationRequests = typenum::U2;
}
