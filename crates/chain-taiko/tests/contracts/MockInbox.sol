// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity 0.8.28;

/// Stands in for Taiko's Shasta Inbox on L1 in the driver's end-to-end test:
/// the views the driver reads (`getCoreState`, `activationTimestamp`) and a
/// `Proposed` event with the Inbox's exact ABI, emitted for a manifest blob
/// the test serves from its beacon API stub.
contract MockInbox {
    struct BlobSlice {
        bytes32[] blobHashes;
        uint24 offset;
        uint48 timestamp;
    }

    struct DerivationSource {
        bool isForcedInclusion;
        BlobSlice blobSlice;
    }

    struct CoreState {
        uint48 nextProposalId;
        uint48 lastProposalBlockId;
        uint48 lastFinalizedProposalId;
        uint48 lastFinalizedTimestamp;
        uint48 lastCheckpointTimestamp;
        bytes32 lastFinalizedBlockHash;
    }

    event Proposed(
        uint48 indexed id,
        address indexed proposer,
        bytes32 parentProposalHash,
        uint48 endOfSubmissionWindowTimestamp,
        uint8 basefeeSharingPctg,
        DerivationSource[] sources
    );

    uint48 public activationTimestamp;
    CoreState private core;

    function getCoreState() external view returns (CoreState memory) {
        return core;
    }

    /// Proposes the manifest in `blobHash` (one blob, at offset zero, posted at this block).
    function propose(bytes32 blobHash, uint8 basefeeSharingPctg) external {
        uint48 id = core.nextProposalId == 0 ? 1 : core.nextProposalId;
        DerivationSource[] memory sources = new DerivationSource[](1);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = blobHash;
        sources[0] = DerivationSource(false, BlobSlice(hashes, 0, uint48(block.timestamp)));
        core.nextProposalId = id + 1;
        core.lastProposalBlockId = uint48(block.number);
        emit Proposed(id, msg.sender, bytes32(0), 0, basefeeSharingPctg, sources);
    }

    /// Records `blockHash` as the last proof-finalized L2 block, for proposal `id`.
    function finalize(uint48 id, bytes32 blockHash) external {
        core.lastFinalizedProposalId = id;
        core.lastFinalizedTimestamp = uint48(block.timestamp);
        core.lastFinalizedBlockHash = blockHash;
    }
}
