//! Each ArbOS precompile's methods (Nitro v2.0.8 `precompiles/Arb*.go`, interfaces from its
//! `contracts/src/precompiles`).

use alloy_primitives::{Address, B256, Bytes, I256, U256, address};
use alloy_sol_types::{SolCall, SolError, sol};

use super::{Call, Contract, Method, Purity};
use crate::arbos::pricing::{BATCH_POSTER_ADDRESS, L1_PRICER_FUNDS_POOL_ADDRESS, TX_DATA_NON_ZERO_GAS};
use crate::arbos::retryables::RETRYABLE_LIFETIME_SECONDS;
use crate::arbos::storage::{STORAGE_READ_COST, STORAGE_WRITE_COST};
use crate::arbos::{ArbError, Res};
use crate::precompiles::*;
use crate::tx::ARBOS_ADDRESS;

sol! {
    /// ArbOS 60's multi-gas constraints (`ArbMultiGasConstraintsTypes`).
    struct WeightedResource {
        uint8 resource;
        uint64 weight;
    }

    struct ResourceConstraint {
        WeightedResource[] resources;
        uint32 adjustmentWindowSecs;
        uint64 targetPerSec;
        uint64 backlog;
    }

    interface ArbSys {
        function arbBlockNumber() external view returns (uint256);
        function arbBlockHash(uint256 arbBlockNum) external view returns (bytes32);
        /// ArbOS 11 on: an `arbBlockHash` out of range (selector 0xd5dc642d).
        error InvalidBlockNumber(uint256 requested, uint256 current);
        function arbChainID() external view returns (uint256);
        function arbOSVersion() external view returns (uint256);
        function getStorageGasAvailable() external view returns (uint256);
        function isTopLevelCall() external view returns (bool);
        function mapL1SenderContractAddressToL2Alias(address sender, address unused) external pure returns (address);
        function wasMyCallersAddressAliased() external view returns (bool);
        function myCallersAddressWithoutAliasing() external view returns (address);
        function withdrawEth(address destination) external payable returns (uint256);
        function sendTxToL1(address destination, bytes calldata data) external payable returns (uint256);
        function sendMerkleTreeState() external view returns (uint256 size, bytes32 root, bytes32[] memory partials);
        event L2ToL1Tx(
            address caller,
            address indexed destination,
            uint256 indexed hash,
            uint256 indexed position,
            uint256 arbBlockNum,
            uint256 ethBlockNum,
            uint256 timestamp,
            uint256 callvalue,
            bytes data
        );
        event SendMerkleUpdate(uint256 indexed reserved, bytes32 indexed hash, uint256 indexed position);
    }

    interface ArbInfo {
        function getBalance(address account) external view returns (uint256);
        function getCode(address account) external view returns (bytes memory);
    }

    interface ArbAddressTable {
        function addressExists(address addr) external view returns (bool);
        function compress(address addr) external returns (bytes memory);
        function decompress(bytes calldata buf, uint256 offset) external view returns (address, uint256);
        function lookup(address addr) external view returns (uint256);
        function lookupIndex(uint256 index) external view returns (address);
        function register(address addr) external returns (uint256);
        function size() external view returns (uint256);
    }

    interface ArbFunctionTable {
        function upload(bytes calldata buf) external;
        function size(address addr) external view returns (uint256);
        function get(address addr, uint256 index) external view returns (uint256, bool, uint256);
    }

    interface ArbosTest {
        function burnArbGas(uint256 gasAmount) external pure;
    }

    interface ArbOwnerPublic {
        function isChainOwner(address addr) external view returns (bool);
        function getAllChainOwners() external view returns (address[] memory);
        function getNetworkFeeAccount() external view returns (address);
        function getInfraFeeAccount() external view returns (address);
        // ArbOS 20 on.
        function getBrotliCompressionLevel() external view returns (uint64);
        function getScheduledUpgrade() external view returns (uint64 arbosVersion, uint64 scheduledForTimestamp);
        // ArbOS 11 on.
        function rectifyChainOwner(address ownerToRectify) external;
        // ArbOS 40 and 41 on.
        function isCalldataPriceIncreaseEnabled() external view returns (bool);
        function isNativeTokenOwner(address addr) external view returns (bool);
        function getAllNativeTokenOwners() external view returns (address[] memory);
        // ArbOS 50 on.
        function getParentGasFloorPerToken() external view returns (uint64);
        function getNativeTokenManagementFrom() external view returns (uint64);
        // ArbOS 60 on.
        function getTransactionFilteringFrom() external view returns (uint64);
        function isTransactionFilterer(address filterer) external view returns (bool);
        function getAllTransactionFilterers() external view returns (address[] memory);
        function getFilteredFundsRecipient() external view returns (address);
        function getCollectTips() external view returns (bool);
        // ArbOS 60 on.
        function getMaxStylusContractFragments() external view returns (uint8);
        event ChainOwnerRectified(address rectifiedOwner);
    }

    interface ArbGasInfo {
        function getPricesInWeiWithAggregator(address aggregator)
            external view returns (uint256, uint256, uint256, uint256, uint256, uint256);
        function getPricesInWei() external view returns (uint256, uint256, uint256, uint256, uint256, uint256);
        function getPricesInArbGasWithAggregator(address aggregator) external view returns (uint256, uint256, uint256);
        function getPricesInArbGas() external view returns (uint256, uint256, uint256);
        function getGasAccountingParams() external view returns (uint256, uint256, uint256);
        function getMinimumGasPrice() external view returns (uint256);
        function getL1BaseFeeEstimate() external view returns (uint256);
        function getL1BaseFeeEstimateInertia() external view returns (uint64);
        function getL1GasPriceEstimate() external view returns (uint256);
        function getCurrentTxL1GasFees() external view returns (uint256);
        function getGasBacklog() external view returns (uint64);
        function getPricingInertia() external view returns (uint64);
        function getGasBacklogTolerance() external view returns (uint64);
        function getL1PricingSurplus() external view returns (int256);
        function getPerBatchGasCharge() external view returns (int64);
        function getAmortizedCostCapBips() external view returns (uint64);
        // ArbOS 10 on.
        function getL1FeesAvailable() external view returns (uint256);
        // ArbOS 11 on.
        function getL1RewardRate() external view returns (uint64);
        function getL1RewardRecipient() external view returns (address);
        // ArbOS 20 on.
        function getL1PricingEquilibrationUnits() external view returns (uint256);
        function getLastL1PricingUpdateTime() external view returns (uint64);
        function getL1PricingFundsDueForRewards() external view returns (int256);
        function getL1PricingUnitsSinceUpdate() external view returns (uint64);
        function getLastL1PricingSurplus() external view returns (int256);
        // ArbOS 50 on.
        function getMaxTxGasLimit() external view returns (uint256);
        function getMaxBlockGasLimit() external view returns (uint64);
        function getGasPricingConstraints() external view returns (uint64[3][] memory);
        // ArbOS 60 on.
        function getMultiGasPricingConstraints() external view returns (ResourceConstraint[] memory);
        function getMultiGasBaseFee() external view returns (uint256[] memory);
    }

    interface ArbAggregator {
        function getPreferredAggregator(address addr) external view returns (address, bool);
        function getDefaultAggregator() external view returns (address);
        function getBatchPosters() external view returns (address[] memory);
        function addBatchPoster(address newBatchPoster) external;
        function getFeeCollector(address batchPoster) external view returns (address);
        function setFeeCollector(address batchPoster, address newFeeCollector) external;
        function getTxBaseFee(address aggregator) external view returns (uint256);
        function setTxBaseFee(address aggregator, uint256 feeInL1Gas) external;
    }

    interface ArbRetryableTx {
        function redeem(bytes32 ticketId) external returns (bytes32);
        function getLifetime() external view returns (uint256);
        function getTimeout(bytes32 ticketId) external view returns (uint256);
        function keepalive(bytes32 ticketId) external returns (uint256);
        function getBeneficiary(bytes32 ticketId) external view returns (address);
        function cancel(bytes32 ticketId) external;
        function getCurrentRedeemer() external view returns (address);
        function submitRetryable(
            bytes32 requestId,
            uint256 l1BaseFee,
            uint256 deposit,
            uint256 callvalue,
            uint256 gasFeeCap,
            uint64 gasLimit,
            uint256 maxSubmissionFee,
            address feeRefundAddress,
            address beneficiary,
            address retryTo,
            bytes calldata retryData
        ) external;
        event LifetimeExtended(bytes32 indexed ticketId, uint256 newTimeout);
        event RedeemScheduled(
            bytes32 indexed ticketId,
            bytes32 indexed retryTxHash,
            uint64 indexed sequenceNum,
            uint64 donatedGas,
            address gasDonor,
            uint256 maxRefund,
            uint256 submissionFeeRefund
        );
        event Canceled(bytes32 indexed ticketId);
        error NoTicketWithID();
        error NotCallable();
    }

    interface ArbStatistics {
        function getStats() external view returns (uint256, uint256, uint256, uint256, uint256, uint256);
    }

    interface ArbOwner {
        function addChainOwner(address newOwner) external;
        function removeChainOwner(address ownerToRemove) external;
        function isChainOwner(address addr) external view returns (bool);
        function getAllChainOwners() external view returns (address[] memory);
        function setL1BaseFeeEstimateInertia(uint64 inertia) external;
        function setL2BaseFee(uint256 priceInWei) external;
        function setMinimumL2BaseFee(uint256 priceInWei) external;
        function setSpeedLimit(uint64 limit) external;
        function setMaxTxGasLimit(uint64 limit) external;
        function setL2GasPricingInertia(uint64 sec) external;
        function setL2GasBacklogTolerance(uint64 sec) external;
        function getNetworkFeeAccount() external view returns (address);
        function getInfraFeeAccount() external view returns (address);
        function setNetworkFeeAccount(address newNetworkFeeAccount) external;
        function setInfraFeeAccount(address newInfraFeeAccount) external;
        function scheduleArbOSUpgrade(uint64 newVersion, uint64 timestamp) external;
        function setL1PricingEquilibrationUnits(uint256 equilibrationUnits) external;
        function setL1PricingInertia(uint64 inertia) external;
        function setL1PricingRewardRecipient(address recipient) external;
        function setL1PricingRewardRate(uint64 weiPerUnit) external;
        function setL1PricePerUnit(uint256 pricePerUnit) external;
        function setPerBatchGasCharge(int64 cost) external;
        function setAmortizedCostCapBips(uint64 cap) external;
        // Stylus.
        function setInkPrice(uint32 price) external;
        function setWasmMaxStackDepth(uint32 depth) external;
        function setWasmFreePages(uint16 pages) external;
        function setWasmPageGas(uint16 gas) external;
        function setWasmPageLimit(uint16 limit) external;
        function setWasmMinInitGas(uint8 gas, uint16 cached) external;
        function setWasmInitCostScalar(uint64 percent) external;
        function setWasmExpiryDays(uint16 _days) external;
        function setWasmKeepaliveDays(uint16 _days) external;
        function setWasmBlockCacheSize(uint16 count) external;
        function addWasmCacheManager(address manager) external;
        function removeWasmCacheManager(address manager) external;
        function setWasmMaxSize(uint32 size) external;
        function setWasmActivationGas(uint64 gas) external;
        function setMaxStylusContractFragments(uint8 count) external;
        // ArbOS 40 and 41 on.
        function setCalldataPriceIncrease(bool enable) external;
        function setNativeTokenManagementFrom(uint64 timestamp) external;
        function addNativeTokenOwner(address newOwner) external;
        function removeNativeTokenOwner(address ownerToRemove) external;
        function isNativeTokenOwner(address addr) external view returns (bool);
        function getAllNativeTokenOwners() external view returns (address[] memory);
        // ArbOS 50 on.
        function setMaxBlockGasLimit(uint64 limit) external;
        function setParentGasFloorPerToken(uint64 floorPerToken) external;
        function setGasBacklog(uint64 backlog) external;
        function setGasPricingConstraints(uint64[3][] calldata constraints) external;
        // ArbOS 60 on.
        function setTransactionFilteringFrom(uint64 timestamp) external;
        function addTransactionFilterer(address filterer) external;
        function removeTransactionFilterer(address filterer) external;
        function isTransactionFilterer(address filterer) external view returns (bool);
        function getAllTransactionFilterers() external view returns (address[] memory);
        function setFilteredFundsRecipient(address newRecipient) external;
        function getFilteredFundsRecipient() external view returns (address);
        function setMultiGasPricingConstraints(ResourceConstraint[] calldata constraints) external;
        function setCollectTips(bool collect) external;
        event OwnerActs(bytes4 indexed method, address indexed owner, bytes data);
        event ChainOwnerAdded(address indexed owner);
        event ChainOwnerRemoved(address indexed owner);
        event NativeTokenOwnerAdded(address indexed owner);
        event NativeTokenOwnerRemoved(address indexed owner);
        event TransactionFiltererAdded(address indexed filterer);
        event TransactionFiltererRemoved(address indexed filterer);
        event FilteredFundsRecipientSet(address indexed newRecipient);
    }

    /// Stylus's programs (0x71, ArbOS 30 on).
    interface ArbWasm {
        function activateProgram(address program) external payable returns (uint16 version, uint256 dataFee);
        function codehashKeepalive(bytes32 codehash) external payable;
        function stylusVersion() external view returns (uint16);
        function inkPrice() external view returns (uint32);
        function maxStackDepth() external view returns (uint32);
        function freePages() external view returns (uint16);
        function pageGas() external view returns (uint16);
        function pageRamp() external view returns (uint64);
        function pageLimit() external view returns (uint16);
        function minInitGas() external view returns (uint64 gas, uint64 cached);
        function initCostScalar() external view returns (uint64);
        function expiryDays() external view returns (uint16);
        function keepaliveDays() external view returns (uint16);
        function blockCacheSize() external view returns (uint16);
        function activationGas() external view returns (uint64);
        function codehashVersion(bytes32 codehash) external view returns (uint16);
        function codehashAsmSize(bytes32 codehash) external view returns (uint32);
        function programVersion(address program) external view returns (uint16);
        function programInitGas(address program) external view returns (uint64 gas, uint64 gasWhenCached);
        function programMemoryFootprint(address program) external view returns (uint16);
        function programTimeLeft(address program) external view returns (uint64);
        error ProgramNotWasm();
        error ProgramNotActivated();
        error ProgramNeedsUpgrade(uint16 version, uint16 stylusVersion);
        error ProgramExpired(uint64 ageInSeconds);
        error ProgramUpToDate();
        error ProgramKeepaliveTooSoon(uint64 ageInSeconds);
        error ProgramInsufficientValue(uint256 have, uint256 want);
        event ProgramActivated(bytes32 indexed codehash, bytes32 moduleHash, address program, uint256 dataFee, uint16 version);
        event ProgramLifetimeExtended(bytes32 indexed codehash, uint256 dataFee);
    }

    /// Stylus's program cache (0x72, ArbOS 30 on).
    interface ArbWasmCache {
        function isCacheManager(address manager) external view returns (bool);
        function allCacheManagers() external view returns (address[] memory managers);
        function cacheCodehash(bytes32 codehash) external;
        function cacheProgram(address addr) external;
        function evictCodehash(bytes32 codehash) external;
        function codehashIsCached(bytes32 codehash) external view returns (bool);
        event UpdateProgramCache(address indexed manager, bytes32 indexed codehash, bool cached);
    }

    interface ArbosActs {
        function startBlock(uint256 l1BaseFee, uint64 l1BlockNumber, uint64 l2BlockNumber, uint64 timePassed) external;
        function batchPostingReport(
            uint256 batchTimestamp,
            address batchPosterAddress,
            uint64 batchNumber,
            uint64 batchDataGas,
            uint256 l1BaseFeeWei
        ) external;
        // Every version.
        function batchPostingReportV2(
            uint256 batchTimestamp,
            address batchPosterAddress,
            uint64 batchNumber,
            uint64 batchCalldataLength,
            uint64 batchCalldataNonZeros,
            uint64 batchExtraGas,
            uint256 l1BaseFeeWei
        ) external;
        error CallerNotArbOS();
    }

    /// The on-chain transaction filter (0x74, ArbOS 60 on).
    interface ArbFilteredTransactionsManager {
        function addFilteredTransaction(bytes32 txHash) external;
        function deleteFilteredTransaction(bytes32 txHash) external;
        function isTransactionFiltered(bytes32 txHash) external view returns (bool);
        event FilteredTransactionAdded(bytes32 indexed txHash);
        event FilteredTransactionDeleted(bytes32 indexed txHash);
    }

    /// The native token's minting and burning (0x73, ArbOS 41 on).
    interface ArbNativeTokenManager {
        function mintNativeToken(uint256 amount) external;
        function burnNativeToken(uint256 amount) external;
        event NativeTokenMinted(address indexed to, uint256 amount);
        event NativeTokenBurned(address indexed from, uint256 amount);
    }
}

/// A precompile's methods: `Module::nameCall: Purity`, `@ first` from an ArbOS version, and
/// `@ first ..= last` for a window.
macro_rules! methods {
    ($($module:ident :: $call:ident : $purity:ident $(@ $version:literal $(..= $until:literal)?)?),* $(,)?) => {
        &[$(Method {
            selector: $module::$call::SELECTOR,
            purity: Purity::$purity,
            version: 0 $(+ $version)?,
            until: methods!(@until $($($until)?)?),
        }),*]
    };
    (@until) => { u64::MAX };
    (@until $until:literal) => { $until };
}

fn decode<C: SolCall>(args: &[u8]) -> Res<C> {
    C::abi_decode_raw(args).map_err(|_| ArbError::BadInput)
}

fn sol_error(error: impl SolError) -> ArbError {
    ArbError::Revert(Bytes::from(error.abi_encode()))
}

fn error(message: &str) -> ArbError {
    ArbError::State(message.to_owned())
}

/// The precompile at `address`.
pub fn contract(address: Address) -> Option<&'static Contract> {
    Some(match address {
        ARB_SYS => &ARB_SYS_CONTRACT,
        ARB_INFO => &ARB_INFO_CONTRACT,
        ARB_ADDRESS_TABLE => &ARB_ADDRESS_TABLE_CONTRACT,
        ARB_BLS => &ARB_BLS_CONTRACT,
        ARB_FUNCTION_TABLE => &ARB_FUNCTION_TABLE_CONTRACT,
        ARBOS_TEST => &ARBOS_TEST_CONTRACT,
        ARB_OWNER_PUBLIC => &ARB_OWNER_PUBLIC_CONTRACT,
        ARB_GAS_INFO => &ARB_GAS_INFO_CONTRACT,
        ARB_AGGREGATOR => &ARB_AGGREGATOR_CONTRACT,
        ARB_RETRYABLE_TX => &ARB_RETRYABLE_TX_CONTRACT,
        ARB_STATISTICS => &ARB_STATISTICS_CONTRACT,
        ARB_OWNER => &ARB_OWNER_CONTRACT,
        ARB_WASM => &ARB_WASM_CONTRACT,
        ARB_WASM_CACHE => &ARB_WASM_CACHE_CONTRACT,
        ARBOS_ADDRESS => &ARBOS_ACTS_CONTRACT,
        crate::precompiles::ARB_NATIVE_TOKEN_MANAGER => &ARB_NATIVE_TOKEN_MANAGER_CONTRACT,
        crate::precompiles::ARB_FILTERED_TRANSACTIONS_MANAGER => &ARB_FILTERED_TRANSACTIONS_MANAGER_CONTRACT,
        _ => return None,
    })
}

// ArbSys (0x64).

static ARB_SYS_CONTRACT: Contract = Contract {
    methods: methods![
        ArbSys::arbBlockNumberCall: View,
        ArbSys::arbBlockHashCall: View,
        ArbSys::arbChainIDCall: View,
        ArbSys::arbOSVersionCall: View,
        ArbSys::getStorageGasAvailableCall: View,
        ArbSys::isTopLevelCallCall: View,
        ArbSys::mapL1SenderContractAddressToL2AliasCall: Pure,
        ArbSys::wasMyCallersAddressAliasedCall: View,
        ArbSys::myCallersAddressWithoutAliasingCall: View,
        ArbSys::withdrawEthCall: Payable,
        ArbSys::sendTxToL1Call: Payable,
        ArbSys::sendMerkleTreeStateCall: View,
    ],
    call: arb_sys,
};

/// L1 contracts' addresses as their messages' senders appear on L2 (`AddressAliasOffset`).
pub const ADDRESS_ALIAS_OFFSET: Address = address!("0x1111000000000000000000000000000000001111");

fn add_addresses(a: Address, b: U256) -> Address {
    let sum = U256::from_be_slice(a.as_slice()).wrapping_add(b);
    Address::from_slice(&sum.to_be_bytes::<32>()[12..])
}

pub fn remap_l1_address(address: Address) -> Address {
    add_addresses(address, U256::from_be_slice(ADDRESS_ALIAS_OFFSET.as_slice()))
}

pub fn inverse_remap_l1_address(address: Address) -> Address {
    let offset = (U256::from(1) << 160) - U256::from_be_slice(ADDRESS_ALIAS_OFFSET.as_slice());
    add_addresses(address, offset)
}

/// Kinds whose sender is an aliased L1 address (`DoesTxTypeAlias`).
fn tx_type_aliases(ty: Option<u8>) -> bool {
    matches!(ty, Some(crate::tx::UNSIGNED_TX_TYPE | crate::tx::CONTRACT_TX_TYPE | crate::tx::RETRY_TX_TYPE))
}

fn was_my_callers_address_aliased(c: &Call<'_, '_>) -> bool {
    let top_level = if c.env.arbos_version < 6 { c.info.depth == 2 } else { c.is_top_level() };
    top_level && tx_type_aliases(c.env.top_tx_type)
}

fn arb_sys(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbSys::*;
    Ok(match selector {
        arbBlockNumberCall::SELECTOR => arbBlockNumberCall::abi_encode_returns(&U256::from(c.env.block_number)),
        arbBlockHashCall::SELECTOR => {
            let call: arbBlockHashCall = decode(args)?;
            let current = c.env.block_number;
            // From ArbOS 11 a Solidity error, its gas left kept.
            let out_of_range = || {
                if c.env.arbos_version >= 11 {
                    sol_error(InvalidBlockNumber { requested: call.arbBlockNum, current: U256::from(current) })
                } else {
                    error("invalid block number for ArbBlockHAsh")
                }
            };
            let Ok(requested) = u64::try_from(call.arbBlockNum) else {
                return Err(if c.env.arbos_version >= 11 { out_of_range() } else { error("invalid block number") });
            };
            if requested >= current || requested.wrapping_add(256) < current {
                return Err(out_of_range());
            }
            let hash = c.ctx.host.l2_block_hash(requested)?;
            arbBlockHashCall::abi_encode_returns(&hash)
        }
        arbChainIDCall::SELECTOR => arbChainIDCall::abi_encode_returns(&c.env.chain_id),
        arbOSVersionCall::SELECTOR => arbOSVersionCall::abi_encode_returns(&U256::from(55 + c.state()?.version)),
        getStorageGasAvailableCall::SELECTOR => getStorageGasAvailableCall::abi_encode_returns(&U256::ZERO),
        isTopLevelCallCall::SELECTOR => isTopLevelCallCall::abi_encode_returns(&(c.info.depth <= 2)),
        mapL1SenderContractAddressToL2AliasCall::SELECTOR => {
            let call: mapL1SenderContractAddressToL2AliasCall = decode(args)?;
            mapL1SenderContractAddressToL2AliasCall::abi_encode_returns(&remap_l1_address(call.sender))
        }
        wasMyCallersAddressAliasedCall::SELECTOR => {
            wasMyCallersAddressAliasedCall::abi_encode_returns(&was_my_callers_address_aliased(c))
        }
        myCallersAddressWithoutAliasingCall::SELECTOR => {
            let depth = c.info.depth;
            let mut address =
                if depth > 1 { c.env.callers.get(depth - 2).copied().unwrap_or_default() } else { Address::ZERO };
            if was_my_callers_address_aliased(c) {
                address = inverse_remap_l1_address(address);
            }
            myCallersAddressWithoutAliasingCall::abi_encode_returns(&address)
        }
        withdrawEthCall::SELECTOR => {
            let call: withdrawEthCall = decode(args)?;
            sendTxToL1Call::abi_encode_returns(&send_tx_to_l1(c, call.destination, &[])?)
        }
        sendTxToL1Call::SELECTOR => {
            let call: sendTxToL1Call = decode(args)?;
            sendTxToL1Call::abi_encode_returns(&send_tx_to_l1(c, call.destination, &call.data)?)
        }
        sendMerkleTreeStateCall::SELECTOR => {
            if c.info.caller != Address::ZERO {
                return Err(error("method can only be called by address zero"));
            }
            let merkle = c.state()?.send_merkle();
            let root = merkle.root(&mut c.ctx)?;
            let size = merkle.size(&mut c.ctx)?;
            let partials = merkle.partials(&mut c.ctx)?;
            sendMerkleTreeStateCall::abi_encode_returns(&sendMerkleTreeStateReturn {
                size: U256::from(size),
                root,
                partials,
            })
        }
        _ => return Err(ArbError::BadInput),
    })
}

/// `SendTxToL1`: the send's hash appended to the outbox's accumulator, the value burned, and the
/// accumulator's updates and the send logged; its leaf number (its hash before ArbOS 4).
fn send_tx_to_l1(c: &mut Call<'_, '_>, destination: Address, data: &[u8]) -> Res<U256> {
    let value = c.info.value;
    let l1_block_number = U256::from(c.env.l1_block_number);
    // ArbOS 41 on: value can't leave while native-token owners mint it.
    if c.env.arbos_version >= 41 && !value.is_zero() && c.state()?.native_token_owners().size(&mut c.ctx)? != 0 {
        return Err(error("not allowed to withdraw funds when native token owners exist"));
    }
    let block_number = U256::from(c.env.block_number);
    let timestamp = U256::from(c.env.timestamp);
    let send_hash = c.ctx.keccak(&[
        c.info.caller.as_slice(),
        destination.as_slice(),
        &block_number.to_be_bytes::<32>(),
        &l1_block_number.to_be_bytes::<32>(),
        &timestamp.to_be_bytes::<32>(),
        &value.to_be_bytes::<32>(),
        data,
    ])?;
    let state = c.state()?;
    let merkle = state.send_merkle();
    let updates = merkle.append(&mut c.ctx, send_hash)?;
    let size = merkle.size(&mut c.ctx)?;
    c.ctx.transfer(Some(ARB_SYS), None, value)?;
    for update in updates {
        let position = (U256::from(update.level) << 192) + U256::from(update.num_leaves);
        c.emit(&ArbSys::SendMerkleUpdate { reserved: U256::ZERO, hash: update.hash, position })?;
    }
    let leaf = U256::from(size - 1);
    c.emit(&ArbSys::L2ToL1Tx {
        caller: c.info.caller,
        destination,
        hash: U256::from_be_bytes(send_hash.0),
        position: leaf,
        arbBlockNum: block_number,
        ethBlockNum: l1_block_number,
        timestamp,
        callvalue: value,
        data: Bytes::copy_from_slice(data),
    })?;
    Ok(if state.version >= 4 { leaf } else { U256::from_be_bytes(send_hash.0) })
}

// ArbInfo (0x65).

static ARB_INFO_CONTRACT: Contract =
    Contract { methods: methods![ArbInfo::getBalanceCall: View, ArbInfo::getCodeCall: View], call: arb_info };

/// EIP-1884's BALANCE and EIP-2929's cold SLOAD.
const BALANCE_GAS_EIP1884: u64 = 700;
const COLD_SLOAD_COST_EIP2929: u64 = 2_100;

fn arb_info(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbInfo::*;
    Ok(match selector {
        getBalanceCall::SELECTOR => {
            let call: getBalanceCall = decode(args)?;
            c.burn(BALANCE_GAS_EIP1884)?;
            getBalanceCall::abi_encode_returns(&c.ctx.host.balance(call.account)?)
        }
        getCodeCall::SELECTOR => {
            let call: getCodeCall = decode(args)?;
            // All a storage read.
            c.burn_as(crate::multigas::STORAGE_ACCESS_READ, COLD_SLOAD_COST_EIP2929)?;
            let code = c.ctx.host.code(call.account)?;
            c.burn_as(crate::multigas::STORAGE_ACCESS_READ, super::COPY_GAS * super::words(code.len()))?;
            getCodeCall::abi_encode_returns(&code)
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbAddressTable (0x66).

static ARB_ADDRESS_TABLE_CONTRACT: Contract = Contract {
    methods: methods![
        ArbAddressTable::addressExistsCall: View,
        ArbAddressTable::compressCall: Write,
        ArbAddressTable::decompressCall: View,
        ArbAddressTable::lookupCall: View,
        ArbAddressTable::lookupIndexCall: View,
        ArbAddressTable::registerCall: Write,
        ArbAddressTable::sizeCall: View,
    ],
    call: arb_address_table,
};

fn arb_address_table(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbAddressTable::*;
    let table = c.state()?.address_table();
    Ok(match selector {
        addressExistsCall::SELECTOR => {
            let call: addressExistsCall = decode(args)?;
            addressExistsCall::abi_encode_returns(&table.lookup(&mut c.ctx, call.addr)?.is_some())
        }
        compressCall::SELECTOR => {
            let call: compressCall = decode(args)?;
            let compressed = match table.lookup(&mut c.ctx, call.addr)? {
                Some(index) => alloy_rlp::encode(index),
                None => alloy_rlp::encode(call.addr.as_slice()),
            };
            compressCall::abi_encode_returns(&Bytes::from(compressed))
        }
        decompressCall::SELECTOR => {
            let call: decompressCall = decode(args)?;
            let offset = i64::try_from(call.offset)
                .ok()
                .filter(|o| *o >= 0 && *o as usize <= call.buf.len())
                .ok_or_else(|| error("invalid offset in ArbAddressTable.Decompress"))?;
            let buf = &call.buf[offset as usize..];
            let (address, read) = match rlp_string(buf, 21)? {
                (content, read) if content.len() == 20 => (Address::from_slice(content), read),
                _ => {
                    let (index, read) = rlp_uint64(buf, 9)?;
                    let address = table
                        .lookup_index(&mut c.ctx, index)?
                        .ok_or_else(|| error("invalid index in compressed address"))?;
                    (address, read)
                }
            };
            decompressCall::abi_encode_returns(&decompressReturn { _0: address, _1: U256::from(read) })
        }
        lookupCall::SELECTOR => {
            let call: lookupCall = decode(args)?;
            let index =
                table.lookup(&mut c.ctx, call.addr)?.ok_or_else(|| error("address does not exist in AddressTable"))?;
            lookupCall::abi_encode_returns(&U256::from(index))
        }
        lookupIndexCall::SELECTOR => {
            let call: lookupIndexCall = decode(args)?;
            let index = u64::try_from(call.index).map_err(|_| error("invalid index in ArbAddressTable.LookupIndex"))?;
            let address =
                table.lookup_index(&mut c.ctx, index)?.ok_or_else(|| error("index does not exist in AddressTable"))?;
            lookupIndexCall::abi_encode_returns(&address)
        }
        registerCall::SELECTOR => {
            let call: registerCall = decode(args)?;
            registerCall::abi_encode_returns(&U256::from(table.register(&mut c.ctx, call.addr)?))
        }
        sizeCall::SELECTOR => sizeCall::abi_encode_returns(&U256::from(table.size(&mut c.ctx)?)),
        _ => return Err(ArbError::BadInput),
    })
}

/// go-ethereum's `rlp.Stream.Bytes` on a stream limited to `limit` bytes: the string's content and
/// the bytes read.
fn rlp_string(buf: &[u8], limit: usize) -> Res<(&[u8], usize)> {
    let fail = || error("rlp: invalid compressed address");
    let first = *buf.first().ok_or_else(fail)?;
    let (start, len) = match first {
        0x00..=0x7f => return Ok((&buf[..1], 1)),
        0x80..=0xb7 => (1, usize::from(first - 0x80)),
        0xb8..=0xbf => {
            let size_len = usize::from(first - 0xb7);
            let size = buf.get(1..1 + size_len).ok_or_else(fail)?;
            if size[0] == 0 {
                return Err(fail());
            }
            let len = size.iter().fold(0usize, |n, b| n.saturating_mul(256).saturating_add(usize::from(*b)));
            if len < 56 {
                return Err(fail());
            }
            (1 + size_len, len)
        }
        _ => return Err(error("rlp: expected String or Byte")),
    };
    if start.saturating_add(len) > limit {
        return Err(error("rlp: input exceeds encoded length"));
    }
    let content = buf.get(start..start + len).ok_or_else(fail)?;
    if len == 1 && content[0] < 0x80 {
        return Err(error("rlp: non-canonical size information"));
    }
    Ok((content, start + len))
}

/// `rlp.Stream.Uint64` on a stream limited to `limit` bytes: the value and the bytes read.
fn rlp_uint64(buf: &[u8], limit: usize) -> Res<(u64, usize)> {
    let fail = || error("rlp: invalid compressed index");
    match *buf.first().ok_or_else(fail)? {
        0 => Err(error("rlp: non-canonical integer (leading zero bytes)")),
        b @ 0x01..=0x7f => Ok((u64::from(b), 1)),
        b @ 0x80..=0x88 => {
            let len = usize::from(b - 0x80);
            if 1 + len > limit {
                return Err(fail());
            }
            let content = buf.get(1..1 + len).ok_or_else(fail)?;
            if content.first() == Some(&0) {
                return Err(error("rlp: non-canonical integer (leading zero bytes)"));
            }
            let value = content.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
            if len == 1 && value < 0x80 {
                return Err(error("rlp: non-canonical size information"));
            }
            Ok((value, 1 + len))
        }
        _ => Err(fail()),
    }
}

// ArbBLS (0x67): no methods left.

static ARB_BLS_CONTRACT: Contract = Contract { methods: &[], call: |_, _, _| Err(ArbError::BadInput) };

// ArbFunctionTable (0x68): a no-op.

static ARB_FUNCTION_TABLE_CONTRACT: Contract = Contract {
    methods: methods![
        ArbFunctionTable::uploadCall: Write,
        ArbFunctionTable::sizeCall: View,
        ArbFunctionTable::getCall: View,
    ],
    call: arb_function_table,
};

fn arb_function_table(_c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbFunctionTable::*;
    Ok(match selector {
        uploadCall::SELECTOR => {
            decode::<uploadCall>(args)?;
            Vec::new()
        }
        sizeCall::SELECTOR => {
            decode::<sizeCall>(args)?;
            sizeCall::abi_encode_returns(&U256::ZERO)
        }
        getCall::SELECTOR => {
            decode::<getCall>(args)?;
            return Err(error("table is empty"));
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbosTest (0x69).

static ARBOS_TEST_CONTRACT: Contract =
    Contract { methods: methods![ArbosTest::burnArbGasCall: Pure], call: arbos_test };

fn arbos_test(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    if selector != ArbosTest::burnArbGasCall::SELECTOR {
        return Err(ArbError::BadInput);
    }
    let call: ArbosTest::burnArbGasCall = decode(args)?;
    let amount = u64::try_from(call.gasAmount).map_err(|_| error("not a uint64"))?;
    // Burns even past the gas left, and succeeds.
    let _ = c.burn(amount);
    Ok(Vec::new())
}

// ArbOwnerPublic (0x6b).

static ARB_OWNER_PUBLIC_CONTRACT: Contract = Contract {
    methods: methods![
        ArbOwnerPublic::isChainOwnerCall: View,
        ArbOwnerPublic::getAllChainOwnersCall: View,
        ArbOwnerPublic::getNetworkFeeAccountCall: View,
        ArbOwnerPublic::getInfraFeeAccountCall: View @ 5,
        ArbOwnerPublic::getBrotliCompressionLevelCall: View @ 20,
        ArbOwnerPublic::getScheduledUpgradeCall: View @ 20,
        ArbOwnerPublic::rectifyChainOwnerCall: Write @ 11,
        ArbOwnerPublic::isCalldataPriceIncreaseEnabledCall: View @ 40,
        ArbOwnerPublic::isNativeTokenOwnerCall: View @ 41,
        ArbOwnerPublic::getAllNativeTokenOwnersCall: View @ 41,
        ArbOwnerPublic::getParentGasFloorPerTokenCall: View @ 50,
        ArbOwnerPublic::getNativeTokenManagementFromCall: View @ 50,
        ArbOwnerPublic::getTransactionFilteringFromCall: View @ 60,
        ArbOwnerPublic::isTransactionFiltererCall: View @ 60,
        ArbOwnerPublic::getAllTransactionFilterersCall: View @ 60,
        ArbOwnerPublic::getFilteredFundsRecipientCall: View @ 60,
        ArbOwnerPublic::getCollectTipsCall: View @ 60,
        ArbOwnerPublic::getMaxStylusContractFragmentsCall: View @ 60,
    ],
    call: arb_owner_public,
};

const MAX_MEMBERS: u64 = 65_536;

fn arb_owner_public(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbOwnerPublic::*;
    let state = c.state()?;
    Ok(match selector {
        isChainOwnerCall::SELECTOR => {
            let call: isChainOwnerCall = decode(args)?;
            isChainOwnerCall::abi_encode_returns(&state.chain_owners().is_member(&mut c.ctx, call.addr)?)
        }
        getAllChainOwnersCall::SELECTOR => {
            getAllChainOwnersCall::abi_encode_returns(&state.chain_owners().members(&mut c.ctx, MAX_MEMBERS)?)
        }
        getNetworkFeeAccountCall::SELECTOR => {
            getNetworkFeeAccountCall::abi_encode_returns(&state.network_fee_account(&mut c.ctx)?)
        }
        getInfraFeeAccountCall::SELECTOR => {
            let account = if state.version < 6 {
                state.network_fee_account(&mut c.ctx)?
            } else {
                state.infra_fee_account(&mut c.ctx)?
            };
            getInfraFeeAccountCall::abi_encode_returns(&account)
        }
        rectifyChainOwnerCall::SELECTOR => {
            let call: rectifyChainOwnerCall = decode(args)?;
            state.chain_owners().rectify_mapping(&mut c.ctx, call.ownerToRectify)?;
            c.emit(&ChainOwnerRectified { rectifiedOwner: call.ownerToRectify })?;
            Vec::new()
        }
        getMaxStylusContractFragmentsCall::SELECTOR => {
            let params = state.programs().params(&mut c.ctx, state.version)?;
            getMaxStylusContractFragmentsCall::abi_encode_returns(&params.max_fragment_count)
        }
        isCalldataPriceIncreaseEnabledCall::SELECTOR => {
            isCalldataPriceIncreaseEnabledCall::abi_encode_returns(&state.features(&mut c.ctx)?.bit(0))
        }
        isNativeTokenOwnerCall::SELECTOR => {
            let call: isNativeTokenOwnerCall = decode(args)?;
            isNativeTokenOwnerCall::abi_encode_returns(&state.native_token_owners().is_member(&mut c.ctx, call.addr)?)
        }
        getAllNativeTokenOwnersCall::SELECTOR => getAllNativeTokenOwnersCall::abi_encode_returns(
            &state.native_token_owners().members(&mut c.ctx, MAX_MEMBERS)?,
        ),
        getParentGasFloorPerTokenCall::SELECTOR => getParentGasFloorPerTokenCall::abi_encode_returns(
            &state.l1_pricing().parent_gas_floor_per_token(&mut c.ctx, state.version)?,
        ),
        getNativeTokenManagementFromCall::SELECTOR => {
            getNativeTokenManagementFromCall::abi_encode_returns(&state.native_token_enabled_from(&mut c.ctx)?)
        }
        getTransactionFilteringFromCall::SELECTOR => {
            getTransactionFilteringFromCall::abi_encode_returns(&state.transaction_filtering_from(&mut c.ctx)?)
        }
        isTransactionFiltererCall::SELECTOR => {
            let call: isTransactionFiltererCall = decode(args)?;
            isTransactionFiltererCall::abi_encode_returns(
                &state.transaction_filterers().is_member(&mut c.ctx, call.filterer)?,
            )
        }
        getAllTransactionFilterersCall::SELECTOR => getAllTransactionFilterersCall::abi_encode_returns(
            &state.transaction_filterers().members(&mut c.ctx, MAX_MEMBERS)?,
        ),
        getFilteredFundsRecipientCall::SELECTOR => {
            getFilteredFundsRecipientCall::abi_encode_returns(&state.filtered_funds_recipient(&mut c.ctx)?)
        }
        getCollectTipsCall::SELECTOR => getCollectTipsCall::abi_encode_returns(&state.collect_tips_set(&mut c.ctx)?),
        getBrotliCompressionLevelCall::SELECTOR => {
            getBrotliCompressionLevelCall::abi_encode_returns(&u64::from(state.brotli_compression_level(&mut c.ctx)?))
        }
        getScheduledUpgradeCall::SELECTOR => {
            let (version, timestamp) = state.upgrade(&mut c.ctx)?;
            // Nothing scheduled past the current version.
            let (version, timestamp) = if version > state.version { (version, timestamp) } else { (0, 0) };
            getScheduledUpgradeCall::abi_encode_returns(&getScheduledUpgradeReturn {
                arbosVersion: version,
                scheduledForTimestamp: timestamp,
            })
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbGasInfo (0x6c).

static ARB_GAS_INFO_CONTRACT: Contract = Contract {
    methods: methods![
        ArbGasInfo::getPricesInWeiWithAggregatorCall: View,
        ArbGasInfo::getPricesInWeiCall: View,
        ArbGasInfo::getPricesInArbGasWithAggregatorCall: View,
        ArbGasInfo::getPricesInArbGasCall: View,
        ArbGasInfo::getGasAccountingParamsCall: View,
        ArbGasInfo::getMinimumGasPriceCall: View,
        ArbGasInfo::getL1BaseFeeEstimateCall: View,
        ArbGasInfo::getL1BaseFeeEstimateInertiaCall: View,
        ArbGasInfo::getL1GasPriceEstimateCall: View,
        ArbGasInfo::getCurrentTxL1GasFeesCall: View,
        ArbGasInfo::getGasBacklogCall: View,
        ArbGasInfo::getPricingInertiaCall: View,
        ArbGasInfo::getGasBacklogToleranceCall: View,
        ArbGasInfo::getL1PricingSurplusCall: View,
        ArbGasInfo::getPerBatchGasChargeCall: View,
        ArbGasInfo::getAmortizedCostCapBipsCall: View,
        ArbGasInfo::getL1FeesAvailableCall: View @ 10,
        ArbGasInfo::getL1RewardRateCall: View @ 11,
        ArbGasInfo::getL1RewardRecipientCall: View @ 11,
        ArbGasInfo::getL1PricingEquilibrationUnitsCall: View @ 20,
        ArbGasInfo::getLastL1PricingUpdateTimeCall: View @ 20,
        ArbGasInfo::getL1PricingFundsDueForRewardsCall: View @ 20,
        ArbGasInfo::getL1PricingUnitsSinceUpdateCall: View @ 20,
        ArbGasInfo::getLastL1PricingSurplusCall: View @ 20,
        ArbGasInfo::getMaxTxGasLimitCall: View @ 50,
        ArbGasInfo::getMaxBlockGasLimitCall: View @ 50,
        ArbGasInfo::getGasPricingConstraintsCall: View @ 50,
        ArbGasInfo::getMultiGasPricingConstraintsCall: View @ 60,
        ArbGasInfo::getMultiGasBaseFeeCall: View @ 60,
    ],
    call: arb_gas_info,
};

/// `AssumedSimpleTxSize`.
const ASSUMED_SIMPLE_TX_SIZE: u64 = 140;

fn arb_gas_info(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbGasInfo::*;
    let state = c.state()?;
    let l1 = state.l1_pricing();
    let l2 = state.l2_pricing();
    let l2_gas_price = c.env.base_fee;
    let storage_arb_gas = U256::from(STORAGE_WRITE_COST);
    Ok(match selector {
        getPricesInWeiWithAggregatorCall::SELECTOR | getPricesInWeiCall::SELECTOR => {
            if selector == getPricesInWeiWithAggregatorCall::SELECTOR {
                decode::<getPricesInWeiWithAggregatorCall>(args)?;
            }
            let l1_gas_price = l1.price_per_unit(&mut c.ctx)?;
            let wei_for_l1_calldata = l1_gas_price * U256::from(TX_DATA_NON_ZERO_GAS);
            let per_l2_tx = wei_for_l1_calldata * U256::from(ASSUMED_SIMPLE_TX_SIZE);
            let (per_arb_gas_base, per_arb_gas_congestion) = if state.version < 4 {
                (l2_gas_price, U256::ZERO)
            } else {
                let base = l2.min_base_fee(&mut c.ctx)?.min(l2_gas_price);
                (base, l2_gas_price - base)
            };
            let ret = getPricesInWeiReturn {
                _0: per_l2_tx,
                _1: wei_for_l1_calldata,
                _2: l2_gas_price * storage_arb_gas,
                _3: per_arb_gas_base,
                _4: per_arb_gas_congestion,
                _5: l2_gas_price,
            };
            getPricesInWeiCall::abi_encode_returns(&ret)
        }
        getPricesInArbGasWithAggregatorCall::SELECTOR | getPricesInArbGasCall::SELECTOR => {
            if selector == getPricesInArbGasWithAggregatorCall::SELECTOR {
                decode::<getPricesInArbGasWithAggregatorCall>(args)?;
            }
            let l1_gas_price = l1.price_per_unit(&mut c.ctx)?;
            let wei_for_l1_calldata = l1_gas_price * U256::from(TX_DATA_NON_ZERO_GAS);
            let gas_for_l1_calldata =
                if l2_gas_price.is_zero() { U256::ZERO } else { wei_for_l1_calldata / l2_gas_price };
            let gas_per_l2_tx = if state.version < 4 {
                U256::from(ASSUMED_SIMPLE_TX_SIZE)
            } else if l2_gas_price.is_zero() {
                U256::ZERO
            } else {
                wei_for_l1_calldata * U256::from(ASSUMED_SIMPLE_TX_SIZE) / l2_gas_price
            };
            getPricesInArbGasCall::abi_encode_returns(&getPricesInArbGasReturn {
                _0: gas_per_l2_tx,
                _1: gas_for_l1_calldata,
                _2: storage_arb_gas,
            })
        }
        getGasAccountingParamsCall::SELECTOR => {
            let speed_limit = l2.speed_limit(&mut c.ctx)?;
            let max_tx_gas_limit = l2.per_block_gas_limit(&mut c.ctx)?;
            getGasAccountingParamsCall::abi_encode_returns(&getGasAccountingParamsReturn {
                _0: U256::from(speed_limit),
                _1: U256::from(max_tx_gas_limit),
                _2: U256::from(max_tx_gas_limit),
            })
        }
        getMinimumGasPriceCall::SELECTOR => getMinimumGasPriceCall::abi_encode_returns(&l2.min_base_fee(&mut c.ctx)?),
        getL1BaseFeeEstimateCall::SELECTOR => {
            getL1BaseFeeEstimateCall::abi_encode_returns(&l1.price_per_unit(&mut c.ctx)?)
        }
        getL1BaseFeeEstimateInertiaCall::SELECTOR => {
            getL1BaseFeeEstimateInertiaCall::abi_encode_returns(&l1.inertia(&mut c.ctx)?)
        }
        getL1GasPriceEstimateCall::SELECTOR => {
            getL1GasPriceEstimateCall::abi_encode_returns(&l1.price_per_unit(&mut c.ctx)?)
        }
        getCurrentTxL1GasFeesCall::SELECTOR => getCurrentTxL1GasFeesCall::abi_encode_returns(&c.env.poster_fee),
        getGasBacklogCall::SELECTOR => getGasBacklogCall::abi_encode_returns(&l2.gas_backlog(&mut c.ctx)?),
        getPricingInertiaCall::SELECTOR => getPricingInertiaCall::abi_encode_returns(&l2.pricing_inertia(&mut c.ctx)?),
        getGasBacklogToleranceCall::SELECTOR => {
            getGasBacklogToleranceCall::abi_encode_returns(&l2.backlog_tolerance(&mut c.ctx)?)
        }
        getL1PricingSurplusCall::SELECTOR => {
            let due_for_refunds = l1.posters.total_funds_due(&mut c.ctx)?;
            let due_for_rewards = l1.funds_due_for_rewards(&mut c.ctx)?;
            let have = I256::from_raw(c.ctx.host.balance(L1_PRICER_FUNDS_POOL_ADDRESS)?);
            getL1PricingSurplusCall::abi_encode_returns(&(have - (due_for_refunds + due_for_rewards)))
        }
        getPerBatchGasChargeCall::SELECTOR => {
            getPerBatchGasChargeCall::abi_encode_returns(&l1.per_batch_gas_cost(&mut c.ctx)?)
        }
        getAmortizedCostCapBipsCall::SELECTOR => {
            getAmortizedCostCapBipsCall::abi_encode_returns(&l1.amortized_cost_cap_bips(&mut c.ctx)?)
        }
        getL1FeesAvailableCall::SELECTOR => {
            getL1FeesAvailableCall::abi_encode_returns(&l1.l1_fees_available(&mut c.ctx)?)
        }
        getL1RewardRateCall::SELECTOR => getL1RewardRateCall::abi_encode_returns(&l1.per_unit_reward(&mut c.ctx)?),
        getL1RewardRecipientCall::SELECTOR => {
            getL1RewardRecipientCall::abi_encode_returns(&l1.pay_rewards_to(&mut c.ctx)?)
        }
        getL1PricingEquilibrationUnitsCall::SELECTOR => {
            getL1PricingEquilibrationUnitsCall::abi_encode_returns(&l1.equilibration_units(&mut c.ctx)?)
        }
        getLastL1PricingUpdateTimeCall::SELECTOR => {
            getLastL1PricingUpdateTimeCall::abi_encode_returns(&l1.last_update_time(&mut c.ctx)?)
        }
        getL1PricingFundsDueForRewardsCall::SELECTOR => {
            getL1PricingFundsDueForRewardsCall::abi_encode_returns(&l1.funds_due_for_rewards(&mut c.ctx)?)
        }
        getL1PricingUnitsSinceUpdateCall::SELECTOR => {
            getL1PricingUnitsSinceUpdateCall::abi_encode_returns(&l1.units_since_update(&mut c.ctx)?)
        }
        getLastL1PricingSurplusCall::SELECTOR => {
            getLastL1PricingSurplusCall::abi_encode_returns(&l1.last_surplus(&mut c.ctx)?)
        }
        getMaxTxGasLimitCall::SELECTOR => {
            getMaxTxGasLimitCall::abi_encode_returns(&U256::from(l2.per_tx_gas_limit(&mut c.ctx)?))
        }
        getMaxBlockGasLimitCall::SELECTOR => {
            getMaxBlockGasLimitCall::abi_encode_returns(&l2.per_block_gas_limit(&mut c.ctx)?)
        }
        getGasPricingConstraintsCall::SELECTOR => {
            let mut list = Vec::new();
            for i in 0..l2.constraint_count(&mut c.ctx)? {
                let constraint = l2.constraint(&mut c.ctx, i)?;
                list.push([constraint.target, constraint.window, constraint.backlog]);
            }
            getGasPricingConstraintsCall::abi_encode_returns(&list)
        }
        getMultiGasPricingConstraintsCall::SELECTOR => {
            let mut list = Vec::new();
            for i in 0..l2.multi_constraint_count(&mut c.ctx)? {
                let constraint = l2.multi_constraint(&mut c.ctx, i)?;
                let resources = (0..crate::arbos::pricing::RESOURCE_KINDS as u8)
                    .filter(|kind| constraint.weights[usize::from(*kind)] != 0)
                    .map(|kind| WeightedResource { resource: kind, weight: constraint.weights[usize::from(kind)] })
                    .collect();
                list.push(ResourceConstraint {
                    resources,
                    adjustmentWindowSecs: constraint.window,
                    targetPerSec: constraint.target,
                    backlog: constraint.backlog,
                });
            }
            getMultiGasPricingConstraintsCall::abi_encode_returns(&list)
        }
        getMultiGasBaseFeeCall::SELECTOR => {
            use crate::arbos::pricing::{RESOURCE_KINDS, RESOURCE_SINGLE_DIM};
            // A kind without its own fee (and SingleDim) pays the block's base fee: at 60 the
            // stored one, from 61 the header's.
            let block_base_fee = if state.version == 60 { l2.base_fee(&mut c.ctx)? } else { c.env.base_fee };
            let mut fees = Vec::new();
            for kind in 0..RESOURCE_KINDS {
                let fee = l2.current_resource_fee(&mut c.ctx, kind)?;
                fees.push(if kind == RESOURCE_SINGLE_DIM || fee.is_zero() { block_base_fee } else { fee });
            }
            getMultiGasBaseFeeCall::abi_encode_returns(&fees)
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbAggregator (0x6d).

static ARB_AGGREGATOR_CONTRACT: Contract = Contract {
    methods: methods![
        ArbAggregator::getPreferredAggregatorCall: View,
        ArbAggregator::getDefaultAggregatorCall: View,
        ArbAggregator::getBatchPostersCall: View,
        ArbAggregator::addBatchPosterCall: Write,
        ArbAggregator::getFeeCollectorCall: View,
        ArbAggregator::setFeeCollectorCall: Write,
        ArbAggregator::getTxBaseFeeCall: View,
        ArbAggregator::setTxBaseFeeCall: Write,
    ],
    call: arb_aggregator,
};

fn arb_aggregator(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbAggregator::*;
    let state = c.state()?;
    let posters = state.l1_pricing().posters;
    Ok(match selector {
        getPreferredAggregatorCall::SELECTOR => {
            decode::<getPreferredAggregatorCall>(args)?;
            getPreferredAggregatorCall::abi_encode_returns(&getPreferredAggregatorReturn {
                _0: BATCH_POSTER_ADDRESS,
                _1: true,
            })
        }
        getDefaultAggregatorCall::SELECTOR => getDefaultAggregatorCall::abi_encode_returns(&BATCH_POSTER_ADDRESS),
        getBatchPostersCall::SELECTOR => getBatchPostersCall::abi_encode_returns(&posters.all(&mut c.ctx)?),
        addBatchPosterCall::SELECTOR => {
            let call: addBatchPosterCall = decode(args)?;
            if !state.chain_owners().is_member(&mut c.ctx, c.info.caller)? {
                return Err(error("must be called by chain owner"));
            }
            if !posters.contains(&mut c.ctx, call.newBatchPoster)? {
                posters.add_poster(&mut c.ctx, call.newBatchPoster, call.newBatchPoster)?;
            }
            Vec::new()
        }
        getFeeCollectorCall::SELECTOR => {
            let call: getFeeCollectorCall = decode(args)?;
            let poster = posters.open_poster(&mut c.ctx, call.batchPoster, false)?;
            getFeeCollectorCall::abi_encode_returns(&poster.pay_to(&mut c.ctx)?)
        }
        setFeeCollectorCall::SELECTOR => {
            let call: setFeeCollectorCall = decode(args)?;
            let poster = posters.open_poster(&mut c.ctx, call.batchPoster, false)?;
            let old_fee_collector = poster.pay_to(&mut c.ctx)?;
            let caller = c.info.caller;
            if caller != call.batchPoster
                && caller != old_fee_collector
                && !state.chain_owners().is_member(&mut c.ctx, caller)?
            {
                return Err(error(
                    "only a batch poster (or its fee collector / chain owner) may change its fee collector",
                ));
            }
            poster.set_pay_to(&mut c.ctx, call.newFeeCollector)?;
            Vec::new()
        }
        getTxBaseFeeCall::SELECTOR => {
            decode::<getTxBaseFeeCall>(args)?;
            getTxBaseFeeCall::abi_encode_returns(&U256::ZERO)
        }
        setTxBaseFeeCall::SELECTOR => {
            decode::<setTxBaseFeeCall>(args)?;
            Vec::new()
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbRetryableTx (0x6e).

static ARB_RETRYABLE_TX_CONTRACT: Contract = Contract {
    methods: methods![
        ArbRetryableTx::redeemCall: Write,
        ArbRetryableTx::getLifetimeCall: View,
        ArbRetryableTx::getTimeoutCall: View,
        ArbRetryableTx::keepaliveCall: Write,
        ArbRetryableTx::getBeneficiaryCall: View,
        ArbRetryableTx::cancelCall: Write,
        ArbRetryableTx::getCurrentRedeemerCall: View,
        ArbRetryableTx::submitRetryableCall: Write,
    ],
    call: arb_retryable_tx,
};

/// geth's `SloadGas` (Frontier's) and `SstoreSetGas`.
const SLOAD_GAS: u64 = 50;
const SSTORE_SET_GAS: u64 = 20_000;
const TX_GAS: u64 = 21_000;

fn not_found(c: &Call<'_, '_>) -> ArbError {
    if c.env.arbos_version >= 3 { sol_error(ArbRetryableTx::NoTicketWithID {}) } else { error("ticketId not found") }
}

fn arb_retryable_tx(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbRetryableTx::*;
    let state = c.state()?;
    let retryables = state.retryables();
    let now = c.env.timestamp;
    Ok(match selector {
        redeemCall::SELECTOR => {
            let ticket_id = decode::<redeemCall>(args)?.ticketId;
            if c.env.current_retryable == Some(ticket_id) {
                return Err(error("retryable cannot modify itself"));
            }
            let byte_count = retryables.size_bytes(&mut c.ctx, ticket_id, now)?;
            c.burn_as(crate::multigas::STORAGE_ACCESS_WRITE, SLOAD_GAS * byte_count.div_ceil(32))?;
            let ticket = retryables.open_ticket(&mut c.ctx, ticket_id, now)?.ok_or_else(|| not_found(c))?;
            let nonce = ticket.increment_num_tries(&mut c.ctx)? - 1;
            let max_refund = U256::MAX;
            let mut retry = ticket.make_tx(
                &mut c.ctx,
                c.env.chain_id,
                nonce,
                c.env.base_fee,
                0,
                c.info.caller,
                max_refund,
                U256::ZERO,
            )?;
            // What's left to pay after donating the gas: the event, returning the result, and
            // the gas pool's update.
            let zero_event = RedeemScheduled {
                ticketId: B256::ZERO,
                retryTxHash: B256::ZERO,
                sequenceNum: 0,
                donatedGas: 0,
                gasDonor: Address::ZERO,
                maxRefund: U256::ZERO,
                submissionFeeRefund: U256::ZERO,
            };
            let event_cost = super::event_cost(&alloy_sol_types::SolEvent::encode_log_data(&zero_event));
            // The backlog's update: the legacy backlog's read and write, then from ArbOS 50 the
            // constraints' count read first, and from 51 a read and write for each constraint there
            // is.
            let (read, write) = (STORAGE_READ_COST, STORAGE_WRITE_COST);
            // From ArbOS 60 a fixed 20,800, the update itself unmetered.
            let backlog_cost = match state.version {
                0..=49 => read + write,
                50 => read + write + read,
                51..=59 => match state.l2_pricing().constraint_count(&mut c.ctx)? {
                    0 => read + write + read,
                    n => (read + write) + read + read + (n - 1).saturating_mul(read + write),
                },
                _ => read + write,
            };
            let future_gas_costs = event_cost.saturating_add(super::COPY_GAS).saturating_add(backlog_cost);
            let gas_left = c.ctx.burner.gas_left.unwrap_or_default();
            if gas_left < future_gas_costs {
                c.burn(future_gas_costs)?;
            }
            let gas_to_donate = gas_left - future_gas_costs;
            if gas_to_donate < TX_GAS {
                return Err(error("not enough gas to run redeem attempt"));
            }
            retry.gas = gas_to_donate;
            let retry_tx_hash = retry.tx_hash();
            c.emit(&RedeemScheduled {
                ticketId: ticket_id,
                retryTxHash: retry_tx_hash,
                sequenceNum: nonce,
                donatedGas: gas_to_donate,
                gasDonor: c.info.caller,
                maxRefund: max_refund,
                submissionFeeRefund: U256::ZERO,
            })?;
            c.burn_as(crate::multigas::SINGLE_DIM, gas_to_donate)?;
            if state.version >= 60 {
                c.burn(read + write)?;
                state.l2_pricing().shrink_backlog(
                    &mut crate::arbos::Ctx::system(&mut *c.ctx.host),
                    state.version,
                    gas_to_donate,
                )?;
            } else {
                state.l2_pricing().shrink_backlog(&mut c.ctx, state.version, gas_to_donate)?;
            }
            redeemCall::abi_encode_returns(&retry_tx_hash)
        }
        getLifetimeCall::SELECTOR => getLifetimeCall::abi_encode_returns(&U256::from(RETRYABLE_LIFETIME_SECONDS)),
        getTimeoutCall::SELECTOR => {
            let ticket_id = decode::<getTimeoutCall>(args)?.ticketId;
            let ticket =
                retryables.open_ticket(&mut c.ctx, ticket_id, now)?.ok_or_else(|| sol_error(NoTicketWithID {}))?;
            getTimeoutCall::abi_encode_returns(&U256::from(ticket.calculate_timeout(&mut c.ctx)?))
        }
        keepaliveCall::SELECTOR => {
            let ticket_id = decode::<keepaliveCall>(args)?.ticketId;
            let bytes = retryables.size_bytes(&mut c.ctx, ticket_id, now)?;
            if bytes == 0 {
                return Err(not_found(c));
            }
            c.burn_as(crate::multigas::STORAGE_ACCESS_WRITE, bytes.div_ceil(32) * SSTORE_SET_GAS / 100)?;
            let window = now + RETRYABLE_LIFETIME_SECONDS;
            let new_timeout = retryables.keepalive(&mut c.ctx, ticket_id, now, window)?;
            c.emit(&LifetimeExtended { ticketId: ticket_id, newTimeout: U256::from(new_timeout) })?;
            keepaliveCall::abi_encode_returns(&U256::from(new_timeout))
        }
        getBeneficiaryCall::SELECTOR => {
            let ticket_id = decode::<getBeneficiaryCall>(args)?.ticketId;
            let ticket = retryables.open_ticket(&mut c.ctx, ticket_id, now)?.ok_or_else(|| not_found(c))?;
            getBeneficiaryCall::abi_encode_returns(&ticket.beneficiary(&mut c.ctx)?)
        }
        cancelCall::SELECTOR => {
            let ticket_id = decode::<cancelCall>(args)?.ticketId;
            if c.env.current_retryable == Some(ticket_id) {
                return Err(error("retryable cannot modify itself"));
            }
            let ticket = retryables.open_ticket(&mut c.ctx, ticket_id, now)?.ok_or_else(|| not_found(c))?;
            if c.info.caller != ticket.beneficiary(&mut c.ctx)? {
                return Err(error("only the beneficiary may cancel a retryable"));
            }
            retryables.delete(&mut c.ctx, ticket_id)?;
            c.emit(&Canceled { ticketId: ticket_id })?;
            Vec::new()
        }
        getCurrentRedeemerCall::SELECTOR => {
            getCurrentRedeemerCall::abi_encode_returns(&c.env.current_refund_to.unwrap_or_default())
        }
        submitRetryableCall::SELECTOR => {
            decode::<submitRetryableCall>(args)?;
            return Err(sol_error(NotCallable {}));
        }
        _ => return Err(ArbError::BadInput),
    })
}

// ArbStatistics (0x6f).

static ARB_STATISTICS_CONTRACT: Contract =
    Contract { methods: methods![ArbStatistics::getStatsCall: View], call: arb_statistics };

fn arb_statistics(c: &mut Call<'_, '_>, _selector: [u8; 4], _args: &[u8]) -> Res<Vec<u8>> {
    Ok(ArbStatistics::getStatsCall::abi_encode_returns(&ArbStatistics::getStatsReturn {
        _0: U256::from(c.env.block_number),
        _1: U256::ZERO,
        _2: U256::ZERO,
        _3: U256::ZERO,
        _4: U256::ZERO,
        _5: U256::ZERO,
    }))
}

// ArbOwner (0x70), behind the owner check.

static ARB_OWNER_CONTRACT: Contract = Contract {
    methods: methods![
        ArbOwner::addChainOwnerCall: Write,
        ArbOwner::removeChainOwnerCall: Write,
        ArbOwner::isChainOwnerCall: View,
        ArbOwner::getAllChainOwnersCall: View,
        ArbOwner::setL1BaseFeeEstimateInertiaCall: Write,
        ArbOwner::setL2BaseFeeCall: Write,
        ArbOwner::setMinimumL2BaseFeeCall: Write,
        ArbOwner::setSpeedLimitCall: Write,
        ArbOwner::setMaxTxGasLimitCall: Write,
        ArbOwner::setL2GasPricingInertiaCall: Write,
        ArbOwner::setL2GasBacklogToleranceCall: Write,
        ArbOwner::getNetworkFeeAccountCall: View,
        ArbOwner::getInfraFeeAccountCall: View @ 5,
        ArbOwner::setNetworkFeeAccountCall: Write,
        ArbOwner::setInfraFeeAccountCall: Write @ 5,
        ArbOwner::scheduleArbOSUpgradeCall: Write,
        ArbOwner::setL1PricingEquilibrationUnitsCall: Write,
        ArbOwner::setL1PricingInertiaCall: Write,
        ArbOwner::setL1PricingRewardRecipientCall: Write,
        ArbOwner::setL1PricingRewardRateCall: Write,
        ArbOwner::setL1PricePerUnitCall: Write,
        ArbOwner::setPerBatchGasChargeCall: Write,
        ArbOwner::setAmortizedCostCapBipsCall: Write,
        ArbOwner::setInkPriceCall: Write @ 30,
        ArbOwner::setWasmMaxStackDepthCall: Write @ 30,
        ArbOwner::setWasmFreePagesCall: Write @ 30,
        ArbOwner::setWasmPageGasCall: Write @ 30,
        ArbOwner::setWasmPageLimitCall: Write @ 30,
        ArbOwner::setWasmMinInitGasCall: Write @ 30,
        ArbOwner::setWasmInitCostScalarCall: Write @ 30,
        ArbOwner::setWasmExpiryDaysCall: Write @ 30,
        ArbOwner::setWasmKeepaliveDaysCall: Write @ 30,
        ArbOwner::setWasmBlockCacheSizeCall: Write @ 30,
        ArbOwner::addWasmCacheManagerCall: Write @ 30,
        ArbOwner::removeWasmCacheManagerCall: Write @ 30,
        ArbOwner::setWasmMaxSizeCall: Write @ 40,
        ArbOwner::setWasmActivationGasCall: Write @ 59,
        ArbOwner::setMaxStylusContractFragmentsCall: Write @ 60,
        ArbOwner::setCalldataPriceIncreaseCall: Write @ 40,
        ArbOwner::setNativeTokenManagementFromCall: Write @ 41,
        ArbOwner::addNativeTokenOwnerCall: Write @ 41,
        ArbOwner::removeNativeTokenOwnerCall: Write @ 41,
        ArbOwner::isNativeTokenOwnerCall: View @ 41,
        ArbOwner::getAllNativeTokenOwnersCall: View @ 41,
        ArbOwner::setMaxBlockGasLimitCall: Write @ 50,
        ArbOwner::setParentGasFloorPerTokenCall: Write @ 50,
        ArbOwner::setGasBacklogCall: Write @ 50,
        ArbOwner::setGasPricingConstraintsCall: Write @ 50,
        ArbOwner::setTransactionFilteringFromCall: Write @ 60,
        ArbOwner::addTransactionFiltererCall: Write @ 60,
        ArbOwner::removeTransactionFiltererCall: Write @ 60,
        ArbOwner::isTransactionFiltererCall: View @ 60,
        ArbOwner::getAllTransactionFilterersCall: View @ 60,
        ArbOwner::setFilteredFundsRecipientCall: Write @ 60,
        ArbOwner::getFilteredFundsRecipientCall: View @ 60,
        ArbOwner::setMultiGasPricingConstraintsCall: Write @ 60,
        ArbOwner::setCollectTipsCall: Write @ 60,
    ],
    call: arb_owner,
};

fn arb_owner(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbOwner::*;
    let state = c.state()?;
    let owners = state.chain_owners();
    let l1 = state.l1_pricing();
    let l2 = state.l2_pricing();
    let ctx = &mut c.ctx;
    match selector {
        addChainOwnerCall::SELECTOR => {
            let owner = decode::<addChainOwnerCall>(args)?.newOwner;
            owners.add(ctx, owner)?;
            owner_event(ctx, state.version, &ChainOwnerAdded { owner })?;
        }
        removeChainOwnerCall::SELECTOR => {
            let owner = decode::<removeChainOwnerCall>(args)?.ownerToRemove;
            if !owners.is_member(ctx, owner).unwrap_or(false) {
                return Err(error("tried to remove non-owner"));
            }
            owners.remove(ctx, owner, state.version)?;
            owner_event(ctx, state.version, &ChainOwnerRemoved { owner })?;
        }
        isChainOwnerCall::SELECTOR => {
            let call: isChainOwnerCall = decode(args)?;
            return Ok(isChainOwnerCall::abi_encode_returns(&owners.is_member(ctx, call.addr)?));
        }
        getAllChainOwnersCall::SELECTOR => {
            return Ok(getAllChainOwnersCall::abi_encode_returns(&owners.members(ctx, MAX_MEMBERS)?));
        }
        setL1BaseFeeEstimateInertiaCall::SELECTOR => {
            l1.set_inertia(ctx, decode::<setL1BaseFeeEstimateInertiaCall>(args)?.inertia)?;
        }
        setL2BaseFeeCall::SELECTOR => l2.set_base_fee(ctx, decode::<setL2BaseFeeCall>(args)?.priceInWei)?,
        setMinimumL2BaseFeeCall::SELECTOR => {
            l2.set_min_base_fee(ctx, decode::<setMinimumL2BaseFeeCall>(args)?.priceInWei)?;
        }
        // Zero is refused at every version by the latest release.
        setSpeedLimitCall::SELECTOR => {
            let limit = decode::<setSpeedLimitCall>(args)?.limit;
            if limit == 0 {
                return Err(error("speed limit must be nonzero"));
            }
            l2.set_speed_limit(ctx, limit)?;
        }
        // From ArbOS 50 the per-transaction limit, the per-block one before.
        setMaxTxGasLimitCall::SELECTOR => {
            let limit = decode::<setMaxTxGasLimitCall>(args)?.limit;
            if state.version >= 50 {
                l2.set_per_tx_gas_limit(ctx, limit)?;
            } else {
                l2.set_per_block_gas_limit(ctx, limit)?;
            }
        }
        setMaxBlockGasLimitCall::SELECTOR => {
            l2.set_per_block_gas_limit(ctx, decode::<setMaxBlockGasLimitCall>(args)?.limit)?
        }
        setParentGasFloorPerTokenCall::SELECTOR => {
            l1.set_parent_gas_floor_per_token(ctx, decode::<setParentGasFloorPerTokenCall>(args)?.floorPerToken)?;
        }
        setGasBacklogCall::SELECTOR => l2.set_gas_backlog(ctx, decode::<setGasBacklogCall>(args)?.backlog)?,
        setGasPricingConstraintsCall::SELECTOR => {
            use crate::arbos::pricing::{Constraint, MAX_PRICING_CONSTRAINTS};
            let list = decode::<setGasPricingConstraintsCall>(args)?.constraints;
            if (51..60).contains(&state.version) && list.len() > MAX_PRICING_CONSTRAINTS {
                return Err(error("too many constraints. Max: 20"));
            }
            if list.iter().any(|[target, window, _]| *target == 0 || *window == 0) {
                return Err(error("invalid constraint: target and window must be nonzero"));
            }
            let list: Vec<Constraint> =
                list.iter().map(|&[target, window, backlog]| Constraint { target, window, backlog }).collect();
            l2.set_constraints(ctx, &list)?;
        }
        setL2GasPricingInertiaCall::SELECTOR => {
            let sec = decode::<setL2GasPricingInertiaCall>(args)?.sec;
            if sec == 0 {
                return Err(error("price inertia must be nonzero"));
            }
            l2.set_pricing_inertia(ctx, sec)?;
        }
        setL2GasBacklogToleranceCall::SELECTOR => {
            l2.set_backlog_tolerance(ctx, decode::<setL2GasBacklogToleranceCall>(args)?.sec)?;
        }
        getNetworkFeeAccountCall::SELECTOR => {
            return Ok(getNetworkFeeAccountCall::abi_encode_returns(&state.network_fee_account(ctx)?));
        }
        getInfraFeeAccountCall::SELECTOR => {
            return Ok(getInfraFeeAccountCall::abi_encode_returns(&state.infra_fee_account(ctx)?));
        }
        setNetworkFeeAccountCall::SELECTOR => {
            state.set_network_fee_account(ctx, decode::<setNetworkFeeAccountCall>(args)?.newNetworkFeeAccount)?;
        }
        setInfraFeeAccountCall::SELECTOR => {
            state.set_infra_fee_account(ctx, decode::<setInfraFeeAccountCall>(args)?.newInfraFeeAccount)?;
        }
        scheduleArbOSUpgradeCall::SELECTOR => {
            let call: scheduleArbOSUpgradeCall = decode(args)?;
            state.schedule_upgrade(ctx, call.newVersion, call.timestamp)?;
        }
        setL1PricingEquilibrationUnitsCall::SELECTOR => {
            l1.set_equilibration_units(ctx, decode::<setL1PricingEquilibrationUnitsCall>(args)?.equilibrationUnits)?;
        }
        setL1PricingInertiaCall::SELECTOR => l1.set_inertia(ctx, decode::<setL1PricingInertiaCall>(args)?.inertia)?,
        setL1PricingRewardRecipientCall::SELECTOR => {
            l1.set_pay_rewards_to(ctx, decode::<setL1PricingRewardRecipientCall>(args)?.recipient)?;
        }
        setL1PricingRewardRateCall::SELECTOR => {
            l1.set_per_unit_reward(ctx, decode::<setL1PricingRewardRateCall>(args)?.weiPerUnit)?;
        }
        setL1PricePerUnitCall::SELECTOR => {
            l1.set_price_per_unit(ctx, decode::<setL1PricePerUnitCall>(args)?.pricePerUnit)?;
        }
        setPerBatchGasChargeCall::SELECTOR => {
            l1.set_per_batch_gas_cost(ctx, decode::<setPerBatchGasChargeCall>(args)?.cost)?;
        }
        setAmortizedCostCapBipsCall::SELECTOR => {
            l1.set_amortized_cost_cap_bips(ctx, decode::<setAmortizedCostCapBipsCall>(args)?.cap)?;
        }
        setCalldataPriceIncreaseCall::SELECTOR => {
            let enable = decode::<setCalldataPriceIncreaseCall>(args)?.enable;
            let mut features = state.features(ctx)?;
            features.set_bit(0, enable);
            state.set_features(ctx, features)?;
        }
        setNativeTokenManagementFromCall::SELECTOR => {
            let timestamp = decode::<setNativeTokenManagementFromCall>(args)?.timestamp;
            let now = c.env.timestamp;
            if !enable_time_accepted(state.native_token_enabled_from(ctx)?, now, timestamp) {
                return Err(error("native token feature must be enabled at least 7 days in the future"));
            }
            state.set_native_token_enabled_from(ctx, timestamp)?;
        }
        addNativeTokenOwnerCall::SELECTOR => {
            let owner = decode::<addNativeTokenOwnerCall>(args)?.newOwner;
            let from = state.native_token_enabled_from(ctx)?;
            if from == 0 || from > c.env.timestamp {
                return Err(error("native token feature is not enabled yet"));
            }
            state.native_token_owners().add(ctx, owner)?;
            owner_event(ctx, state.version, &NativeTokenOwnerAdded { owner })?;
        }
        removeNativeTokenOwnerCall::SELECTOR => {
            let owner = decode::<removeNativeTokenOwnerCall>(args)?.ownerToRemove;
            let owners = state.native_token_owners();
            if !owners.is_member(ctx, owner)? {
                return Err(error("tried to remove non native token owner"));
            }
            owners.remove(ctx, owner, state.version)?;
            owner_event(ctx, state.version, &NativeTokenOwnerRemoved { owner })?;
        }
        isNativeTokenOwnerCall::SELECTOR => {
            let call: isNativeTokenOwnerCall = decode(args)?;
            return Ok(isNativeTokenOwnerCall::abi_encode_returns(
                &state.native_token_owners().is_member(ctx, call.addr)?,
            ));
        }
        getAllNativeTokenOwnersCall::SELECTOR => {
            return Ok(getAllNativeTokenOwnersCall::abi_encode_returns(
                &state.native_token_owners().members(ctx, MAX_MEMBERS)?,
            ));
        }
        setTransactionFilteringFromCall::SELECTOR => {
            let timestamp = decode::<setTransactionFilteringFromCall>(args)?.timestamp;
            if !enable_time_accepted(state.transaction_filtering_from(ctx)?, c.env.timestamp, timestamp) {
                return Err(error("transaction filtering must be enabled at least 7 days in the future"));
            }
            state.set_transaction_filtering_from(ctx, timestamp)?;
        }
        addTransactionFiltererCall::SELECTOR => {
            let filterer = decode::<addTransactionFiltererCall>(args)?.filterer;
            let from = state.transaction_filtering_from(ctx)?;
            if from == 0 || from > c.env.timestamp {
                return Err(error("transaction filtering is not enabled yet"));
            }
            state.transaction_filterers().add(ctx, filterer)?;
            owner_event(ctx, state.version, &TransactionFiltererAdded { filterer })?;
        }
        removeTransactionFiltererCall::SELECTOR => {
            let filterer = decode::<removeTransactionFiltererCall>(args)?.filterer;
            let filterers = state.transaction_filterers();
            if !filterers.is_member(ctx, filterer)? {
                return Err(error("tried to remove a non-filterer"));
            }
            filterers.remove(ctx, filterer, state.version)?;
            owner_event(ctx, state.version, &TransactionFiltererRemoved { filterer })?;
        }
        isTransactionFiltererCall::SELECTOR => {
            let call: isTransactionFiltererCall = decode(args)?;
            return Ok(isTransactionFiltererCall::abi_encode_returns(
                &state.transaction_filterers().is_member(ctx, call.filterer)?,
            ));
        }
        getAllTransactionFilterersCall::SELECTOR => {
            return Ok(getAllTransactionFilterersCall::abi_encode_returns(
                &state.transaction_filterers().members(ctx, MAX_MEMBERS)?,
            ));
        }
        setFilteredFundsRecipientCall::SELECTOR => {
            let recipient = decode::<setFilteredFundsRecipientCall>(args)?.newRecipient;
            state.set_filtered_funds_recipient(ctx, recipient)?;
            owner_event(ctx, state.version, &FilteredFundsRecipientSet { newRecipient: recipient })?;
        }
        getFilteredFundsRecipientCall::SELECTOR => {
            return Ok(getFilteredFundsRecipientCall::abi_encode_returns(&state.filtered_funds_recipient(ctx)?));
        }
        setMultiGasPricingConstraintsCall::SELECTOR => {
            use crate::arbos::pricing::{MAX_MULTI_GAS_EXPONENT, MultiConstraint, multi_gas_exponents};
            let list = decode::<setMultiGasPricingConstraintsCall>(args)?.constraints;
            let mut constraints = Vec::with_capacity(list.len());
            for given in &list {
                if given.targetPerSec == 0 || given.adjustmentWindowSecs == 0 {
                    return Err(error("invalid constraint: target and window must be nonzero"));
                }
                let mut constraint = MultiConstraint {
                    target: given.targetPerSec,
                    window: given.adjustmentWindowSecs,
                    backlog: given.backlog,
                    ..Default::default()
                };
                for resource in &given.resources {
                    if !(1..crate::arbos::pricing::RESOURCE_KINDS as u8).contains(&resource.resource) {
                        return Err(error("invalid resource kind"));
                    }
                    constraint.weights[usize::from(resource.resource)] = resource.weight;
                }
                constraints.push(constraint);
            }
            if multi_gas_exponents(&constraints).iter().any(|e| *e > MAX_MULTI_GAS_EXPONENT) {
                return Err(error("constraint exponent too large"));
            }
            l2.set_multi_constraints(ctx, &constraints)?;
        }
        setCollectTipsCall::SELECTOR => state.set_collect_tips(ctx, decode::<setCollectTipsCall>(args)?.collect)?,
        selector if STYLUS_OWNER_SELECTORS.contains(&selector) => {
            return arb_owner_stylus(ctx, &state, selector, args);
        }
        _ => return Err(ArbError::BadInput),
    }
    Ok(Vec::new())
}

/// Whether a feature's start time may become `timestamp`: 0 turns it off; otherwise at least a week
/// out, unless it has started, and no earlier than one within the week.
fn enable_time_accepted(stored: u64, now: u64, timestamp: u64) -> bool {
    if timestamp == 0 {
        return true;
    }
    let week = now.saturating_add(604_800);
    match stored {
        0 => timestamp >= week,
        s if s <= now => true,
        s if s <= week => timestamp >= s,
        _ => timestamp >= week,
    }
}

/// An ArbOwner event from ArbOS 60: its cost must fit the call's gas, but a failure is a revert
/// (which costs an owner nothing), not a halt.
fn owner_event(ctx: &mut crate::arbos::Ctx<'_>, version: u64, event: &impl alloy_sol_types::SolEvent) -> Res<()> {
    if version < 60 {
        return Ok(());
    }
    let log = event.encode_log_data();
    ctx.burn(crate::multigas::HISTORY_GROWTH, super::event_cost(&log))
        .map_err(|_| error("not enough gas for the event"))?;
    ctx.host.emit(ARB_OWNER, log.topics().to_vec(), log.data);
    Ok(())
}

// ArbFilteredTransactionsManager (0x74, ArbOS 60 on): its calls are charged by the wrapper in
// `super::filterer_call`.

static ARB_FILTERED_TRANSACTIONS_MANAGER_CONTRACT: Contract = Contract {
    methods: methods![
        ArbFilteredTransactionsManager::addFilteredTransactionCall: Write @ 60,
        ArbFilteredTransactionsManager::deleteFilteredTransactionCall: Write @ 60,
        ArbFilteredTransactionsManager::isTransactionFilteredCall: View @ 60,
    ],
    call: arb_filtered_transactions_manager,
};

fn arb_filtered_transactions_manager(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use crate::arbos::state::{FILTERED_TRANSACTIONS_ADDRESS, filtered_slot};
    use ArbFilteredTransactionsManager::*;
    let state = c.state()?;
    if selector == isTransactionFilteredCall::SELECTOR {
        let hash = decode::<isTransactionFilteredCall>(args)?.txHash;
        let value = c.ctx.read_account(FILTERED_TRANSACTIONS_ADDRESS, filtered_slot(hash))?;
        return Ok(isTransactionFilteredCall::abi_encode_returns(&(value == B256::with_last_byte(1))));
    }
    if !state.transaction_filterers().is_member(&mut c.ctx, c.info.caller)? {
        return Err(error("only transaction filterers can edit the list"));
    }
    if selector == addFilteredTransactionCall::SELECTOR {
        let hash = decode::<addFilteredTransactionCall>(args)?.txHash;
        c.ctx.write_account(FILTERED_TRANSACTIONS_ADDRESS, filtered_slot(hash), B256::with_last_byte(1))?;
        c.emit(&FilteredTransactionAdded { txHash: hash })?;
    } else {
        let hash = decode::<deleteFilteredTransactionCall>(args)?.txHash;
        c.ctx.write_account(FILTERED_TRANSACTIONS_ADDRESS, filtered_slot(hash), B256::ZERO)?;
        c.emit(&FilteredTransactionDeleted { txHash: hash })?;
    }
    Ok(Vec::new())
}

// ArbosActs (0xa4b05): only ArbOS's own transactions use its methods.

static ARBOS_ACTS_CONTRACT: Contract = Contract {
    methods: methods![
        ArbosActs::startBlockCall: Write,
        ArbosActs::batchPostingReportCall: Write,
        ArbosActs::batchPostingReportV2Call: Write,
    ],
    call: arbos_acts,
};

fn arbos_acts(_c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    match selector {
        ArbosActs::startBlockCall::SELECTOR => decode::<ArbosActs::startBlockCall>(args).map(drop)?,
        ArbosActs::batchPostingReportCall::SELECTOR => decode::<ArbosActs::batchPostingReportCall>(args).map(drop)?,
        _ => decode::<ArbosActs::batchPostingReportV2Call>(args).map(drop)?,
    }
    Err(sol_error(ArbosActs::CallerNotArbOS {}))
}

// ArbNativeTokenManager (0x73, ArbOS 41 on).

static ARB_NATIVE_TOKEN_MANAGER_CONTRACT: Contract = Contract {
    methods: methods![
        ArbNativeTokenManager::mintNativeTokenCall: Write @ 41,
        ArbNativeTokenManager::burnNativeTokenCall: Write @ 41,
    ],
    call: arb_native_token_manager,
};

/// A transfer's warm access and value costs, which minting and burning pay.
const NATIVE_TOKEN_MOVE_GAS: u64 = 100 + 9_000;

fn arb_native_token_manager(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbNativeTokenManager::*;
    let state = c.state()?;
    let caller = c.info.caller;
    if !state.native_token_owners().is_member(&mut c.ctx, caller)? {
        return Err(ArbError::ConsumeAll("only native token owners can mint or burn".into()));
    }
    c.burn_as(crate::multigas::STORAGE_ACCESS_WRITE, NATIVE_TOKEN_MOVE_GAS)?;
    if selector == mintNativeTokenCall::SELECTOR {
        let amount = decode::<mintNativeTokenCall>(args)?.amount;
        c.ctx.mint(caller, amount)?;
        c.emit(&NativeTokenMinted { to: caller, amount })?;
    } else {
        let amount = decode::<burnNativeTokenCall>(args)?.amount;
        if c.ctx.host.balance(caller)? < amount {
            return Err(error("burn amount exceeds balance"));
        }
        c.ctx.transfer(Some(caller), None, amount)?;
        c.emit(&NativeTokenBurned { from: caller, amount })?;
    }
    Ok(Vec::new())
}

// Stylus's precompiles and ArbOwner's Stylus setters.

use crate::arbos::programs::{Inactive, ProgramEntry, StylusParams, check_active, hours};

const STYLUS_OWNER_SELECTORS: [[u8; 4]; 15] = {
    use ArbOwner::*;
    [
        setInkPriceCall::SELECTOR,
        setWasmMaxStackDepthCall::SELECTOR,
        setWasmFreePagesCall::SELECTOR,
        setWasmPageGasCall::SELECTOR,
        setWasmPageLimitCall::SELECTOR,
        setWasmMinInitGasCall::SELECTOR,
        setWasmInitCostScalarCall::SELECTOR,
        setWasmExpiryDaysCall::SELECTOR,
        setWasmKeepaliveDaysCall::SELECTOR,
        setWasmBlockCacheSizeCall::SELECTOR,
        addWasmCacheManagerCall::SELECTOR,
        removeWasmCacheManagerCall::SELECTOR,
        setWasmMaxSizeCall::SELECTOR,
        setWasmActivationGasCall::SELECTOR,
        setMaxStylusContractFragmentsCall::SELECTOR,
    ]
};

/// ArbOwner's Stylus setters: each reads the parameter word, changes a field or two and writes it
/// back in the current version's layout.
fn arb_owner_stylus(
    ctx: &mut crate::arbos::Ctx<'_>,
    state: &crate::arbos::ArbosState,
    selector: [u8; 4],
    args: &[u8],
) -> Res<Vec<u8>> {
    use ArbOwner::*;
    let programs = state.programs();
    let version = state.version;
    let set = |ctx: &mut crate::arbos::Ctx<'_>, change: &dyn Fn(&mut StylusParams)| -> Res<Vec<u8>> {
        let mut params = programs.params(ctx, version)?;
        change(&mut params);
        programs.set_params(ctx, &params, version)?;
        Ok(Vec::new())
    };
    match selector {
        setInkPriceCall::SELECTOR => {
            let price = decode::<setInkPriceCall>(args)?.price;
            if price == 0 || price > (1 << 24) - 1 {
                return Err(error("ink price must be a positive uint24"));
            }
            set(ctx, &|p| p.ink_price = price)
        }
        setWasmMaxStackDepthCall::SELECTOR => {
            let depth = decode::<setWasmMaxStackDepthCall>(args)?.depth;
            set(ctx, &|p| p.max_stack_depth = depth)
        }
        setWasmFreePagesCall::SELECTOR => {
            let pages = decode::<setWasmFreePagesCall>(args)?.pages;
            set(ctx, &|p| p.free_pages = pages)
        }
        setWasmPageGasCall::SELECTOR => {
            let gas = decode::<setWasmPageGasCall>(args)?.gas;
            set(ctx, &|p| p.page_gas = gas)
        }
        setWasmPageLimitCall::SELECTOR => {
            let limit = decode::<setWasmPageLimitCall>(args)?.limit;
            set(ctx, &|p| p.page_limit = limit)
        }
        setWasmMinInitGasCall::SELECTOR => {
            let call = decode::<setWasmMinInitGasCall>(args)?;
            let units = |gas: u64, unit: u64| gas.div_ceil(unit).min(255) as u8;
            let (init, cached) = (units(u64::from(call.gas), 128), units(u64::from(call.cached), 32));
            set(ctx, &|p| {
                p.min_init_gas = init;
                p.min_cached_init_gas = cached;
            })
        }
        setWasmInitCostScalarCall::SELECTOR => {
            let percent = decode::<setWasmInitCostScalarCall>(args)?.percent;
            let scalar = percent.div_ceil(2).min(255) as u8;
            set(ctx, &|p| p.init_cost_scalar = scalar)
        }
        setWasmExpiryDaysCall::SELECTOR => {
            let days = decode::<setWasmExpiryDaysCall>(args)?._days;
            set(ctx, &|p| p.expiry_days = days)
        }
        setWasmKeepaliveDaysCall::SELECTOR => {
            let days = decode::<setWasmKeepaliveDaysCall>(args)?._days;
            set(ctx, &|p| p.keepalive_days = days)
        }
        setWasmBlockCacheSizeCall::SELECTOR => {
            let count = decode::<setWasmBlockCacheSizeCall>(args)?.count;
            set(ctx, &|p| p.block_cache_size = count)
        }
        setWasmMaxSizeCall::SELECTOR => {
            let size = decode::<setWasmMaxSizeCall>(args)?.size;
            set(ctx, &|p| p.max_wasm_size = size)
        }
        setMaxStylusContractFragmentsCall::SELECTOR => {
            let count = decode::<setMaxStylusContractFragmentsCall>(args)?.count;
            set(ctx, &|p| p.max_fragment_count = count)
        }
        setWasmActivationGasCall::SELECTOR => {
            programs.set_activation_gas(ctx, decode::<setWasmActivationGasCall>(args)?.gas)?;
            Ok(Vec::new())
        }
        addWasmCacheManagerCall::SELECTOR => {
            programs.cache_managers().add(ctx, decode::<addWasmCacheManagerCall>(args)?.manager)?;
            Ok(Vec::new())
        }
        removeWasmCacheManagerCall::SELECTOR => {
            let manager = decode::<removeWasmCacheManagerCall>(args)?.manager;
            let managers = programs.cache_managers();
            if !managers.is_member(ctx, manager)? {
                return Err(error("tried to remove non-manager"));
            }
            managers.remove(ctx, manager, version)?;
            Ok(Vec::new())
        }
        _ => Err(ArbError::BadInput),
    }
}

/// The Solidity error for a program that can't run.
fn inactive_error(inactive: Inactive) -> ArbError {
    match inactive {
        Inactive::NotActivated => sol_error(ArbWasm::ProgramNotActivated {}),
        Inactive::NeedsUpgrade { version, stylus_version } => {
            sol_error(ArbWasm::ProgramNeedsUpgrade { version, stylusVersion: stylus_version })
        }
        Inactive::Expired { age } => sol_error(ArbWasm::ProgramExpired { ageInSeconds: age }),
    }
}

/// An account's code hash as ArbOS reads it: 2,600 flat, the access list untouched; zero for an
/// absent account.
fn code_hash_of(c: &mut Call<'_, '_>, address: Address) -> Res<B256> {
    c.burn_as(crate::multigas::STORAGE_ACCESS_READ, 2_600)?;
    c.ctx.host.code_hash(address)
}

static ARB_WASM_CONTRACT: Contract = Contract {
    methods: methods![
        ArbWasm::activateProgramCall: Payable @ 30,
        ArbWasm::codehashKeepaliveCall: Payable @ 30,
        ArbWasm::stylusVersionCall: View @ 30,
        ArbWasm::inkPriceCall: View @ 30,
        ArbWasm::maxStackDepthCall: View @ 30,
        ArbWasm::freePagesCall: View @ 30,
        ArbWasm::pageGasCall: View @ 30,
        ArbWasm::pageRampCall: View @ 30,
        ArbWasm::pageLimitCall: View @ 30,
        ArbWasm::minInitGasCall: View @ 30,
        ArbWasm::initCostScalarCall: View @ 30,
        ArbWasm::expiryDaysCall: View @ 30,
        ArbWasm::keepaliveDaysCall: View @ 30,
        ArbWasm::blockCacheSizeCall: View @ 30,
        ArbWasm::activationGasCall: View @ 59,
        ArbWasm::codehashVersionCall: View @ 30,
        ArbWasm::codehashAsmSizeCall: View @ 30,
        ArbWasm::programVersionCall: View @ 30,
        ArbWasm::programInitGasCall: View @ 30,
        ArbWasm::programMemoryFootprintCall: View @ 30,
        ArbWasm::programTimeLeftCall: View @ 30,
    ],
    call: arb_wasm,
};

fn arb_wasm(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbWasm::*;
    let state = c.state()?;
    let programs = state.programs();
    let (version, now) = (state.version, c.env.timestamp);
    // P and the active check: the entry, or the Solidity error it gives.
    let active = |c: &mut Call<'_, '_>, params: &StylusParams, codehash: B256| -> Res<ProgramEntry> {
        let entry = programs.entry(&mut c.ctx, codehash)?;
        check_active(&entry, params, now).map_err(inactive_error)?;
        Ok(entry)
    };
    Ok(match selector {
        activateProgramCall::SELECTOR => {
            let program = decode::<activateProgramCall>(args)?.program;
            return crate::stylus::activate::activate_program(c, &state, program);
        }
        codehashKeepaliveCall::SELECTOR => {
            let codehash = decode::<codehashKeepaliveCall>(args)?.codehash;
            let params = programs.params(&mut c.ctx, version)?;
            let mut entry = active(c, &params, codehash)?;
            let age = entry.age(now);
            if age < u64::from(params.keepalive_days) * 86_400 {
                return Err(sol_error(ProgramKeepaliveTooSoon { ageInSeconds: age }));
            }
            let bytes = entry.asm_kb.saturating_mul(1_024);
            let fee = programs.data_pricer().update(&mut c.ctx, bytes, now)?;
            entry.activated_at = hours(now);
            programs.set_entry(&mut c.ctx, codehash, &entry)?;
            pay_data_fee(c, &state, fee)?;
            c.emit(&ProgramLifetimeExtended { codehash, dataFee: fee })?;
            Vec::new()
        }
        activationGasCall::SELECTOR => {
            activationGasCall::abi_encode_returns(&programs.activation_gas(&mut c.ctx, version)?)
        }
        codehashVersionCall::SELECTOR | codehashAsmSizeCall::SELECTOR => {
            let codehash = B256::from_slice(args.get(..32).ok_or(ArbError::BadInput)?);
            let params = programs.params(&mut c.ctx, version)?;
            let entry = active(c, &params, codehash)?;
            if selector == codehashVersionCall::SELECTOR {
                codehashVersionCall::abi_encode_returns(&entry.version)
            } else {
                codehashAsmSizeCall::abi_encode_returns(&entry.asm_kb.saturating_mul(1_024))
            }
        }
        programVersionCall::SELECTOR => {
            let program = decode::<programVersionCall>(args)?.program;
            let codehash = code_hash_of(c, program)?;
            let params = programs.params(&mut c.ctx, version)?;
            programVersionCall::abi_encode_returns(&active(c, &params, codehash)?.version)
        }
        programInitGasCall::SELECTOR | programMemoryFootprintCall::SELECTOR | programTimeLeftCall::SELECTOR => {
            let program = Address::from_word(B256::from_slice(args.get(..32).ok_or(ArbError::BadInput)?));
            let params = programs.params(&mut c.ctx, version)?;
            let codehash = code_hash_of(c, program)?;
            let entry = active(c, &params, codehash)?;
            match selector {
                programInitGasCall::SELECTOR => {
                    let cached = params.cached_gas(&entry);
                    let init = params.init_gas(&entry);
                    let gas = if params.version > 1 { init.saturating_add(cached) } else { init };
                    programInitGasCall::abi_encode_returns(&programInitGasReturn { gas, gasWhenCached: cached })
                }
                programMemoryFootprintCall::SELECTOR => {
                    programMemoryFootprintCall::abi_encode_returns(&entry.footprint)
                }
                _ => {
                    let left = (u64::from(params.expiry_days) * 86_400).saturating_sub(entry.age(now));
                    programTimeLeftCall::abi_encode_returns(&left)
                }
            }
        }
        _ => {
            let params = programs.params(&mut c.ctx, version)?;
            match selector {
                stylusVersionCall::SELECTOR => stylusVersionCall::abi_encode_returns(&params.version),
                inkPriceCall::SELECTOR => inkPriceCall::abi_encode_returns(&params.ink_price),
                maxStackDepthCall::SELECTOR => maxStackDepthCall::abi_encode_returns(&params.max_stack_depth),
                freePagesCall::SELECTOR => freePagesCall::abi_encode_returns(&params.free_pages),
                pageGasCall::SELECTOR => pageGasCall::abi_encode_returns(&params.page_gas),
                pageRampCall::SELECTOR => pageRampCall::abi_encode_returns(&crate::arbos::programs::PAGE_RAMP),
                pageLimitCall::SELECTOR => pageLimitCall::abi_encode_returns(&params.page_limit),
                minInitGasCall::SELECTOR => {
                    if version < 32 {
                        return Err(error("minInitGas isn't available before ArbOS 32"));
                    }
                    minInitGasCall::abi_encode_returns(&minInitGasReturn {
                        gas: u64::from(params.min_init_gas) * 128,
                        cached: u64::from(params.min_cached_init_gas) * 32,
                    })
                }
                initCostScalarCall::SELECTOR => {
                    initCostScalarCall::abi_encode_returns(&(u64::from(params.init_cost_scalar) * 2))
                }
                expiryDaysCall::SELECTOR => expiryDaysCall::abi_encode_returns(&params.expiry_days),
                keepaliveDaysCall::SELECTOR => keepaliveDaysCall::abi_encode_returns(&params.keepalive_days),
                blockCacheSizeCall::SELECTOR => blockCacheSizeCall::abi_encode_returns(&params.block_cache_size),
                _ => return Err(ArbError::BadInput),
            }
        }
    })
}

/// The data fee of an activation or keepalive: the value sent must cover the fee, which goes to the
/// network fee account, the rest back to the caller; both moves happen even at zero.
pub(crate) fn pay_data_fee(c: &mut Call<'_, '_>, state: &crate::arbos::ArbosState, fee: U256) -> Res<()> {
    let value = c.info.value;
    if value < fee {
        return Err(sol_error(ArbWasm::ProgramInsufficientValue { have: value, want: fee }));
    }
    let network = state.network_fee_account(&mut c.ctx)?;
    c.ctx.transfer(Some(ARB_WASM), Some(network), fee)?;
    c.ctx.transfer(Some(ARB_WASM), Some(c.info.caller), value - fee)
}

static ARB_WASM_CACHE_CONTRACT: Contract = Contract {
    methods: methods![
        ArbWasmCache::isCacheManagerCall: View @ 30,
        ArbWasmCache::allCacheManagersCall: View @ 30,
        ArbWasmCache::cacheCodehashCall: Write @ 30 ..= 30,
        ArbWasmCache::cacheProgramCall: Write @ 31,
        ArbWasmCache::evictCodehashCall: Write @ 30,
        ArbWasmCache::codehashIsCachedCall: View @ 30,
    ],
    call: arb_wasm_cache,
};

fn arb_wasm_cache(c: &mut Call<'_, '_>, selector: [u8; 4], args: &[u8]) -> Res<Vec<u8>> {
    use ArbWasmCache::*;
    let state = c.state()?;
    let programs = state.programs();
    Ok(match selector {
        isCacheManagerCall::SELECTOR => {
            let manager = decode::<isCacheManagerCall>(args)?.manager;
            isCacheManagerCall::abi_encode_returns(&programs.cache_managers().is_member(&mut c.ctx, manager)?)
        }
        allCacheManagersCall::SELECTOR => {
            allCacheManagersCall::abi_encode_returns(&programs.cache_managers().members(&mut c.ctx, MAX_MEMBERS)?)
        }
        codehashIsCachedCall::SELECTOR => {
            let codehash = decode::<codehashIsCachedCall>(args)?.codehash;
            codehashIsCachedCall::abi_encode_returns(&programs.entry(&mut c.ctx, codehash)?.cached)
        }
        cacheCodehashCall::SELECTOR => {
            set_cached(c, &state, decode::<cacheCodehashCall>(args)?.codehash, true)?;
            Vec::new()
        }
        cacheProgramCall::SELECTOR => {
            let program = decode::<cacheProgramCall>(args)?.addr;
            let codehash = code_hash_of(c, program)?;
            set_cached(c, &state, codehash, true)?;
            Vec::new()
        }
        evictCodehashCall::SELECTOR => {
            set_cached(c, &state, decode::<evictCodehashCall>(args)?.codehash, false)?;
            Vec::new()
        }
        _ => return Err(ArbError::BadInput),
    })
}

/// Caching or evicting a program, by a cache manager or a chain owner.
fn set_cached(c: &mut Call<'_, '_>, state: &crate::arbos::ArbosState, codehash: B256, want: bool) -> Res<()> {
    let programs = state.programs();
    let caller = c.info.caller;
    if !programs.cache_managers().is_member(&mut c.ctx, caller)?
        && !state.chain_owners().is_member(&mut c.ctx, caller)?
    {
        return Err(ArbError::ConsumeAll("not a cache manager or chain owner".into()));
    }
    let params = programs.params(&mut c.ctx, state.version)?;
    let mut entry = programs.entry(&mut c.ctx, codehash)?;
    if want && entry.version != params.version {
        return Err(sol_error(ArbWasm::ProgramNeedsUpgrade { version: entry.version, stylusVersion: params.version }));
    }
    if want && entry.expired(c.env.timestamp, &params) {
        return Err(sol_error(ArbWasm::ProgramExpired { ageInSeconds: entry.age(c.env.timestamp) }));
    }
    if entry.cached == want {
        return Ok(());
    }
    c.emit(&ArbWasmCache::UpdateProgramCache { manager: caller, codehash, cached: want })?;
    // A storage read.
    c.burn_as(crate::multigas::STORAGE_ACCESS_READ, u64::from(entry.init_cost))?;
    programs.module_hash(&mut c.ctx, codehash)?;
    entry.cached = want;
    programs.set_entry(&mut c.ctx, codehash, &entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliasing_round_trips_and_wraps() {
        let l1 = address!("0xffffffffffffffffffffffffffffffffffffffff");
        // The sum wraps past 2^160.
        assert_eq!(remap_l1_address(l1), address!("0x1111000000000000000000000000000000001110"));
        assert_eq!(inverse_remap_l1_address(remap_l1_address(l1)), l1);
        let a = address!("0x84aac5e6437269b9ff338251b2e88fb363704a21");
        assert_eq!(inverse_remap_l1_address(remap_l1_address(a)), a);
    }

    #[test]
    fn compressed_addresses_decode_as_go_ethereum_streams_them() {
        let a = Address::repeat_byte(0xab);
        let full = alloy_rlp::encode(a.as_slice());
        assert_eq!(full.len(), 21);
        let (content, read) = rlp_string(&full, 21).unwrap();
        assert_eq!((content, read), (a.as_slice(), 21));
        // Indexes: one byte below 0x80 is itself, larger ones a string; no leading zeros.
        assert_eq!(rlp_uint64(&alloy_rlp::encode(5u64), 9).unwrap(), (5, 1));
        assert_eq!(rlp_uint64(&alloy_rlp::encode(300u64), 9).unwrap(), (300, 3));
        assert!(rlp_uint64(&[0x00], 9).is_err());
        assert!(rlp_uint64(&[0x82, 0x00, 0x01], 9).is_err());
        assert!(rlp_uint64(&[0x81, 0x05], 9).is_err());
        assert!(rlp_string(&[0xc0], 21).is_err());
    }

    #[test]
    fn methods_have_their_interfaces_selectors() {
        // Spot checks against the selectors Nitro's ABI gives.
        assert_eq!(ArbSys::arbOSVersionCall::SELECTOR, [0x05, 0x10, 0x38, 0xf2]);
        assert_eq!(ArbSys::sendTxToL1Call::SELECTOR, [0x92, 0x8c, 0x16, 0x9a]);
        assert_eq!(ArbRetryableTx::redeemCall::SELECTOR, [0xed, 0xa1, 0x12, 0x2c]);
        assert_eq!(ArbRetryableTx::submitRetryableCall::SELECTOR, [0xc9, 0xf9, 0x5d, 0x32]);
    }

    /// The selectors and event topics of ArbOS 40 to 61's methods.
    #[test]
    fn arbos_40_to_61_selectors() {
        use alloy_primitives::{FixedBytes, b256, hex};
        use alloy_sol_types::SolEvent;
        let sel = |s: &str| FixedBytes::<4>::from_slice(&hex::decode(s).unwrap()).0;
        assert_eq!(ArbOwner::setCalldataPriceIncreaseCall::SELECTOR, sel("8eb911d9"));
        assert_eq!(ArbOwner::setNativeTokenManagementFromCall::SELECTOR, sel("bdb8f707"));
        assert_eq!(ArbOwner::addNativeTokenOwnerCall::SELECTOR, sel("aeb3a464"));
        assert_eq!(ArbOwner::removeNativeTokenOwnerCall::SELECTOR, sel("96a3751d"));
        assert_eq!(ArbOwner::isNativeTokenOwnerCall::SELECTOR, sel("c686f4db"));
        assert_eq!(ArbOwner::getAllNativeTokenOwnersCall::SELECTOR, sel("3f8601e4"));
        assert_eq!(ArbOwnerPublic::isCalldataPriceIncreaseEnabledCall::SELECTOR, sel("2aa9551e"));
        assert_eq!(ArbNativeTokenManager::mintNativeTokenCall::SELECTOR, sel("a6f0f7c7"));
        assert_eq!(ArbNativeTokenManager::burnNativeTokenCall::SELECTOR, sel("1c679a3c"));
        assert_eq!(
            ArbNativeTokenManager::NativeTokenMinted::SIGNATURE_HASH,
            b256!("0x31cb24d7d3d91b929a08221eba2a22aac2e21df26d5f1bcdc767547073c3a20b")
        );
        assert_eq!(
            ArbNativeTokenManager::NativeTokenBurned::SIGNATURE_HASH,
            b256!("0x6621d29e942b72554ce1c391fc298b578affcc2903f78810815ee9b78d1dd645")
        );
        assert_eq!(ArbosActs::batchPostingReportV2Call::SELECTOR, sel("9998269e"));
        assert_eq!(ArbGasInfo::getMaxTxGasLimitCall::SELECTOR, sel("aae1cd4c"));
        assert_eq!(ArbGasInfo::getMaxBlockGasLimitCall::SELECTOR, sel("0371fdb4"));
        assert_eq!(ArbGasInfo::getGasPricingConstraintsCall::SELECTOR, sel("232027d1"));
        assert_eq!(ArbOwnerPublic::getParentGasFloorPerTokenCall::SELECTOR, sel("49ccdaff"));
        assert_eq!(ArbOwnerPublic::getNativeTokenManagementFromCall::SELECTOR, sel("3fecbab0"));
        assert_eq!(ArbOwner::setMaxBlockGasLimitCall::SELECTOR, sel("ae105c80"));
        assert_eq!(ArbOwner::setParentGasFloorPerTokenCall::SELECTOR, sel("3a930b0b"));
        assert_eq!(ArbOwner::setGasBacklogCall::SELECTOR, sel("68fc808a"));
        assert_eq!(ArbOwner::setGasPricingConstraintsCall::SELECTOR, sel("cc0d556a"));
        assert_eq!(ArbOwner::setMaxTxGasLimitCall::SELECTOR, sel("39673611"));
        assert_eq!(ArbOwner::setTransactionFilteringFromCall::SELECTOR, sel("46066e45"));
        assert_eq!(ArbOwner::addTransactionFiltererCall::SELECTOR, sel("59c87acc"));
        assert_eq!(ArbOwner::removeTransactionFiltererCall::SELECTOR, sel("67ada089"));
        assert_eq!(ArbOwner::isTransactionFiltererCall::SELECTOR, sel("b32352c3"));
        assert_eq!(ArbOwner::getAllTransactionFilterersCall::SELECTOR, sel("595fbb5a"));
        assert_eq!(ArbOwner::setFilteredFundsRecipientCall::SELECTOR, sel("b79da0e9"));
        assert_eq!(ArbOwner::getFilteredFundsRecipientCall::SELECTOR, sel("3caa5f12"));
        assert_eq!(ArbOwner::setMultiGasPricingConstraintsCall::SELECTOR, sel("2b05bb39"));
        assert_eq!(ArbOwner::setCollectTipsCall::SELECTOR, sel("a858dbe2"));
        assert_eq!(ArbOwnerPublic::getTransactionFilteringFromCall::SELECTOR, sel("c1d355b8"));
        assert_eq!(ArbOwnerPublic::getCollectTipsCall::SELECTOR, sel("8e34a64d"));
        assert_eq!(ArbGasInfo::getMultiGasPricingConstraintsCall::SELECTOR, sel("bbfc0a72"));
        assert_eq!(ArbGasInfo::getMultiGasBaseFeeCall::SELECTOR, sel("c0e10bbb"));
        assert_eq!(ArbFilteredTransactionsManager::addFilteredTransactionCall::SELECTOR, sel("cb470491"));
        assert_eq!(ArbFilteredTransactionsManager::deleteFilteredTransactionCall::SELECTOR, sel("d26374b1"));
        assert_eq!(ArbFilteredTransactionsManager::isTransactionFilteredCall::SELECTOR, sel("85c733a4"));
        let topics = [
            (
                ArbOwner::ChainOwnerAdded::SIGNATURE_HASH,
                b256!("0x468eb89423e509e6b3edfd60f81c5d0f2ad5362307bd4db79a183c8a8f6bf430"),
            ),
            (
                ArbOwner::ChainOwnerRemoved::SIGNATURE_HASH,
                b256!("0xadccaaabc4a1e1609c82e07cd301c9563c2ed46559becda0e14373ab9d480f15"),
            ),
            (
                ArbOwner::NativeTokenOwnerAdded::SIGNATURE_HASH,
                b256!("0x9a6ac4819c7018655b5e0e2a1538a32f405355e698425cf6714914dcff06fa9e"),
            ),
            (
                ArbOwner::NativeTokenOwnerRemoved::SIGNATURE_HASH,
                b256!("0x0862497be81c4801fbee18c876590d43ae844ec4c8413e53853a347cb759879a"),
            ),
            (
                ArbOwner::TransactionFiltererAdded::SIGNATURE_HASH,
                b256!("0x92c0896862dcf782b080661b3b1ab369f630b7cd4a68f1aa10ad27ba0b1a6aa1"),
            ),
            (
                ArbOwner::TransactionFiltererRemoved::SIGNATURE_HASH,
                b256!("0xdbd02dacac4eee42611d0b4f3cc8909cf61c742a8509b771220eaab21638fb14"),
            ),
            (
                ArbOwner::FilteredFundsRecipientSet::SIGNATURE_HASH,
                b256!("0x7446ff652b5056197ad963b644a1767e511137f4ea213dee4ce04e8ed08f9b9d"),
            ),
            (
                ArbFilteredTransactionsManager::FilteredTransactionAdded::SIGNATURE_HASH,
                b256!("0xde91070c821fde128c9ad6c14fac600aa5d701f4f74997eb997cd5591414426f"),
            ),
            (
                ArbFilteredTransactionsManager::FilteredTransactionDeleted::SIGNATURE_HASH,
                b256!("0xdb54a829e2a086557fb16aeb8950816c19960c430bf7d36c791c0f8382b66d22"),
            ),
            (
                ArbOwner::OwnerActs::SIGNATURE_HASH,
                b256!("0x3c9e6a772755407311e3b35b3ee56799df8f87395941b3a658eee9e08a67ebda"),
            ),
        ];
        for (ours, spec) in topics {
            assert_eq!(ours, spec);
        }
    }
}
