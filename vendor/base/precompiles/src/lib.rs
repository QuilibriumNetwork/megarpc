#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod macros;

mod provider;
pub use provider::BasePrecompiles;

mod lookup;
pub use lookup::{BerylLookup, BerylLookupWithObserver};

mod spec;
pub use spec::{BasePrecompileSpec, UpgradeGatedStorageFeatures};

mod activation;
pub use activation::{
    ActivationAdminConfig, ActivationFeature, ActivationRegistry, ActivationRegistryStorage,
    IActivationRegistry,
};

// megarpc: Base's bn254 and BLS12-381 limit wrappers (on revm's precompiles) are left out; the
// same limits come from megarpc's op-revm port on evm2.


mod common;
#[cfg(any(test, feature = "test-utils"))]
pub use common::{
    AbiFingerprint, FakePolicyAccounting, InMemoryTokenAccounting, TestStablecoinToken,
};
pub use common::{
    B20_MAX_SUPPLY_CAP, B20Abi, B20CoreStorage, B20CreditRecipient, B20CreditRecipientError,
    B20CreditRecipientStrategy, B20Guards, B20PausableFeature, B20PolicyType, B20TokenRole,
    Eip712Domain, IB20, IB20V1, IB20V2, NonZeroAddress, PermitArgs, Token, TokenAccounting,
    TransferPolicyIds, ZeroAddressError,
};

mod observer;
pub use observer::{EndGuard, NoopPrecompileCallObserver, PrecompileCallObserver};

mod metrics;
pub use metrics::{
    CALLDATA_WORD_GAS, PrecompileAuxiliaryMetrics, PrecompileCallMetric, PrecompileCallOutcome,
    PrecompileCallRecorder, PrecompileCallStatus, PrecompileCallTimer, PrecompileErrorClassifier,
    PrecompileErrorKind, PrecompileMetricLabels, PrecompileSelector,
};

mod b20_asset;
pub(crate) use b20_asset::AssetCall;
pub use b20_asset::{
    Asset, AssetAbi, AssetAbiPair, AssetAccounting, AssetV1, AssetV2, AssetV3, AssetVersion,
    AssetVersions, B20AssetExtensionStorage, B20AssetInit, B20AssetPrecompile, B20AssetStorage,
    B20AssetToken, ERC165_INTERFACE_ID, ERC8056_INTERFACE_IDS, IB20Asset, IB20AssetV1, IB20AssetV2,
};

mod b20_stablecoin;
pub use b20_stablecoin::{
    B20StablecoinExtensionStorage, B20StablecoinInit, B20StablecoinPrecompile,
    B20StablecoinStorage, B20StablecoinToken, IB20Stablecoin, Stablecoin, StablecoinAccounting,
    StablecoinV1, StablecoinV2, StablecoinV3, StablecoinVersion, StablecoinVersions,
};

mod b20_factory;
pub use b20_factory::{
    B20Factory, B20FactoryStorage, B20Variant, CommonParams, Factory, FactoryAbi, FactoryV1,
    FactoryVersion, FactoryVersions, IB20Factory, IB20FactoryV1, InitCalls, TokenCreateParams,
};

mod policy;
pub use policy::{
    IPolicyRegistry, IPolicyRegistryV1, IPolicyRegistryV2, IPolicyRegistryV3, PackedPolicy,
    PolicyAbi, PolicyAccounting, PolicyRegistryLogic, PolicyRegistryPrecompile,
    PolicyRegistryStorage, PolicyRegistryV1, PolicyRegistryV2, PolicyRegistryV3, PolicyVersion,
    PolicyVersions,
};

mod tx_context;
pub use tx_context::{ITransactionContext, TxContext, TxContextStorage};

mod nonce;
pub use nonce::{INonceManager, NonceManager, NonceManagerStorage};
