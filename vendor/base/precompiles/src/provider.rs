//! Base's native precompiles by upgrade.
//!
//! megarpc: upstream's `BasePrecompiles` also carries each upgrade's static table (revm's
//! precompiles with Base's bn254 and BLS12-381 limits). Those come from megarpc's op-revm port on
//! evm2 (`megarpc-chain-base`'s `base_precompiles`), so this keeps only the natives installed from
//! Beryl, over the evm2 boundary's [`PrecompilesMap`].

use alloy_primitives::Address;
use base_common_genesis::BaseUpgrade;
use base_precompile_storage::{PrecompilesMap, StorageFeatures};

use crate::{
    ActivationAdminConfig, ActivationRegistry, B20Factory, BasePrecompileSpec, BerylLookup,
    NonceManager, NoopPrecompileCallObserver, PolicyRegistryPrecompile, PrecompileCallObserver,
    TxContext, UpgradeGatedStorageFeatures,
};

/// Base's native precompiles for an upgrade.
#[derive(Debug, Clone)]
pub struct BasePrecompiles<S = BaseUpgrade> {
    spec: S,
    activation_admin_address: Option<Address>,
}

impl<S: BasePrecompileSpec> BasePrecompiles<S> {
    #[inline]
    pub const fn new_with_spec(spec: S) -> Self {
        Self { spec, activation_admin_address: None }
    }

    #[must_use = "with_activation_admin_address returns a new BasePrecompiles value"]
    pub const fn with_activation_admin_address(
        mut self,
        activation_admin_address: Option<Address>,
    ) -> Self {
        self.activation_admin_address = activation_admin_address;
        self
    }

    pub const fn activation_admin_address(&self) -> Option<Address> {
        self.activation_admin_address
    }

    pub fn storage_features(&self) -> StorageFeatures {
        UpgradeGatedStorageFeatures::from_upgrade(self.spec.upgrade())
    }

    #[must_use = "install returns the PrecompilesMap containing all installed Base precompiles"]
    pub fn install(self) -> PrecompilesMap {
        self.install_with_observer(NoopPrecompileCallObserver)
    }

    /// Builds a [`PrecompilesMap`] with all Base precompiles for this spec installed and observed.
    ///
    /// For Beryl and later, this also installs the dynamic token and registry precompiles.
    #[must_use = "install_with_observer returns the PrecompilesMap containing all installed Base precompiles"]
    pub fn install_with_observer<O>(self, observer: O) -> PrecompilesMap
    where
        O: PrecompileCallObserver,
    {
        let mut precompiles = PrecompilesMap::new();
        if self.spec.upgrade() >= BaseUpgrade::Beryl {
            B20Factory::install_with_observer(
                &mut precompiles,
                self.spec.upgrade(),
                observer.clone(),
            );
            BerylLookup::install_with_observer(
                &mut precompiles,
                self.spec.upgrade(),
                observer.clone(),
            );
            PolicyRegistryPrecompile::install_with_observer(
                &mut precompiles,
                self.spec.upgrade(),
                observer.clone(),
            );
            ActivationRegistry::install_with_observer(
                &mut precompiles,
                ActivationAdminConfig::new(
                    self.activation_admin_address,
                    self.spec.upgrade() >= BaseUpgrade::Cobalt,
                ),
                self.spec.upgrade(),
                observer,
            );
        }
        if self.spec.upgrade() >= BaseUpgrade::Cobalt {
            TxContext::install(&mut precompiles, self.spec.upgrade());
            NonceManager::install(&mut precompiles, self.spec.upgrade());
        }
        precompiles
    }
}

impl<S: BasePrecompileSpec> Default for BasePrecompiles<S> {
    fn default() -> Self {
        Self::new_with_spec(S::default_precompile_spec())
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256};
    use base_common_genesis::BaseUpgrade;
    use rstest::rstest;

    use crate::{
        ActivationRegistryStorage, B20FactoryStorage, B20Variant, BasePrecompiles,
        NonceManagerStorage, PolicyRegistryStorage, TxContextStorage,
    };

    #[test]
    fn no_natives_before_beryl() {
        let natives = BasePrecompiles::new_with_spec(BaseUpgrade::Azul).install();
        assert_eq!(natives.addresses().count(), 0);
        assert!(natives.get(&B20FactoryStorage::ADDRESS).is_none());
    }

    #[rstest]
    #[case::beryl(BaseUpgrade::Beryl, false)]
    #[case::cobalt(BaseUpgrade::Cobalt, true)]
    #[case::denim(BaseUpgrade::Denim, true)]
    fn natives_by_upgrade(#[case] spec: BaseUpgrade, #[case] cobalt: bool) {
        let natives = BasePrecompiles::new_with_spec(spec).install();
        let (token, _) =
            B20Variant::Asset.compute_address(Address::repeat_byte(0x11), B256::repeat_byte(0x22));
        let installed: Vec<_> = natives.addresses().copied().collect();

        for fixed in [
            B20FactoryStorage::ADDRESS,
            PolicyRegistryStorage::ADDRESS,
            ActivationRegistryStorage::ADDRESS,
        ] {
            assert!(installed.contains(&fixed));
        }
        assert_eq!(installed.contains(&TxContextStorage::ADDRESS), cobalt);
        assert_eq!(installed.contains(&NonceManagerStorage::ADDRESS), cobalt);
        // tokens are looked up, not installed: not warm
        assert!(!installed.contains(&token));
        assert!(natives.get(&token).is_some());
        assert_eq!(installed.len(), if cobalt { 5 } else { 3 });
    }
}
