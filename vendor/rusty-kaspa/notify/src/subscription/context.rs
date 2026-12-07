use crate::{
    address::tracker::Tracker,
    listener::ListenerId,
    subscription::{
        DynSubscription,
        single::{UtxosChangedState, UtxosChangedSubscription},
    },
};
use std::{ops::Deref, sync::Arc};

#[cfg(test)]
use kaspa_addresses::Address;

#[derive(Debug)]
pub struct SubscriptionContextInner {
    pub address_tracker: Tracker,
    pub utxos_changed_subscription_to_all: DynSubscription,
}

impl SubscriptionContextInner {
    const CONTEXT_LISTENER_ID: ListenerId = ListenerId::MAX;

    pub fn new() -> Self {
        Self::with_options(None)
    }

    pub fn with_options(max_addresses: Option<usize>) -> Self {
        let address_tracker = Tracker::new(max_addresses);
        let utxos_changed_subscription_all =
            Arc::new(UtxosChangedSubscription::new(UtxosChangedState::All, Self::CONTEXT_LISTENER_ID));
        Self { address_tracker, utxos_changed_subscription_to_all: utxos_changed_subscription_all }
    }

    #[cfg(test)]
    pub fn with_addresses(addresses: &[Address]) -> Self {
        let address_tracker = Tracker::with_addresses(addresses);
        let utxos_changed_subscription_all =
            Arc::new(UtxosChangedSubscription::new(UtxosChangedState::All, Self::CONTEXT_LISTENER_ID));
        Self { address_tracker, utxos_changed_subscription_to_all: utxos_changed_subscription_all }
    }
}

impl Default for SubscriptionContextInner {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionContext {
    inner: Arc<SubscriptionContextInner>,
}

impl SubscriptionContext {
    pub fn new() -> Self {
        Self::with_options(None)
    }

    pub fn with_options(max_addresses: Option<usize>) -> Self {
        let inner = Arc::new(SubscriptionContextInner::with_options(max_addresses));
        Self { inner }
    }

    #[cfg(test)]
    pub fn with_addresses(addresses: &[Address]) -> Self {
        let inner = Arc::new(SubscriptionContextInner::with_addresses(addresses));
        Self { inner }
    }
}

impl Deref for SubscriptionContext {
    type Target = SubscriptionContextInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

// Upstream's memory-measuring tests (all ignored) need kaspa's allocator crate, which megarpc
// doesn't vendor: dropped.
