use core::fmt;

use alloy_primitives::{B256, BlockNumber, U256};
use reth_db_api::{
    TableSet, TableType, TableViewer,
    table::{Table, TableInfo},
};
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};

use alethia_reth_primitives::payload::attributes::RpcL1Origin;

/// The key for the stored L1 head origin in the database.
pub const STORED_L1_HEAD_ORIGIN_KEY: u64 = 0;

/// Represents the L1 origin for a L2 block in Taiko network, which is saved in the database.
#[serde_as]
#[derive(Debug, Eq, PartialEq, Clone, Serialize, Deserialize)]
pub struct StoredL1Origin {
    /// The number of the L2 block for which this L1 origin is created.
    pub block_id: U256,
    /// The hash of the L2 block.
    pub l2_block_hash: B256,
    /// The height of the L1 block that included the L2 block.
    pub l1_block_height: U256,
    /// The hash of the L1 block that included the L2 block.
    pub l1_block_hash: B256,
    /// The ID of the build payload arguments.
    pub build_payload_args_id: [u8; 8],
    /// Indicates if the L2 block was included as a forced inclusion.
    pub is_forced_inclusion: bool,
    /// The signature of the L2 block payload.
    #[serde_as(as = "Bytes")]
    pub signature: [u8; 65],
}

impl From<RpcL1Origin> for StoredL1Origin {
    // Converts an `RpcL1Origin` into a `StoredL1Origin`.
    fn from(rpc_l1_origin: RpcL1Origin) -> Self {
        Self::from(&rpc_l1_origin)
    }
}

impl From<&RpcL1Origin> for StoredL1Origin {
    // Converts a borrowed `RpcL1Origin` into a `StoredL1Origin` without cloning.
    fn from(rpc_l1_origin: &RpcL1Origin) -> Self {
        StoredL1Origin {
            block_id: rpc_l1_origin.block_id,
            l2_block_hash: rpc_l1_origin.l2_block_hash,
            l1_block_height: rpc_l1_origin.l1_block_height.unwrap_or(U256::ZERO),
            l1_block_hash: rpc_l1_origin.l1_block_hash.unwrap_or(B256::ZERO),
            build_payload_args_id: rpc_l1_origin.build_payload_args_id,
            is_forced_inclusion: rpc_l1_origin.is_forced_inclusion,
            signature: rpc_l1_origin.signature,
        }
    }
}

impl StoredL1Origin {
    /// Converts the stored representation back into its RPC form.
    pub fn into_rpc(self) -> RpcL1Origin {
        RpcL1Origin {
            block_id: self.block_id,
            l2_block_hash: self.l2_block_hash,
            l1_block_height: Some(self.l1_block_height),
            l1_block_hash: Some(self.l1_block_hash),
            build_payload_args_id: self.build_payload_args_id,
            is_forced_inclusion: self.is_forced_inclusion,
            signature: self.signature,
        }
    }
}

/// Defines Taiko's database tables: a marker type implementing [`Table`] for each, and the
/// [`Tables`] enum listing them.
///
/// reth's `tables!` macro only defines reth's own tables since v2.11: its tables name their
/// entry of reth's [`reth_db_api::Tables`], which Taiko's tables have none of.
macro_rules! taiko_tables {
    ($($(#[$attr:meta])* table $name:ident { type Key = $key:ty; type Value = $value:ty; })*) => {
        $(
            $(#[$attr])*
            #[derive(Debug)]
            pub struct $name {
                /// Marker types are never instantiated.
                _private: (),
            }

            impl Table for $name {
                const NAME: &'static str = stringify!($name);
                const DUPSORT: bool = false;

                type Key = $key;
                type Value = $value;
            }
        )*

        /// A Taiko table in the database.
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Tables {
            $(
                #[doc = concat!("The [`", stringify!($name), "`] database table.")]
                $name,
            )*
        }

        impl Tables {
            /// All the Taiko tables in the database.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// The number of Taiko tables in the database.
            pub const COUNT: usize = Self::ALL.len();

            /// Returns the name of the table as a string.
            pub const fn name(&self) -> &'static str {
                match self {
                    $(Self::$name => <$name as Table>::NAME,)*
                }
            }

            /// Returns `true` if the table is a `DUPSORT` table.
            pub const fn is_dupsort(&self) -> bool {
                false
            }

            /// The type of the given table in database.
            pub const fn table_type(&self) -> TableType {
                TableType::Table
            }

            /// Allows to operate on specific table type.
            pub fn view<T, R>(&self, visitor: &T) -> Result<R, T::Error>
            where
                T: ?Sized + TableViewer<R>,
            {
                match self {
                    $(Self::$name => visitor.view::<$name>(),)*
                }
            }
        }

        impl fmt::Debug for Tables {
            #[inline]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name())
            }
        }

        impl fmt::Display for Tables {
            #[inline]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.name().fmt(f)
            }
        }

        impl TableInfo for Tables {
            fn name(&self) -> &'static str {
                self.name()
            }

            fn is_dupsort(&self) -> bool {
                self.is_dupsort()
            }
        }

        impl TableSet for Tables {
            fn tables() -> Box<dyn Iterator<Item = Box<dyn TableInfo>>> {
                Box::new(Self::ALL.iter().map(|table| Box::new(*table) as Box<dyn TableInfo>))
            }
        }
    };
}

taiko_tables! {
  /// Stores the L1 origin of each L2 block.
  table StoredL1OriginTable {
    type Key = BlockNumber;
    type Value = StoredL1Origin;
  }

  /// Stores the L2 block number of the head L1 origin.
  table StoredL1HeadOriginTable {
    type Key = BlockNumber;
    type Value = BlockNumber;
  }

  /// Stores the last L2 block number of each batch.
  table BatchToLastBlock {
    type Key = BlockNumber;
    type Value = BlockNumber;
  }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_stored_l1_origin_from() {
        let l1_block_height = U256::random();
        let l1_block_hash = B256::from([1u8; 32]);

        let rpc_l1_origin = RpcL1Origin {
            block_id: U256::random(),
            l2_block_hash: B256::random(),
            l1_block_height: Some(l1_block_height),
            l1_block_hash: Some(l1_block_hash),
            build_payload_args_id: [2u8; 8],
            is_forced_inclusion: true,
            signature: [3u8; 65],
        };

        let stored_l1_origin: StoredL1Origin = rpc_l1_origin.clone().into();
        assert_eq!(stored_l1_origin.block_id, rpc_l1_origin.block_id);
        assert_eq!(stored_l1_origin.l2_block_hash, rpc_l1_origin.l2_block_hash);
        assert_eq!(stored_l1_origin.l1_block_height, l1_block_height);
        assert_eq!(stored_l1_origin.l1_block_hash, l1_block_hash);
        assert_eq!(stored_l1_origin.build_payload_args_id, rpc_l1_origin.build_payload_args_id);
        assert_eq!(stored_l1_origin.is_forced_inclusion, rpc_l1_origin.is_forced_inclusion);
        assert_eq!(stored_l1_origin.signature, rpc_l1_origin.signature);
    }
}
