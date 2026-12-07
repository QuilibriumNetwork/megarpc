//! BRC-20's events and the line each adds to its block's event string, which OPI nodes hash
//! and compare (ported from opi-brc20's `types/events`, OPI v4.2.0, event hash version 3,
//! Apache-2.0). Scripts are lowercase hex; wallets (addresses) are not part of the string.

use super::amount::display;

/// One BRC-20 or BRC2.0 event, with what its line prints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    DeployInscribe {
        deployer: String,
        ticker: String,
        original: String,
        max_supply: u128,
        limit_per_mint: u128,
        decimals: u8,
        self_mint: bool,
    },
    MintInscribe {
        minted: String,
        ticker: String,
        original: String,
        amount: u128,
        /// The mint's parent inscription id, empty without one.
        parent: String,
    },
    TransferInscribe {
        source: String,
        ticker: String,
        original: String,
        amount: u128,
    },
    TransferTransfer {
        source: String,
        /// `None` when it was sent as a fee.
        spent: Option<String>,
        ticker: String,
        original: String,
        amount: u128,
    },
    PredeployInscribe {
        predeployer: String,
        hash: String,
        height: u64,
    },
    ProgDeployInscribe {
        source: String,
        data: Option<String>,
        base64: Option<String>,
    },
    ProgDeployTransfer {
        source: String,
        spent: String,
        data: Option<String>,
        base64: Option<String>,
        byte_len: u32,
        /// From the Prague height on.
        btc_txid: Option<String>,
    },
    ProgCallInscribe {
        source: String,
        contract_address: String,
        contract_inscription_id: String,
        data: Option<String>,
        base64: Option<String>,
    },
    ProgCallTransfer {
        source: String,
        spent: String,
        contract_address: Option<String>,
        contract_inscription_id: Option<String>,
        data: Option<String>,
        base64: Option<String>,
        byte_len: u32,
        btc_txid: Option<String>,
    },
    ProgTransactInscribe {
        source: String,
        data: Option<String>,
        base64: Option<String>,
    },
    ProgTransactTransfer {
        source: String,
        spent: String,
        data: Option<String>,
        base64: Option<String>,
        byte_len: u32,
        btc_txid: Option<String>,
    },
    ProgWithdrawInscribe {
        source: String,
        ticker: String,
        original: String,
        amount: u128,
    },
    ProgWithdrawTransfer {
        source: String,
        spent: Option<String>,
        ticker: String,
        original: String,
        amount: u128,
    },
}

fn or_empty(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or_default()
}

impl Event {
    pub fn name(&self) -> &'static str {
        match self {
            Self::DeployInscribe { .. } => "deploy-inscribe",
            Self::MintInscribe { .. } => "mint-inscribe",
            Self::TransferInscribe { .. } => "transfer-inscribe",
            Self::TransferTransfer { .. } => "transfer-transfer",
            Self::PredeployInscribe { .. } => "predeploy-inscribe",
            Self::ProgDeployInscribe { .. } => "brc20prog-deploy-inscribe",
            Self::ProgDeployTransfer { .. } => "brc20prog-deploy-transfer",
            Self::ProgCallInscribe { .. } => "brc20prog-call-inscribe",
            Self::ProgCallTransfer { .. } => "brc20prog-call-transfer",
            Self::ProgTransactInscribe { .. } => "brc20prog-transact-inscribe",
            Self::ProgTransactTransfer { .. } => "brc20prog-transact-transfer",
            Self::ProgWithdrawInscribe { .. } => "brc20prog-withdraw-inscribe",
            Self::ProgWithdrawTransfer { .. } => "brc20prog-withdraw-transfer",
        }
    }

    /// The event's line for inscription `id` (`<txid>i<index>`); `decimals` are the ticker's,
    /// for the events that print an amount of an existing ticker.
    pub fn line(&self, id: &str, decimals: u8) -> String {
        let name = self.name();
        match self {
            Self::DeployInscribe { deployer, ticker, original, max_supply, limit_per_mint, decimals, self_mint } => {
                format!(
                    "{name};{id};{deployer};{ticker};{original};{};{decimals};{};{self_mint}",
                    display(*max_supply, *decimals),
                    display(*limit_per_mint, *decimals),
                )
            }
            Self::MintInscribe { minted, ticker, original, amount, parent } => {
                format!("{name};{id};{minted};{ticker};{original};{};{parent}", display(*amount, decimals))
            }
            Self::TransferInscribe { source, ticker, original, amount } => {
                format!("{name};{id};{source};{ticker};{original};{}", display(*amount, decimals))
            }
            Self::TransferTransfer { source, spent, ticker, original, amount }
            | Self::ProgWithdrawTransfer { source, spent, ticker, original, amount } => {
                format!("{name};{id};{source};{};{ticker};{original};{}", or_empty(spent), display(*amount, decimals))
            }
            Self::PredeployInscribe { predeployer, hash, height } => {
                format!("{name};{id};{predeployer};{hash};{height}")
            }
            Self::ProgDeployInscribe { source, data, base64 } | Self::ProgTransactInscribe { source, data, base64 } => {
                format!("{name};{id};{source};{};{}", or_empty(data), or_empty(base64))
            }
            Self::ProgDeployTransfer { source, spent, data, base64, byte_len, btc_txid }
            | Self::ProgTransactTransfer { source, spent, data, base64, byte_len, btc_txid } => {
                let line = format!("{name};{id};{source};{spent};{};{};{byte_len}", or_empty(data), or_empty(base64));
                match btc_txid {
                    Some(txid) => format!("{line};{txid}"),
                    None => line,
                }
            }
            Self::ProgCallInscribe { source, contract_address, contract_inscription_id, data, base64 } => format!(
                "{name};{id};{source};{contract_address};{contract_inscription_id};{};{}",
                or_empty(data),
                or_empty(base64)
            ),
            Self::ProgCallTransfer {
                source,
                spent,
                contract_address,
                contract_inscription_id,
                data,
                base64,
                byte_len,
                btc_txid,
            } => {
                let line = format!(
                    "{name};{id};{source};{spent};{};{};{};{};{byte_len}",
                    or_empty(contract_address),
                    or_empty(contract_inscription_id),
                    or_empty(data),
                    or_empty(base64)
                );
                match btc_txid {
                    Some(txid) => format!("{line};{txid}"),
                    None => line,
                }
            }
            Self::ProgWithdrawInscribe { source, ticker, original, amount } => {
                format!("{name};{id};{source};{ticker};{original};{}", display(*amount, decimals))
            }
        }
    }
}

/// A block's events joined as OPI hashes them: each line, then `|`; the hash leaves the
/// trailing separators out.
#[derive(Default)]
pub struct BlockEvents {
    text: String,
    pub count: usize,
}

impl BlockEvents {
    pub fn push(&mut self, event: &Event, id: &str, decimals: u8) {
        self.text.push_str(&event.line(id, decimals));
        self.text.push('|');
        self.count += 1;
    }

    /// The text OPI's block event hash is of.
    pub fn text(&self) -> &str {
        self.text.trim_end_matches('|')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E18: u128 = 1_000_000_000_000_000_000;

    #[test]
    fn lines_follow_opi() {
        let id = "b61b0172d95e266c18aea0c624db987e971a5d6d4ebc2aaed85da4642d635735i0";
        let deploy = Event::DeployInscribe {
            deployer: "5120aa".into(),
            ticker: "ordi".into(),
            original: "ORDI".into(),
            max_supply: 21_000_000 * E18,
            limit_per_mint: 1000 * E18,
            decimals: 18,
            self_mint: false,
        };
        assert_eq!(
            deploy.line(id, 0),
            format!(
                "deploy-inscribe;{id};5120aa;ordi;ORDI;21000000.000000000000000000;18;1000.000000000000000000;false"
            )
        );
        let transfer = Event::TransferTransfer {
            source: "00".into(),
            spent: None,
            ticker: "ordi".into(),
            original: "Ordi".into(),
            amount: E18 / 2,
        };
        assert_eq!(transfer.line(id, 2), format!("transfer-transfer;{id};00;;ordi;Ordi;0.50"));
        let mint = Event::MintInscribe {
            minted: "00".into(),
            ticker: "ordi".into(),
            original: "ordi".into(),
            amount: E18,
            parent: String::new(),
        };
        assert_eq!(mint.line(id, 0), format!("mint-inscribe;{id};00;ordi;ordi;1;"));
        let call = Event::ProgCallTransfer {
            source: "00".into(),
            spent: "6a09425243323050524f47".into(),
            contract_address: Some("0xab".into()),
            contract_inscription_id: None,
            data: Some("0x01".into()),
            base64: None,
            byte_len: 42,
            btc_txid: Some("ff".into()),
        };
        assert_eq!(
            call.line(id, 0),
            format!("brc20prog-call-transfer;{id};00;6a09425243323050524f47;0xab;;0x01;;42;ff")
        );

        let mut block = BlockEvents::default();
        assert_eq!(block.text(), "");
        block.push(&mint, id, 0);
        block.push(&transfer, id, 2);
        assert_eq!(block.text(), format!("{}|{}", mint.line(id, 0), transfer.line(id, 2)));
        assert_eq!(block.count, 2);
    }
}
