//! The gRPC API (`proto/megarpc/v1/megarpc.proto`).

use std::pin::Pin;
use std::sync::Arc;

use futures::{Stream, StreamExt};
use megarpc_types::{AssetId, BlockRef, ChainId, Transfer, TransferDirection, TransferQuery};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tonic::{Request, Response, Status};

use crate::encode::{self, addr, dec, hash};
use crate::{ApiError, QueryService};

pub mod pb {
    #![allow(unreachable_pub, clippy::all)]
    tonic::include_proto!("megarpc.v1");
    /// For server reflection.
    pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("megarpc_descriptor");
}

use pb::balance_service_server::{BalanceService, BalanceServiceServer};
use pb::chain_service_server::{ChainService, ChainServiceServer};
use pb::holdings_service_server::{HoldingsService, HoldingsServiceServer};
use pb::token_service_server::{TokenService, TokenServiceServer};
use pb::transfer_service_server::{TransferService, TransferServiceServer};

impl From<ApiError> for Status {
    fn from(e: ApiError) -> Self {
        match e {
            ApiError::InvalidArgument(m) => Status::invalid_argument(m),
            ApiError::NotFound(m) => Status::not_found(m),
            ApiError::Unavailable(m) => Status::unavailable(m),
            ApiError::Internal(m) => Status::internal(m),
        }
    }
}

/// Implements every gRPC service over a [`QueryService`].
#[derive(Clone)]
pub struct GrpcApi {
    svc: Arc<QueryService>,
}

impl GrpcApi {
    pub fn new(svc: Arc<QueryService>) -> Self {
        Self { svc }
    }

    /// The five services, ready to add to a tonic server.
    pub fn services(self) -> Services {
        Services {
            balance: BalanceServiceServer::new(self.clone()),
            token: TokenServiceServer::new(self.clone()),
            transfer: TransferServiceServer::new(self.clone()),
            chain: ChainServiceServer::new(self.clone()),
            holdings: HoldingsServiceServer::new(self),
        }
    }
}

/// The gRPC services.
pub struct Services {
    pub balance: BalanceServiceServer<GrpcApi>,
    pub token: TokenServiceServer<GrpcApi>,
    pub transfer: TransferServiceServer<GrpcApi>,
    pub chain: ChainServiceServer<GrpcApi>,
    pub holdings: HoldingsServiceServer<GrpcApi>,
}

/// A chain's CAIP-2 id for the `chain` fields, which are set only outside the EVM.
fn non_evm(chain: ChainId) -> String {
    if chain.is_evm() { String::new() } else { chain.caip2() }
}

fn transfer_pb(t: &Transfer) -> pb::Transfer {
    pb::Transfer {
        chain_id: t.chain_id.eip155().unwrap_or_default(),
        block_number: t.block_number,
        block_hash: hash(&t.block_hash),
        tx_hash: hash(&t.tx_hash),
        tx_index: t.tx_index,
        log_index: t.log_index,
        from: addr(&t.from),
        to: addr(&t.to),
        token_address: addr(&t.token_address),
        token_id: t.token_id.as_ref().map(dec).unwrap_or_default(),
        value: dec(&t.value),
        token_type: t.token_type as i32,
        timestamp: t.timestamp as i64,
    }
}

#[tonic::async_trait]
impl BalanceService for GrpcApi {
    async fn get_native_balance(
        &self,
        req: Request<pb::GetNativeBalanceRequest>,
    ) -> Result<Response<pb::GetNativeBalanceResponse>, Status> {
        let req = req.into_inner();
        let owner = encode::address(&req.address)?;
        let bal = self.svc.native_balance(ChainId::evm(req.chain_id), owner, BlockRef::IndexedHead).await?;
        Ok(Response::new(pb::GetNativeBalanceResponse { balance: dec(&bal.balance), block_number: bal.block_number }))
    }

    async fn get_erc20_balance(
        &self,
        req: Request<pb::GetErc20BalanceRequest>,
    ) -> Result<Response<pb::GetErc20BalanceResponse>, Status> {
        let req = req.into_inner();
        let (owner, token) = (encode::address(&req.owner)?, encode::address(&req.token_address)?);
        let balance = self.svc.erc20_balance(ChainId::evm(req.chain_id), owner, token).await?;
        Ok(Response::new(pb::GetErc20BalanceResponse { balance: dec(&balance) }))
    }

    async fn get_erc721_owner(
        &self,
        req: Request<pb::GetErc721OwnerRequest>,
    ) -> Result<Response<pb::GetErc721OwnerResponse>, Status> {
        let req = req.into_inner();
        let (token, id) = (encode::address(&req.token_address)?, encode::token_id(&req.token_id)?);
        let owner = self.svc.erc721_owner(ChainId::evm(req.chain_id), token, id)?;
        Ok(Response::new(pb::GetErc721OwnerResponse { owner: addr(&owner) }))
    }

    async fn get_erc1155_balance(
        &self,
        req: Request<pb::GetErc1155BalanceRequest>,
    ) -> Result<Response<pb::GetErc1155BalanceResponse>, Status> {
        let req = req.into_inner();
        let (owner, token) = (encode::address(&req.owner)?, encode::address(&req.token_address)?);
        let id = encode::token_id(&req.token_id)?;
        let balance = self.svc.erc1155_balance(ChainId::evm(req.chain_id), owner, token, id).await?;
        Ok(Response::new(pb::GetErc1155BalanceResponse { balance: dec(&balance) }))
    }
}

#[tonic::async_trait]
impl TokenService for GrpcApi {
    async fn get_tokens_for_owner(
        &self,
        req: Request<pb::GetTokensForOwnerRequest>,
    ) -> Result<Response<pb::GetTokensForOwnerResponse>, Status> {
        let req = req.into_inner();
        let owner = encode::address(&req.owner)?;
        let tokens = self.svc.tokens_for_owner(ChainId::evm(req.chain_id), owner).await?;
        Ok(Response::new(pb::GetTokensForOwnerResponse {
            tokens: tokens
                .iter()
                .map(|t| pb::TokenBalance {
                    chain_id: t.chain_id.eip155().unwrap_or_default(),
                    owner: addr(&t.owner),
                    token_address: addr(&t.token_address),
                    token_type: t.token_type as i32,
                    balance: dec(&t.balance),
                    token_id: t.token_id.as_ref().map(dec).unwrap_or_default(),
                })
                .collect(),
        }))
    }

    async fn get_nf_ts_for_owner(
        &self,
        req: Request<pb::GetNfTsForOwnerRequest>,
    ) -> Result<Response<pb::GetNfTsForOwnerResponse>, Status> {
        let req = req.into_inner();
        let owner = encode::address(&req.owner)?;
        let nfts = self.svc.nfts_for_owner(ChainId::evm(req.chain_id), owner)?;
        Ok(Response::new(pb::GetNfTsForOwnerResponse {
            nfts: nfts
                .iter()
                .map(|n| pb::NftOwnership {
                    chain_id: n.chain_id.eip155().unwrap_or_default(),
                    owner: addr(&n.owner),
                    token_address: addr(&n.token_address),
                    token_id: dec(&n.token_id),
                    block_number: n.block_number,
                })
                .collect(),
        }))
    }

    async fn get_token_metadata(
        &self,
        req: Request<pb::GetTokenMetadataRequest>,
    ) -> Result<Response<pb::GetTokenMetadataResponse>, Status> {
        let req = req.into_inner();
        let token = encode::address(&req.token_address)?;
        let meta = self
            .svc
            .token_metadata(ChainId::evm(req.chain_id), token)?
            .ok_or_else(|| Status::not_found("token metadata not found"))?;
        Ok(Response::new(pb::GetTokenMetadataResponse {
            metadata: Some(pb::TokenMetadata {
                chain_id: meta.chain_id.eip155().unwrap_or_default(),
                address: addr(&meta.address),
                name: meta.name,
                symbol: meta.symbol,
                decimals: u32::from(meta.decimals),
                token_type: meta.token_type as i32,
                total_supply: meta.total_supply.as_ref().map(dec).unwrap_or_default(),
                logo_uri: meta.logo_uri,
            }),
        }))
    }
}

type TransferStream = Pin<Box<dyn Stream<Item = Result<pb::Transfer, Status>> + Send>>;

#[tonic::async_trait]
impl TransferService for GrpcApi {
    async fn get_transfers(
        &self,
        req: Request<pb::GetTransfersRequest>,
    ) -> Result<Response<pb::GetTransfersResponse>, Status> {
        let req = req.into_inner();
        let address = encode::address(&req.address)?;
        let token_type = req
            .token_type
            .map(|t| {
                u8::try_from(t)
                    .ok()
                    .and_then(megarpc_types::TokenType::from_u8)
                    .ok_or_else(|| Status::invalid_argument("invalid token_type"))
            })
            .transpose()?;
        let query = TransferQuery {
            token_address: req.token_address.as_deref().map(encode::address).transpose()?,
            token_type,
            from_block: req.from_block,
            to_block: req.to_block,
            limit: u32::try_from(req.limit.max(0)).unwrap_or_default(),
            offset: u64::try_from(req.offset.max(0)).unwrap_or_default(),
            direction: TransferDirection::parse(&req.direction),
        };
        let page = self.svc.transfers(ChainId::evm(req.chain_id), address, query).await?;
        Ok(Response::new(pb::GetTransfersResponse {
            transfers: page.transfers.iter().map(transfer_pb).collect(),
            total: i32::try_from(page.total).unwrap_or(i32::MAX),
        }))
    }

    type StreamTransfersStream = TransferStream;

    async fn stream_transfers(
        &self,
        req: Request<pb::StreamTransfersRequest>,
    ) -> Result<Response<Self::StreamTransfersStream>, Status> {
        let req = req.into_inner();
        let address = (!req.address.is_empty()).then(|| encode::address(&req.address)).transpose()?;
        let rx = self.svc.subscribe_transfers(ChainId::evm(req.chain_id))?;
        let stream = BroadcastStream::new(rx)
            .filter_map(move |item| async move {
                match item {
                    Ok(t) if address.is_none_or(|a| t.from == a || t.to == a) => Some(Ok(transfer_pb(&t))),
                    Ok(_) => None,
                    Err(BroadcastStreamRecvError::Lagged(n)) => {
                        Some(Err(Status::resource_exhausted(format!("subscriber fell {n} transfers behind"))))
                    }
                }
            })
            // A lagged subscriber gets the error, then the stream ends.
            .scan(false, |failed, item| {
                let out = if *failed { None } else { Some(item) };
                if let Some(Err(_)) = &out {
                    *failed = true;
                }
                futures::future::ready(out)
            });
        Ok(Response::new(Box::pin(stream)))
    }
}

#[tonic::async_trait]
impl ChainService for GrpcApi {
    async fn get_sync_status(
        &self,
        req: Request<pb::GetSyncStatusRequest>,
    ) -> Result<Response<pb::GetSyncStatusResponse>, Status> {
        let req = req.into_inner();
        let chain = if req.chain.is_empty() { ChainId::evm(req.chain_id) } else { encode::chain_id(&req.chain)? };
        let state = self.svc.sync_status(chain)?.ok_or_else(|| Status::not_found("chain not found"))?;
        Ok(Response::new(pb::GetSyncStatusResponse {
            chain: non_evm(chain),
            chain_id: state.chain_id.eip155().unwrap_or_default(),
            last_block: state.last_block,
            last_hash: encode::block_hash(chain, &state.last_hash),
            target_block: state.target_block,
            is_syncing: state.is_syncing,
        }))
    }

    async fn list_chains(
        &self,
        _req: Request<pb::ListChainsRequest>,
    ) -> Result<Response<pb::ListChainsResponse>, Status> {
        Ok(Response::new(pb::ListChainsResponse {
            chains: self
                .svc
                .chains()?
                .into_iter()
                .map(|c| pb::ChainInfo {
                    chain: non_evm(c.chain_id),
                    chain_id: c.chain_id.eip155().unwrap_or_default(),
                    name: c.name,
                    adapter: c.adapter,
                    is_healthy: c.is_healthy,
                    health_detail: c.health_detail,
                    last_block: c.last_block,
                    is_syncing: c.is_syncing,
                })
                .collect(),
        }))
    }
}

#[tonic::async_trait]
impl HoldingsService for GrpcApi {
    async fn get_holdings(
        &self,
        req: Request<pb::GetHoldingsRequest>,
    ) -> Result<Response<pb::GetHoldingsResponse>, Status> {
        let req = req.into_inner();
        let chain = self.svc.served(&req.chain)?;
        let account = encode::account(chain, &req.address)?;
        let h = self.svc.holdings(chain, &account).await?;
        Ok(Response::new(pb::GetHoldingsResponse {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            block_number: h.block_number,
            holdings: h
                .holdings
                .iter()
                .map(|a| pb::AssetHolding {
                    asset: encode::asset_str(chain, &a.asset),
                    kind: a.asset.kind().to_owned(),
                    amount: dec(&a.amount),
                    name: a.info.as_ref().map(|i| i.name.clone()),
                    symbol: a.info.as_ref().map(|i| i.symbol.clone()),
                    decimals: a.info.as_ref().map(|i| u32::from(i.decimals)),
                })
                .collect(),
        }))
    }

    async fn get_balance(
        &self,
        req: Request<pb::GetBalanceRequest>,
    ) -> Result<Response<pb::GetBalanceResponse>, Status> {
        let req = req.into_inner();
        let chain = self.svc.served(&req.chain)?;
        let account = encode::account(chain, &req.address)?;
        let asset = if req.asset.is_empty() { AssetId::Native } else { encode::asset(chain, &req.asset)? };
        let b = self.svc.balance(chain, &account, &asset).await?;
        Ok(Response::new(pb::GetBalanceResponse {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            asset: encode::asset_str(chain, &asset),
            balance: dec(&b.balance),
            block_number: b.block_number,
        }))
    }

    async fn get_utxos(&self, req: Request<pb::GetUtxosRequest>) -> Result<Response<pb::GetUtxosResponse>, Status> {
        let req = req.into_inner();
        let chain = self.svc.served(&req.chain)?;
        let account = encode::account(chain, &req.address)?;
        let after = (!req.after.is_empty()).then(|| encode::outpoint(chain, &req.after)).transpose()?;
        let page = self.svc.utxos(chain, &account, after, (req.limit > 0).then_some(req.limit as usize))?;
        Ok(Response::new(pb::GetUtxosResponse {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            block_number: page.block_number,
            utxos: page
                .utxos
                .iter()
                .map(|u| pb::Utxo {
                    txid: encode::txid(chain, &u.outpoint.txid),
                    index: u.outpoint.index,
                    value: u.value,
                    height: u.height,
                    coinbase: u.coinbase,
                })
                .collect(),
            next: page.next.map(|o| encode::outpoint_str(chain, &o)).unwrap_or_default(),
        }))
    }

    async fn get_activity(
        &self,
        req: Request<pb::GetActivityRequest>,
    ) -> Result<Response<pb::GetActivityResponse>, Status> {
        let req = req.into_inner();
        let chain = self.svc.served(&req.chain)?;
        let account = encode::account(chain, &req.address)?;
        let before = (!req.before.is_empty()).then(|| encode::activity_cursor(&req.before)).transpose()?;
        let page = self.svc.activity(chain, &account, before, (req.limit > 0).then_some(req.limit as usize))?;
        Ok(Response::new(pb::GetActivityResponse {
            chain: chain.caip2(),
            address: encode::account_str(chain, &account),
            window_seconds: page.window.as_secs(),
            since_block: page.since_block,
            activity: page
                .entries
                .iter()
                .map(|e| pb::Activity {
                    block_number: e.block,
                    timestamp: e.timestamp as i64,
                    txid: encode::txid(chain, &e.activity.txid),
                    tx_index: e.activity.tx_index,
                    asset: encode::asset_str(chain, &e.activity.asset),
                    received: dec(&e.activity.received),
                    sent: dec(&e.activity.sent),
                })
                .collect(),
            next: page.next.map(|(block, tx)| format!("{block}:{tx}")).unwrap_or_default(),
        }))
    }

    async fn get_asset_owner(
        &self,
        req: Request<pb::GetAssetOwnerRequest>,
    ) -> Result<Response<pb::GetAssetOwnerResponse>, Status> {
        let req = req.into_inner();
        let chain = self.svc.served(&req.chain)?;
        let asset = encode::asset(chain, &req.asset)?;
        let owner = self.svc.asset_owner(chain, &asset)?;
        Ok(Response::new(pb::GetAssetOwnerResponse {
            chain: chain.caip2(),
            asset: encode::asset_str(chain, &asset),
            owner: owner.map(|o| encode::account_str(chain, &o)).unwrap_or_default(),
        }))
    }
}
