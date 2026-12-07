// Command goexport records the Go megarpc's API responses over a fixed
// fixture, so the Rust version can be checked against them. It runs the
// unmodified Go servers from ../../../megarpc on local ports.
//
//	go run . -out ../../crates/api/tests/fixtures/go-goldens.json
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	grpcapi "github.com/quilibrium/megarpc/internal/api/grpc"
	"github.com/quilibrium/megarpc/internal/api/graphql"
	"github.com/quilibrium/megarpc/internal/api/jsonrpc"
	"github.com/quilibrium/megarpc/internal/api/rest"
	"github.com/quilibrium/megarpc/internal/config"
	"github.com/quilibrium/megarpc/internal/store"
	"github.com/quilibrium/megarpc/internal/store/cold"
	"github.com/quilibrium/megarpc/internal/store/hot"
	"github.com/quilibrium/megarpc/internal/types"
	pb "github.com/quilibrium/megarpc/proto/megarpc/v1"
)

// The fixture matches crates/api/tests/common/mod.rs (golden_fixture).
var (
	alice = common.HexToAddress("0x1111111111111111111111111111111111111111")
	bob   = common.HexToAddress("0x2222222222222222222222222222222222222222")
	usdc  = common.HexToAddress("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
	kitty = common.HexToAddress("0x06012c8cf97BEaD5deAe237070F9587f8E7A266d")
	items = common.HexToAddress("0x76BE3b62873462d2142405439777e971754E8E77")
)

func hash(n uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(n)) }

func transfer(block uint64, tx, logIdx uint, from, to, token common.Address, tt types.TokenType, value int64, id int64) types.Transfer {
	t := types.Transfer{
		ChainID: 1, BlockNumber: block, BlockHash: hash(block),
		TxHash:  common.BytesToHash(bytes.Repeat([]byte{byte(block*16) + byte(tx)}, 32)),
		TxIndex: tx, LogIndex: logIdx, From: from, To: to, TokenAddress: token,
		Value: big.NewInt(value), TokenType: tt, Timestamp: int64(1_700_000_000 + block*12),
	}
	if id >= 0 {
		t.TokenID = big.NewInt(id)
	}
	return t
}

func delta(owner, token common.Address, tt types.TokenType, id int64, d int64, block uint64) types.BalanceDelta {
	bd := types.BalanceDelta{ChainID: 1, Owner: owner, TokenAddress: token, TokenType: tt, Delta: big.NewInt(d), BlockNumber: block}
	if id >= 0 {
		bd.TokenID = big.NewInt(id)
	}
	return bd
}

func fixture() []*types.IndexedBlock {
	oneEth := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
	native := func(owner common.Address, v *big.Int) types.BalanceDelta {
		return types.BalanceDelta{ChainID: 1, Owner: owner, TokenType: types.TokenNative, Delta: v, BlockNumber: 1}
	}
	block := func(n uint64, ts []types.Transfer, ds []types.BalanceDelta) *types.IndexedBlock {
		return &types.IndexedBlock{ChainID: 1, Number: n, Hash: hash(n), ParentHash: hash(n - 1),
			Timestamp: time.Unix(int64(1_700_000_000+n*12), 0), Transfers: ts, Deltas: ds}
	}
	return []*types.IndexedBlock{
		block(1,
			[]types.Transfer{transfer(1, 0, 0, common.Address{}, alice, usdc, types.TokenERC20, 1000, -1)},
			[]types.BalanceDelta{delta(alice, usdc, types.TokenERC20, -1, 1000, 1), native(alice, oneEth), native(bob, big.NewInt(5))}),
		block(2,
			[]types.Transfer{
				transfer(2, 0, 0, alice, bob, usdc, types.TokenERC20, 300, -1),
				transfer(2, 1, 1, common.Address{}, alice, kitty, types.TokenERC721, 1, 7),
				transfer(2, 2, 2, common.Address{}, bob, items, types.TokenERC1155, 10, 3),
			},
			[]types.BalanceDelta{
				delta(alice, usdc, types.TokenERC20, -1, -300, 2), delta(bob, usdc, types.TokenERC20, -1, 300, 2),
				delta(alice, kitty, types.TokenERC721, 7, 1, 2), delta(bob, items, types.TokenERC1155, 3, 10, 2),
			}),
		block(3,
			[]types.Transfer{transfer(3, 0, 0, alice, bob, kitty, types.TokenERC721, 1, 7)},
			[]types.BalanceDelta{delta(alice, kitty, types.TokenERC721, 7, -1, 3), delta(bob, kitty, types.TokenERC721, 7, 1, 3)}),
	}
}

// Golden is one request and the Go server's response.
type Golden struct {
	Surface string          `json:"surface"`
	Request json.RawMessage `json:"request"`
	Status  int             `json:"status,omitempty"`
	Body    json.RawMessage `json:"body"`
}

func freeAddr() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func waitFor(addr string) {
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	log.Fatalf("server on %s never came up", addr)
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func do(req *http.Request) (int, json.RawMessage) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, bytes.TrimSpace(body)
}

func main() {
	out := flag.String("out", "go-goldens.json", "where to write the goldens")
	flag.Parse()
	ctx := context.Background()
	logger := zap.NewNop()

	dir, err := os.MkdirTemp("", "goexport")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	hotStore, err := hot.New(filepath.Join(dir, "pebble"), 8)
	if err != nil {
		log.Fatal(err)
	}
	coldStore, err := cold.New(filepath.Join(dir, "cold.db"))
	if err != nil {
		log.Fatal(err)
	}
	if err := coldStore.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	st := store.NewHybridStore(hotStore, coldStore, logger)
	for _, b := range fixture() {
		if err := st.ApplyBlock(ctx, b, 1024); err != nil {
			log.Fatal(err)
		}
	}
	if err := st.SetTokenMetadata(ctx, &types.TokenMetadata{ChainID: 1, Address: usdc, Name: "USD Coin", Symbol: "USDC",
		Decimals: 6, TokenType: types.TokenERC20, TotalSupply: big.NewInt(1_000_000), ResolvedAt: 1_700_000_000}); err != nil {
		log.Fatal(err)
	}
	if err := st.SetSyncState(ctx, &types.SyncState{ChainID: 1, LastBlock: 3, LastHash: hash(3), LastUpdate: time.Now(), TargetBlock: 3}); err != nil {
		log.Fatal(err)
	}

	chains := []config.ChainConfig{{ChainID: 1, Name: "Ethereum", Adapter: types.AdapterEthereum, Enabled: true}}
	restAddr, rpcAddr, gqlAddr, grpcAddr := freeAddr(), freeAddr(), freeAddr(), freeAddr()
	go rest.NewServer(st, chains, restAddr, logger).Start()
	go jsonrpc.NewServer(st, chains, rpcAddr, logger).Start()
	go graphql.NewServer(st, chains, gqlAddr, logger).Start()
	go grpcapi.NewServer(st, chains, grpcAddr, logger).Start()
	for _, a := range []string{restAddr, rpcAddr, gqlAddr, grpcAddr} {
		waitFor(a)
	}

	var goldens []Golden
	a, b := alice.Hex(), bob.Hex()

	for _, path := range []string{
		"/health",
		"/v1/chains",
		"/v1/1/address/" + a + "/balance",
		"/v1/1/address/" + a + "/tokens",
		"/v1/1/address/" + b + "/tokens",
		"/v1/1/address/" + b + "/nfts",
		"/v1/1/address/" + a + "/transfers",
		"/v1/1/address/" + a + "/transfers?direction=incoming",
		"/v1/1/address/" + a + "/transfers?limit=2&offset=1",
		"/v1/1/address/" + a + "/portfolio",
		"/v1/1/token/" + usdc.Hex(),
		"/v1/1/token/" + usdc.Hex() + "/balance/" + b,
		"/v1/1/nft/" + kitty.Hex() + "/7/owner",
		"/v1/1/nft/" + kitty.Hex() + "/8/owner",
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+restAddr+path, nil)
		status, body := do(req)
		goldens = append(goldens, Golden{Surface: "rest", Request: mustJSON(path), Status: status, Body: body})
	}

	for _, call := range []map[string]any{
		{"method": "megarpc_getTokens", "params": []any{map[string]any{"chainId": 1, "owner": b}}},
		{"method": "megarpc_getTokens", "params": map[string]any{"chainId": 1, "owner": a}},
		{"method": "megarpc_getNFTs", "params": map[string]any{"chainId": 1, "owner": b}},
		{"method": "megarpc_getTransfers", "params": map[string]any{"chainId": 1, "address": a, "direction": "outgoing"}},
		{"method": "megarpc_getTransfers", "params": map[string]any{"chainId": 1, "address": a, "limit": 2}},
		{"method": "megarpc_getTokenMetadata", "params": map[string]any{"chainId": 1, "tokenAddress": usdc.Hex()}},
		{"method": "megarpc_getSyncStatus", "params": map[string]any{"chainId": 1}},
		{"method": "megarpc_listChains", "params": []any{}},
		{"method": "nope", "params": []any{}},
	} {
		call["jsonrpc"], call["id"] = "2.0", 1
		in := mustJSON(call)
		req, _ := http.NewRequest(http.MethodPost, "http://"+rpcAddr+"/", bytes.NewReader(in))
		req.Header.Set("Content-Type", "application/json")
		_, body := do(req)
		goldens = append(goldens, Golden{Surface: "jsonrpc", Request: in, Body: body})
	}

	for _, q := range []string{
		fmt.Sprintf(`{ nativeBalance(chainId: 1, address: "%s") { chainId address balance } }`, a),
		fmt.Sprintf(`{ erc20Balance(chainId: 1, owner: "%s", tokenAddress: "%s") { chainId owner tokenAddress balance } }`, b, usdc.Hex()),
		fmt.Sprintf(`{ erc721Owner(chainId: 1, tokenAddress: "%s", tokenId: "7") { chainId tokenAddress tokenId owner } }`, kitty.Hex()),
		fmt.Sprintf(`{ erc1155Balance(chainId: 1, owner: "%s", tokenAddress: "%s", tokenId: "3") { balance } }`, b, items.Hex()),
		fmt.Sprintf(`{ tokensForOwner(chainId: 1, owner: "%s") { chainId owner tokenAddress tokenType balance } }`, a),
		fmt.Sprintf(`{ nftsForOwner(chainId: 1, owner: "%s") { chainId owner tokenAddress tokenId blockNumber } }`, b),
		fmt.Sprintf(`{ transfers(chainId: 1, address: "%s", limit: 3) { chainId blockNumber blockHash txHash txIndex logIndex from to tokenAddress tokenId value tokenType timestamp } }`, a),
		fmt.Sprintf(`{ tokenMetadata(chainId: 1, tokenAddress: "%s") { chainId address name symbol decimals tokenType totalSupply logoUri } }`, usdc.Hex()),
		`{ syncStatus(chainId: 1) { chainId lastBlock lastHash targetBlock isSyncing } }`,
		fmt.Sprintf(`{ portfolio(chainId: 1, address: "%s") { chainId address nativeBalance tokens { tokenAddress balance } nfts { tokenId } } }`, b),
		`{ chains { chainId name adapter lastBlock isSyncing } }`,
	} {
		in := mustJSON(map[string]string{"query": q})
		req, _ := http.NewRequest(http.MethodPost, "http://"+gqlAddr+"/graphql", bytes.NewReader(in))
		req.Header.Set("Content-Type", "application/json")
		_, body := do(req)
		goldens = append(goldens, Golden{Surface: "graphql", Request: in, Body: body})
	}

	conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	balances, tokens, transfers, chainSvc := pb.NewBalanceServiceClient(conn), pb.NewTokenServiceClient(conn), pb.NewTransferServiceClient(conn), pb.NewChainServiceClient(conn)
	record := func(method string, req any, resp any, err error) {
		if err != nil {
			log.Fatalf("%s: %v", method, err)
		}
		goldens = append(goldens, Golden{Surface: "grpc", Request: mustJSON(map[string]any{"method": method, "request": req}), Body: mustJSON(resp)})
	}
	{
		req := &pb.GetNativeBalanceRequest{ChainId: 1, Address: a}
		resp, err := balances.GetNativeBalance(ctx, req)
		record("GetNativeBalance", req, resp, err)
	}
	{
		req := &pb.GetERC20BalanceRequest{ChainId: 1, Owner: b, TokenAddress: usdc.Hex()}
		resp, err := balances.GetERC20Balance(ctx, req)
		record("GetERC20Balance", req, resp, err)
	}
	{
		req := &pb.GetERC721OwnerRequest{ChainId: 1, TokenAddress: kitty.Hex(), TokenId: "7"}
		resp, err := balances.GetERC721Owner(ctx, req)
		record("GetERC721Owner", req, resp, err)
	}
	{
		req := &pb.GetERC1155BalanceRequest{ChainId: 1, Owner: b, TokenAddress: items.Hex(), TokenId: "3"}
		resp, err := balances.GetERC1155Balance(ctx, req)
		record("GetERC1155Balance", req, resp, err)
	}
	{
		req := &pb.GetTokensForOwnerRequest{ChainId: 1, Owner: a}
		resp, err := tokens.GetTokensForOwner(ctx, req)
		record("GetTokensForOwner", req, resp, err)
	}
	{
		req := &pb.GetNFTsForOwnerRequest{ChainId: 1, Owner: b}
		resp, err := tokens.GetNFTsForOwner(ctx, req)
		record("GetNFTsForOwner", req, resp, err)
	}
	{
		req := &pb.GetTokenMetadataRequest{ChainId: 1, TokenAddress: usdc.Hex()}
		resp, err := tokens.GetTokenMetadata(ctx, req)
		record("GetTokenMetadata", req, resp, err)
	}
	{
		req := &pb.GetTransfersRequest{ChainId: 1, Address: a, Limit: 10, Direction: "incoming"}
		resp, err := transfers.GetTransfers(ctx, req)
		record("GetTransfers", req, resp, err)
	}
	{
		req := &pb.GetSyncStatusRequest{ChainId: 1}
		resp, err := chainSvc.GetSyncStatus(ctx, req)
		record("GetSyncStatus", req, resp, err)
	}
	{
		req := &pb.ListChainsRequest{}
		resp, err := chainSvc.ListChains(ctx, req)
		record("ListChains", req, resp, err)
	}

	data, err := json.MarshalIndent(goldens, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %d goldens to %s\n", len(goldens), *out)
}
