// A wallet's day on the private provider, against the dev chain (configs/dev-private.yaml):
// balance, nonce, deploy and mint a token, read it by eth_call and in holdings, estimate, send,
// wait for the receipt, and see the new balance by PIR. Every private answer is checked against
// the node's own RPC.
import assert from "node:assert/strict";

import { createPublicClient, createWalletClient, http, parseAbi, parseEther } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { privateTransport } from "../src/viem.js";
import { CHAIN_ID, DEV_KEY, devChain, devProvider, testTokenBytecode, until } from "../examples/setup.js";

const provider = await devProvider(48);
const account = privateKeyToAccount(DEV_KEY);
const transport = privateTransport(provider);
const pub = createPublicClient({ chain: devChain, transport, pollingInterval: 250 });
const wallet = createWalletClient({ chain: devChain, transport, account });
const node = createPublicClient({ chain: devChain, transport: http() });

// the status, answered by the client itself: the dev account registered by its first lookup
const status = provider.status(account.address);
assert.equal(status.address?.registered, true);
assert.equal(status.address?.canQuery, true);
assert.equal(status.poolTarget, 48);
assert.deepEqual(await provider.request({ method: "megarpc_privateStatus", params: { address: account.address } }), status);
assert.throws(() => provider.status("0x12"), (e: { code?: number }) => e.code === -32602);
console.log("status: ok");

// balance and nonce, by PIR, as the node has them
const indexed = async () => {
  const [p, n] = await Promise.all([pub.getBalance({ address: account.address }), node.getBalance({ address: account.address })]);
  return p === n;
};
await until("the private balance to match the node's", indexed);
assert.equal(
  await pub.getTransactionCount({ address: account.address, blockTag: "latest" }),
  await node.getTransactionCount({ address: account.address, blockTag: "latest" }),
);
console.log("balance and nonce: ok");

// deploy a token and mint to ourselves (estimate, send, receipt: anonymous requests)
const abi = parseAbi([
  "function mint(address to, uint256 amount)",
  "function balanceOf(address owner) view returns (uint256)",
  "function transfer(address to, uint256 amount) returns (bool)",
]);
const deployHash = await wallet.deployContract({ abi, bytecode: testTokenBytecode() });
const deployed = await pub.waitForTransactionReceipt({ hash: deployHash });
const token = deployed.contractAddress;
assert.ok(token, "deployed");
const gas = await pub.estimateContractGas({ address: token, abi, functionName: "mint", args: [account.address, 1234n], account });
assert.ok(gas > 21_000n, `estimated ${gas}`);
const minted = await pub.waitForTransactionReceipt({
  hash: await wallet.writeContract({ address: token, abi, functionName: "mint", args: [account.address, 1234n] }),
});
assert.equal(minted.status, "success");
console.log("deploy, estimate, mint, receipts: ok");

// the token in holdings (PIR), and its balanceOf answered from them
await until("the token in the private holdings", async () => {
  const h = (await provider.request({
    method: "megarpc_getHoldings",
    params: { chainId: CHAIN_ID, address: account.address },
  })) as { holdings: { asset: string; amount: string }[] };
  return h.holdings.some((x) => x.asset.toLowerCase().includes(token.toLowerCase()) && x.amount === "1234");
});
assert.equal(await pub.readContract({ address: token, abi, functionName: "balanceOf", args: [account.address] }), 1234n);
console.log("holdings and balanceOf: ok");

// send ether and see the balance move, by PIR
const to = "0x000000000000000000000000000000000000beef";
const sent = await pub.waitForTransactionReceipt({ hash: await wallet.sendTransaction({ to, value: parseEther("1.5") }) });
assert.equal(sent.status, "success");
await until("the recipient's private balance", async () => (await pub.getBalance({ address: to })) === parseEther("1.5"));
await until("the sender's private balance to match the node's", indexed);
console.log("send and balance: ok");
console.log(`smoke test passed (${provider.tokensReady()} tokens left)`);
