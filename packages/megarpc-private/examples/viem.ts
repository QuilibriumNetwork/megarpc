// viem over the private provider: a balance, a nonce and holdings by PIR, and an eth_call.
//
//   cargo run -p megarpc -- -config configs/dev-private.yaml     (in the repo root)
//   npm run build && npm run example:viem                          (here)
import { createPublicClient, parseAbi } from "viem";

import { privateTransport } from "../src/viem.js";
import { CHAIN_ID, DEV_ADDRESS, devChain, devProvider } from "./setup.js";

const provider = await devProvider(8);
const client = createPublicClient({ chain: devChain, transport: privateTransport(provider) });

console.log("balance (PIR):", await client.getBalance({ address: DEV_ADDRESS }));
console.log("nonce (PIR):", await client.getTransactionCount({ address: DEV_ADDRESS, blockTag: "latest" }));
console.log(
  "holdings (PIR):",
  JSON.stringify(await provider.request({ method: "megarpc_getHoldings", params: { chainId: CHAIN_ID, address: DEV_ADDRESS } })),
);
// a call megarpc sees (not who made it): a token's balanceOf for an owner who doesn't hold it
const abi = parseAbi(["function balanceOf(address) view returns (uint256)"]);
const result = await client
  .readContract({ address: "0x00000000000000000000000000000000000000aa", abi, functionName: "balanceOf", args: [DEV_ADDRESS] })
  .catch((e: Error) => `reverted or empty: ${e.message.split("\n")[0]}`);
console.log("eth_call (anonymous):", result);
console.log("tokens left:", provider.tokensReady());
