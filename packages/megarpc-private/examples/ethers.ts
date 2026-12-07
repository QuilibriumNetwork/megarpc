// ethers over the private provider: a balance and a nonce by PIR, holdings, and an eth_call.
//
//   cargo run -p megarpc -- -config configs/dev-private.yaml     (in the repo root)
//   npm run build && npm run example:ethers                        (here)
import { BrowserProvider } from "ethers";

import { CHAIN_ID, DEV_ADDRESS, devProvider } from "./setup.js";

const provider = await devProvider(8);
const ethers = new BrowserProvider(provider, { chainId: CHAIN_ID, name: "megarpc-dev" });

console.log("balance (PIR):", await ethers.getBalance(DEV_ADDRESS, "latest"));
console.log("nonce (PIR):", await ethers.getTransactionCount(DEV_ADDRESS, "latest"));
console.log(
  "holdings (PIR):",
  JSON.stringify(await provider.request({ method: "megarpc_getHoldings", params: { chainId: CHAIN_ID, address: DEV_ADDRESS } })),
);
console.log("eth_call (anonymous):", await ethers.call({ to: DEV_ADDRESS, data: "0x" }));
console.log("tokens left:", provider.tokensReady());
