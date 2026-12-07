// Shared by the examples and the smoke test: a provider for the local dev chain
// (configs/dev-private.yaml), funded with tokens.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createPublicClient, createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { createPrivateProvider, directHttp, type PrivateProvider } from "../src/node.js";

export const CHAIN_ID = 1337;
/** reth's first dev account (mnemonic "test test ... junk"). */
export const DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as const;
export const DEV_ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" as const;
/** The node's own RPC, for checking what the private path answers. */
export const NODE_RPC = process.env.NODE_RPC ?? "http://127.0.0.1:18545";

const repo = fileURLToPath(new URL("../../../../", import.meta.url));

export const devChain = {
  id: CHAIN_ID,
  name: "megarpc dev",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [NODE_RPC] } },
} as const;

/** A provider over the dev endpoint, connected directly (local testing: hides nothing). */
export async function devProvider(poolTarget = 32): Promise<PrivateProvider> {
  const keyPath = process.env.MEGARPC_VERIFYING_KEY ?? `${repo}data/dev-private/private/verifying.key`;
  const provider = createPrivateProvider({
    chainId: CHAIN_ID,
    verifyingKey: new Uint8Array(readFileSync(keyPath)),
    transport: directHttp(process.env.MEGARPC_PRIVATE_URL ?? "http://127.0.0.1:8549"),
    apiKey: process.env.MEGARPC_API_KEY ?? "dev-key",
    allowDirect: true,
    jitterMs: [0, 0],
    poolTarget,
  });
  // tokens are issued now and provable once their issuance epoch (2 s on the dev config) closes
  await provider.refill();
  for (let i = 0; i < 20 && provider.tokensReady() < poolTarget; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    await provider.refill();
  }
  if (provider.tokensReady() < poolTarget) throw new Error(`only ${provider.tokensReady()} tokens ready`);
  await mineIfFresh();
  // the private tables build once the index has a block
  await until("the private tables", async () => {
    try {
      await provider.request({ method: "eth_getBalance", params: [DEV_ADDRESS, "latest"] });
      return true;
    } catch (e) {
      if (String((e as Error).message).includes("NotReady")) return false;
      throw e;
    }
  });
  return provider;
}

/** A fresh dev chain mines only when a transaction arrives: send one through the node's own RPC. */
async function mineIfFresh(): Promise<void> {
  const node = createPublicClient({ chain: devChain, transport: http() });
  if ((await node.getBlockNumber()) > 0n) return;
  const wallet = createWalletClient({ chain: devChain, transport: http(), account: privateKeyToAccount(DEV_KEY) });
  const hash = await wallet.sendTransaction({ to: DEV_ADDRESS, value: 1n });
  await node.waitForTransactionReceipt({ hash });
}

/** The ERC-20 the Rust end-to-end tests deploy. */
export function testTokenBytecode(): `0x${string}` {
  const hex = readFileSync(`${repo}crates/chain-eth/tests/contracts/build/TestToken.bin`, "utf8").trim();
  return `0x${hex.replace(/^0x/, "")}`;
}

/** Polls until `check` holds. */
export async function until(what: string, check: () => Promise<boolean>, timeoutMs = 60_000): Promise<void> {
  const start = Date.now();
  while (!(await check())) {
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}
