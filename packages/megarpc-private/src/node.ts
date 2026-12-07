// Node entry point: the WebAssembly client built for Node.
import { createRequire } from "node:module";

import { PrivateProvider, type PrivateProviderOptions, type WasmClientClass } from "./core.js";

export * from "./core.js";

const require = createRequire(import.meta.url);
// dist/src/node.js -> wasm/node (wasm-pack's CommonJS output loads its .wasm synchronously)
const wasm = require(new URL("../../wasm/node/megarpc_private.js", import.meta.url).pathname) as {
  PrivateClient: WasmClientClass;
};

/** A provider for `options.chainId` over megarpc's private endpoint. */
export function createPrivateProvider(options: PrivateProviderOptions): PrivateProvider {
  return new PrivateProvider(wasm.PrivateClient, options);
}
