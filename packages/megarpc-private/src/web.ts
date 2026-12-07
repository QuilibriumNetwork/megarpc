// Browser entry point: the WebAssembly client built for the web, initialized on first use.
import { PrivateProvider, type PrivateProviderOptions, type WasmClientClass } from "./core.js";

export * from "./core.js";

type WebModule = { default: (input?: unknown) => Promise<unknown>; PrivateClient: WasmClientClass };

let loaded: Promise<WebModule> | undefined;

async function load(wasmUrl?: string | URL): Promise<WebModule> {
  loaded ??= (async () => {
    const path = "../../wasm/web/megarpc_private.js";
    const mod = (await import(/* @vite-ignore */ path)) as WebModule;
    await mod.default(wasmUrl ? { module_or_path: wasmUrl } : undefined);
    return mod;
  })();
  return loaded;
}

/** A provider for `options.chainId` over megarpc's private endpoint. */
export async function createPrivateProvider(
  options: PrivateProviderOptions & { wasmUrl?: string | URL },
): Promise<PrivateProvider> {
  const mod = await load(options.wasmUrl);
  return new PrivateProvider(mod.PrivateClient, options);
}
