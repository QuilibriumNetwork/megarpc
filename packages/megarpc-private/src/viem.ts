// A viem transport over the private provider.
import { custom, type CustomTransport } from "viem";

import type { PrivateProvider } from "./core.js";

/** `createPublicClient({ chain, transport: privateTransport(provider) })`. */
export function privateTransport(provider: PrivateProvider): CustomTransport {
  return custom(provider, { retryCount: 0 });
}
