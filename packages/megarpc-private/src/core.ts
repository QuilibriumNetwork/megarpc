// The provider over the WebAssembly client, shared by the Node and browser entry points.
//
// What megarpc can learn, and from whom: balances, nonces and token holdings are read by PIR
// (megarpc learns a bucket, not the address); every other request is seen by megarpc in the clear
// but, over an anonymous transport, not tied to its sender. A direct HTTP transport hides nothing
// and is refused unless `allowDirect` is set.

/** Carries sealed requests to megarpc's private endpoint. An anonymous network plugs in here. */
export interface PrivateTransport {
  /** POSTs to the endpoint's `/v1`; with `unlinkable`, over a path unrelated to any other request's. */
  post(body: Uint8Array, unlinkable: boolean): Promise<Uint8Array>;
  /** GETs the endpoint's `/v1/info`. */
  info(): Promise<Uint8Array>;
  /** Whether the transport hides who is asking. */
  readonly isAnonymous: boolean;
}

export interface PrivateProviderOptions {
  /** The chain's EIP-155 id. */
  chainId: number;
  /** megarpc's Falcon-512 verifying key (its `verifying.key`), pinned. */
  verifyingKey: Uint8Array;
  /** How requests reach megarpc: an anonymous network in production. */
  transport: PrivateTransport;
  /** How tokens are issued (an authenticated connection); the transport if absent. */
  issuance?: PrivateTransport;
  /** The key tokens are issued under. */
  apiKey?: string;
  /** Use a transport that doesn't hide the sender (local testing). */
  allowDirect?: boolean;
  /** Random delay before each request, [min, max] ms (default [20, 250]; [0, 0] disables). */
  jitterMs?: [number, number];
  /** Tokens to keep proved and ready (default 16). */
  poolTarget?: number;
  /** Send each lookup whole instead of registering (no linkage; a token and ~2 MB each time). */
  oneShot?: boolean;
  /** State from a previous session's `exportState()`. */
  state?: Uint8Array;
}

/** An EIP-1193 request. */
export interface RequestArguments {
  method: string;
  params?: unknown[] | Record<string, unknown>;
}

/** A JSON-RPC error, as EIP-1193 providers throw them. */
export class ProviderRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message);
    this.name = "ProviderRpcError";
  }
}

/** Whether a private lookup for one address can go out now. */
export interface AddressStatus {
  address: string;
  /**
   * Registered, unexpired and with lookups left: its lookups spend no token. A new layout of
   * megarpc's tables, or holdings outgrowing the pages registered, still take a new registration.
   */
  registered: boolean;
  /** Lookups the registration has left, if registered and known. */
  lookupsLeft: number | null;
  /** When the registration ends (unix seconds), if registered. */
  expiresAt: number | null;
  /** Registered, or a token is ready to register it with (and the transport is allowed). */
  canQuery: boolean;
}

/** What the client can do now, from its own state: finding out sends nothing and spends nothing. */
export interface PrivateStatus {
  chainId: number;
  /** Tokens proved and ready to spend. */
  tokensReady: number;
  /** Tokens issued whose epoch hasn't closed. */
  tokensWaiting: number;
  poolTarget: number;
  /**
   * When the first waiting tokens' epoch closes at the latest (unix seconds): the first refill
   * after it makes them ready. `null` if none are waiting.
   */
  readyBy: number | null;
  /** The address asked about, if one was. */
  address: AddressStatus | null;
}

interface WasmClient {
  request(method: string, params: unknown): Promise<unknown>;
  refill(): Promise<number>;
  tokensReady(): number;
  status(address?: string): PrivateStatus;
  exportState(): Uint8Array;
  importState(state: Uint8Array): void;
}

/** The generated bindings' constructor. */
export type WasmClientClass = new (
  config: unknown,
  transport: PrivateTransport,
  direct: PrivateTransport | undefined,
  platform: { sleep(ms: number): Promise<void>; random(n: number): Uint8Array },
) => WasmClient;

const platform = {
  sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  random: (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
};

/** A plain HTTP connection to the endpoint (`http://host:8549`). It hides nothing. */
export function directHttp(url: string): PrivateTransport {
  const base = url.replace(/\/+$/, "");
  return {
    isAnonymous: false,
    async post(body) {
      const response = await fetch(`${base}/v1`, {
        method: "POST",
        headers: { "content-type": "application/octet-stream" },
        body: new Uint8Array(body),
      });
      if (!response.ok) throw new Error(`megarpc private endpoint: HTTP ${response.status}`);
      return new Uint8Array(await response.arrayBuffer());
    },
    async info() {
      const response = await fetch(`${base}/v1/info`);
      if (!response.ok) throw new Error(`megarpc private endpoint: HTTP ${response.status}`);
      return new Uint8Array(await response.arrayBuffer());
    },
  };
}

/** An EIP-1193 provider whose requests go privately to megarpc. */
export class PrivateProvider {
  #client: WasmClient;
  #timer: ReturnType<typeof setInterval> | undefined;

  constructor(Client: WasmClientClass, options: PrivateProviderOptions) {
    this.#client = new Client(
      {
        chainId: options.chainId,
        verifyingKey: options.verifyingKey,
        allowDirect: options.allowDirect ?? false,
        jitterMs: options.jitterMs,
        apiKey: options.apiKey,
        poolTarget: options.poolTarget,
        oneShot: options.oneShot ?? false,
      },
      options.transport,
      options.issuance,
      platform,
    );
    if (options.state) this.#client.importState(options.state);
  }

  /** EIP-1193. */
  async request({ method, params }: RequestArguments): Promise<unknown> {
    try {
      return await this.#client.request(method, params ?? []);
    } catch (e) {
      if (e && typeof e === "object" && "code" in e) {
        const err = e as { code: number; message: string; data?: unknown };
        throw new ProviderRpcError(err.code, err.message, err.data);
      }
      throw new ProviderRpcError(-32000, String(e));
    }
  }

  /** Proves tokens whose issuance epoch has closed and asks for more; resolves to those ready. */
  refill(): Promise<number> {
    return this.#client.refill();
  }

  /** Refills every `intervalMs` in the background (never on demand for a waiting request). */
  startRefilling(intervalMs: number): void {
    this.stopRefilling();
    this.#timer = setInterval(() => void this.refill().catch(() => undefined), intervalMs);
    (this.#timer as { unref?: () => void }).unref?.();
  }

  stopRefilling(): void {
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
  }

  tokensReady(): number {
    return this.#client.tokensReady();
  }

  /**
   * What the client can do now, and with `address` whether a private lookup for it can go out.
   * Answered from the client's own state: it sends nothing and spends nothing (the same as the
   * `megarpc_privateStatus` method).
   */
  status(address?: string): PrivateStatus {
    try {
      return this.#client.status(address);
    } catch (e) {
      const err = e as { code: number; message: string; data?: unknown };
      throw new ProviderRpcError(err.code, err.message, err.data);
    }
  }

  /** Registrations and tokens with their secrets: keep them as secrets. */
  exportState(): Uint8Array {
    return this.#client.exportState();
  }

  // EIP-1193 events: none are emitted (no subscriptions over the private path).
  on(_event: string, _listener: (...args: unknown[]) => void): this {
    return this;
  }

  removeListener(_event: string, _listener: (...args: unknown[]) => void): this {
    return this;
  }
}
