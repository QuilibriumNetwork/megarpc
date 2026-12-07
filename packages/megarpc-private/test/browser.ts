// The browser half of `npm run test:browser`: the web build of the client, in a page served from
// another origin than the endpoint, answering a wallet's reads privately. Parameters come in the
// query string; the outcome is logged as one `RESULT {json}` or `FAIL message` console line.
import { createPrivateProvider, directHttp } from "../src/web.js";

const q = new URLSearchParams(location.search);
const need = (name: string) => q.get(name) ?? (() => { throw new Error(`missing ?${name}=`); })();
const hex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function check(what: string, got: unknown, want: unknown) {
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

async function main() {
  const endpoint = need("endpoint");
  const holder = need("holder");
  const started = performance.now();
  const provider = await createPrivateProvider({
    chainId: Number(need("chain")),
    verifyingKey: hex(need("key")),
    transport: directHttp(endpoint),
    apiKey: need("apiKey"),
    allowDirect: true,
    jitterMs: [0, 0],
    poolTarget: 8,
  });
  const loaded = performance.now() - started;

  // tokens: issued, then proved once their epoch closes (the test endpoint closes one a second)
  await provider.refill();
  await sleep(1500);
  let t = performance.now();
  const ready = await provider.refill();
  const perToken = (performance.now() - t) / ready;
  if (ready < 4) throw new Error(`only ${ready} tokens ready`);

  t = performance.now();
  check("eth_getBalance", await provider.request({ method: "eth_getBalance", params: [holder, "latest"] }), "0xf4240");
  const registerAndLookUp = performance.now() - t;
  t = performance.now();
  check("eth_getTransactionCount", await provider.request({ method: "eth_getTransactionCount", params: [holder, "latest"] }), "0x7");
  const lookUp = performance.now() - t;
  const tokens = await provider.request({ method: "megarpc_getTokens", params: { chainId: Number(need("chain")), owner: holder } });
  if (!JSON.stringify(tokens).includes("4200")) throw new Error(`megarpc_getTokens: ${JSON.stringify(tokens)}`);
  check("eth_chainId", await provider.request({ method: "eth_chainId" }), "0x7a69");

  const result = {
    userAgent: navigator.userAgent,
    cores: navigator.hardwareConcurrency,
    loadMs: Math.round(loaded),
    proveTokenMs: Math.round(perToken),
    registerAndLookUpMs: Math.round(registerAndLookUp),
    lookUpMs: Math.round(lookUp),
    tokensLeft: provider.tokensReady(),
  };
  document.getElementById("out")!.textContent = JSON.stringify(result, null, 2);
  console.log(`RESULT ${JSON.stringify(result)}`);
}

main().catch((e) => {
  document.getElementById("out")!.textContent = String(e);
  console.log(`FAIL ${e instanceof Error ? e.stack ?? e.message : String(e)}`);
});
