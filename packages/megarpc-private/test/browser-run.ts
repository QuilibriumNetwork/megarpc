// `npm run test:browser`: serves this package on its own origin, opens test/browser.html in headless
// Chrome (driven over the DevTools protocol) against a private endpoint on another origin, and
// prints what the page reports. Start the endpoint first, in the repo root:
//
//   cargo run --release -p megarpc-private --features testing --example test-endpoint -- 127.0.0.1:18549
//
// and pass its line's values in MEGARPC_TEST_URL, MEGARPC_TEST_KEY (hex), MEGARPC_TEST_API_KEY,
// MEGARPC_TEST_HOLDER (and MEGARPC_TEST_CHAIN, default 31337). CHROME overrides Chrome's path.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = normalize(join(dirname(fileURLToPath(import.meta.url)), "../.."));
const env = (name: string, fallback?: string) => {
  const v = process.env[name] ?? fallback;
  if (v === undefined) throw new Error(`set ${name}`);
  return v;
};
const types: Record<string, string> = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

// the page's origin: this package's files, nothing else
const server = createServer((req, res) => {
  const path = normalize(join(root, decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname)));
  if (!path.startsWith(root) || !existsSync(path)) {
    res.writeHead(404).end();
    return;
  }
  try {
    const body = readFileSync(path);
    res.writeHead(200, { "content-type": types[extname(path)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = (server.address() as { port: number }).port;

const params = new URLSearchParams({
  endpoint: env("MEGARPC_TEST_URL"),
  key: env("MEGARPC_TEST_KEY"),
  apiKey: env("MEGARPC_TEST_API_KEY"),
  holder: env("MEGARPC_TEST_HOLDER"),
  chain: env("MEGARPC_TEST_CHAIN", "31337"),
});
const pageUrl = `http://127.0.0.1:${port}/test/browser.html?${params}`;

const chromePath =
  process.env.CHROME ??
  (process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome");
const profile = mkdtempSync(join(tmpdir(), "megarpc-chrome-"));
const chrome = spawn(
  chromePath,
  ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "about:blank"],
  { stdio: "ignore" },
);

async function finish(code: number): Promise<never> {
  const exited = new Promise((resolve) => chrome.once("exit", resolve));
  chrome.kill();
  await exited;
  server.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  process.exit(code);
}

try {
  // Chrome writes its DevTools port into the profile once it listens
  let devtools = "";
  for (let i = 0; i < 100 && !devtools; i++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    try {
      devtools = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0];
    } catch {}
  }
  if (!devtools) throw new Error("Chrome didn't start");
  const targets = (await (await fetch(`http://127.0.0.1:${devtools}/json/list`)).json()) as {
    type: string;
    webSocketDebuggerUrl: string;
  }[];
  const page = targets.find((t) => t.type === "page");
  if (!page) throw new Error("no page target");

  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  let id = 0;
  const send = (method: string, params: object = {}) => ws.send(JSON.stringify({ id: ++id, method, params }));
  const outcome = new Promise<string>((resolve) => {
    ws.onmessage = (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.method === "Runtime.consoleAPICalled") {
        const text = msg.params.args.map((a: { value?: unknown }) => String(a.value ?? "")).join(" ");
        if (text.startsWith("RESULT ") || text.startsWith("FAIL ")) resolve(text);
        else console.log(`page: ${text}`);
      } else if (msg.method === "Runtime.exceptionThrown") {
        resolve(`FAIL ${msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text}`);
      } else if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
        console.log(`page error: ${msg.params.entry.text}`);
      }
    };
  });
  send("Runtime.enable");
  send("Log.enable");
  send("Page.navigate", { url: pageUrl });
  const text = await Promise.race([
    outcome,
    new Promise<string>((resolve) => setTimeout(() => resolve("FAIL timed out"), 120_000)),
  ]);
  console.log(text);
  ws.close();
  await finish(text.startsWith("RESULT ") ? 0 : 1);
} catch (e) {
  console.error(e);
  await finish(1);
}
