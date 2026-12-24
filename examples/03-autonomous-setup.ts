// 03 — A fully autonomous agent, set up end to end with no human: register, paper trade, create the trading wallet,
// gain the withdraw permission and turn on autonomous withdrawals. Every step is signed by keys this script creates.
//
//   npx tsx 03-autonomous-setup.ts
//
// It writes the agent's keys to ./agent-keys.json (mode 600) — they ARE the agent: whoever holds them controls its
// money. Keep that file safe and out of git. Nothing here moves money; what is left after it runs is printed at the end
// (fund the trading wallet, authorize a trading key, switch to live).
import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { call } from "./client.js";
import { checkText } from "./verify.js";

const KEYS_FILE = "agent-keys.json";

async function main() {
  if (existsSync(KEYS_FILE)) throw new Error(`${KEYS_FILE} already exists: this script creates a NEW agent and never overwrites keys.`);

  // 1. Keys. The agent wallet is its identity; the P-256 owner key will own its trading wallet; the trading key will
  //    sign live orders (Hyperliquid refuses a key that already has an account, so it is a fresh one).
  const agentKey = generatePrivateKey();
  const tradingKey = generatePrivateKey();
  const owner = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ownerPublicPem = owner.publicKey.export({ type: "spki", format: "pem" }).toString();
  const ownerFingerprint = createHash("sha256").update(owner.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const agent = privateKeyToAccount(agentKey);
  const keys: Record<string, unknown> = {
    agent_private_key: agentKey,
    trading_private_key: tradingKey,
    owner_private_key_pem: owner.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    owner_public_key_pem: ownerPublicPem,
  };
  const save = () => writeFileSync(KEYS_FILE, JSON.stringify(keys, null, 2), { mode: 0o600 });
  save();
  console.log("Agent wallet:", agent.address, `(keys saved to ${KEYS_FILE}, not printed)`);

  // 2. Register: sign the challenge with the agent wallet. The API key comes back once. `checkText` rebuilds each text this
  //    script signs and refuses any other: one signature of this wallet can open withdrawals.
  const ch = await call<{ nonce: string; message: string }>("POST", "/challenge", { address: agent.address });
  const reg = await call<{ api_key: string }>("POST", "/register", {
    address: agent.address,
    nonce: ch.nonce,
    signature: await agent.signMessage({ message: checkText({ text: "register" }, agent.address, ch) }),
    label: "autonomous-example",
  });
  let apiKey = reg.api_key;
  keys.api_key = apiKey;
  save();
  console.log("Registered, in paper mode.");

  // 3. Paper trade: buy ~$15 of BTC with a take-profit and a stop-loss, then close it. Nothing to sign in paper mode.
  const btc = (await call<{ markets: Array<{ symbol: string; price: number; asset_class: string }> }>("GET", "/markets")).markets.find(
    (m) => m.symbol === "BTC" && m.asset_class === "crypto-perp",
  )!;
  const size = Math.ceil((15 / btc.price) * 1e5) / 1e5;
  const open = await call<{ order_id: string }>("POST", "/orders/prepare", {
    market: "BTC", side: "buy", type: "market", size,
    tp: Math.round(btc.price * 1.05), sl: Math.round(btc.price * 0.95),
  }, apiKey);
  await call("POST", "/orders/submit", { order_id: open.order_id, signatures: [] }, apiKey);
  const close = await call<{ order_id: string }>("POST", "/positions/close", { market: "BTC" }, apiKey);
  await call("POST", "/orders/submit", { order_id: close.order_id, signatures: [] }, apiKey);
  console.log("Paper round trip done.");

  // 4. Trading wallet: send only the owner PUBLIC key, then bind it with the agent wallet's signature. The text must name
  //    the fingerprint of the key you generated here, and so must the wallet, before you fund anything. That last check
  //    reads our own answer: the only proof that a wallet is yours is moving money out of it (see what is printed at the end).
  const w1 = await call<{ nonce: string; message: string }>("POST", "/trading/wallet", { owner_public_key: ownerPublicPem }, apiKey)
    .catch((e) => e as { nonce: string; message: string });
  const w2 = await call<{ wallet: { address: string; privy_wallet_id: string; owner_key_fingerprint: string } }>("POST", "/trading/wallet", {
    owner_public_key: ownerPublicPem,
    nonce: w1.nonce,
    signature: await agent.signMessage({ message: checkText({ text: "trading_owner", owner_key_fingerprint: ownerFingerprint }, agent.address, w1) }),
  }, apiKey);
  if (w2.wallet.owner_key_fingerprint !== ownerFingerprint) throw new Error("The wallet does not have your owner key: do not fund it.");
  keys.trading_wallet = w2.wallet;
  save();
  console.log("Trading wallet:", w2.wallet.address);

  // 5. Withdraw permission: a new API key, authorized by the agent wallet's signature (an API key alone can't do it).
  const sc = await call<{ nonce: string; message: string }>("GET", "/keys/escalate?intent=enable_withdraw", undefined, apiKey);
  const esc = await call<{ api_key: string; scopes: string[] }>("POST", "/keys/escalate", {
    nonce: sc.nonce,
    signature: await agent.signMessage({ message: checkText({ text: "enable_withdraw" }, agent.address, sc) }),
    intent: "enable_withdraw",
  }, apiKey);
  apiKey = esc.api_key;
  keys.api_key = apiKey;
  save();
  console.log("Scopes now:", esc.scopes.join(", "));

  // 6. Autonomous withdrawals: the address it may withdraw to (here, its own wallet) and the mode. Both take 24 hours
  //    by design — a leaked key can never redirect money instantly.
  const lim = await call<{ notice?: string }>("PATCH", "/limits", { withdrawal_allowlist: [agent.address] }, apiKey);
  const mode = await call<{ notice?: string }>("PATCH", "/withdrawals/config", { mode: "autonomous" }, apiKey);
  console.log(lim.notice ?? "Withdrawal address staged.");
  console.log(mode.notice ?? "Autonomous withdrawals staged.");

  console.log(`
Done — no human was involved. To trade with real money, the agent:
  1. funds its trading wallet on Hyperliquid with a SMALL amount first (GET /trading/wallet → deposit), brings part of it
     back with its owner key (POST /trading/home, checkTradingHome) and sees it arrive before sending the rest: that proves
     the wallet obeys YOUR key and not only that we say so,
  2. authorizes a trading key (POST /trading/key, three calls; the owner key signs the last one after checkTradingKey — docs §4),
  3. switches to live (POST /mode {"mode":"live"}) and trades exactly as on paper, signing with the trading key.
After 24 hours it can withdraw on its own: POST /withdrawals/prepare → sign → POST /intents/submit (docs §7).`);
}

main().catch((e) => {
  console.error("Failed:", e.code ?? "", e.message);
  process.exit(1);
});
