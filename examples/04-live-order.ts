// 04 — A LIVE perps order that your trading key signs only if it is the order you asked for, at a price YOU accept.
//
// Hyperliquid orders are signed as an opaque hash. POST /orders/prepare returns, next to it, the exact action
// (`l1_action`), its `nonce` and when it expires (`expires_after`): verify.ts rebuilds the hash from them and compares
// every field with your request.
// The price limit comes from Hyperliquid itself, not from our API: a bad price is money for whoever is on the other side.
//
// THIS TRADES REAL MONEY once your account is live (POST /mode): it buys ~$15 of BTC with a stop-loss and a take-profit.
//
//   VD_API_KEY=… TRADING_KEY=0x… npx tsx 04-live-order.ts
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { call } from "./client.js";
import { checkOrder, type AskedOrder } from "./verify.js";

/** Asset index, decimals and mid price of a main-market perp, straight from Hyperliquid. */
async function marketFromHyperliquid(coin: string): Promise<{ asset: number; szDecimals: number; mid: number }> {
  const info = async <T>(body: object) =>
    (await (await fetch("https://api.hyperliquid.xyz/info", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json()) as T;
  const [meta, mids] = await Promise.all([
    info<{ universe: Array<{ name: string; szDecimals: number }> }>({ type: "meta" }),
    info<Record<string, string>>({ type: "allMids" }),
  ]);
  const asset = meta.universe.findIndex((u) => u.name === coin);
  const mid = Number(mids[coin]);
  if (asset < 0 || !(mid > 0)) throw new Error(`Hyperliquid has no price for ${coin}`);
  return { asset, szDecimals: meta.universe[asset]!.szDecimals, mid };
}

async function main() {
  const apiKey = process.env.VD_API_KEY;
  const tradingKey = process.env.TRADING_KEY as Hex | undefined;
  if (!apiKey || !tradingKey) throw new Error("Set VD_API_KEY and TRADING_KEY.");

  const market = "BTC";
  const { asset, szDecimals, mid } = await marketFromHyperliquid(market);
  // One object for both sides: what is requested is what is checked. The Terminal's market orders accept up to 1.5% from
  // mid; 2% leaves room for the price to move while you prepare. Tighten it if you prefer a refusal. `mid_price` is what
  // tells a price that fills from one that never will.
  const asked: AskedOrder = {
    asset, sz_decimals: szDecimals, side: "buy", type: "market",
    size: Math.ceil((15 / mid) * 10 ** szDecimals) / 10 ** szDecimals,
    worst_price: mid * 1.02,
    mid_price: mid,
    sl: Math.round(mid * 0.95), tp: Math.round(mid * 1.05),
  };
  const prep = await call<{ order_id: string; mode: string; actions: Parameters<typeof checkOrder>[1] }>("POST", "/orders/prepare", {
    market, side: asked.side, type: asked.type, size: asked.size, sl: asked.sl, tp: asked.tp,
  }, apiKey);
  if (prep.mode !== "live") throw new Error("This account is in paper mode, which signs nothing: see example 01.");

  const toSign = checkOrder(asked, prep.actions); // throws `Refused` on anything unexpected
  const trader = privateKeyToAccount(tradingKey);
  const signatures: string[] = [];
  for (const s of toSign) signatures.push(await trader.signTypedData(s.typedData));
  console.log("Result:", await call("POST", "/orders/submit", { order_id: prep.order_id, signatures }, apiKey)); // within 30 s of prepare
}

main().catch((e) => {
  console.error("Failed:", e.code ?? e.name ?? "", e.message);
  process.exit(1);
});
