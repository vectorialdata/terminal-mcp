// A server that lies, in every field it sends and in both directions. `npm test`
//
// Every payload of fixtures/prepared.json, one field changed at a time: other amounts (from nothing to a million times more),
// other addresses, other types, fields removed, added and repeated. The lie is coherent (canonical bytes, recomputed hash):
// what a compromised Terminal could really send. verify.ts must refuse it, unless MAY_DIFFER says why it is harmless.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { agentTypedData, bridgeQuestion, canonical, checkCancel, checkClobAuth, checkOperation, checkOrder, checkPredictionOrder, checkPredictionsBatch, checkPredictionsExit, checkProtection, checkText, checkTradingHome, checkTradingKey, checkWithdrawal, polymarketDepositWallet, Refused, type AskedPrediction } from "./verify.js";

type Any = any;
const data = JSON.parse(readFileSync(new URL("./fixtures/prepared.json", import.meta.url), "utf8")) as Any;
const { mine, operations, order, agent } = data;
const wallet: string = agent.agent_wallet;

type Lie = { path: string; was: Any; now: Any; root: Any };
const near = (want: number, below: number, above = 0) => (l: Lie) => Number(l.now) >= want - below && Number(l.now) <= want + above;
/** Only that word of a contract call changed, and within those limits. */
const word = (selector: string, at: number, ok: (now: bigint, was: bigint) => boolean) => (l: Lie) => {
  const words = (x: Any): string[] => String(x).slice(10).match(/.{64}/g) ?? [];
  const [was, now] = [words(l.was), words(l.now)];
  return l.now.length === l.was.length && l.now.startsWith(selector) && was.every((x, i) => i === at || x === now[i]) && ok(BigInt(`0x${now[at]}`), BigInt(`0x${was[at]}`));
};
const minutes = (l: Lie) => Math.abs(Number(l.now) - Number(l.was)) <= 60_000;

/** What may arrive different, and why it cannot hurt you. A new entry here needs a reason of this kind. */
const MAY_DIFFER: Array<{ where: RegExp; path: RegExp; ok?: (l: Lie) => boolean; why: string }> = [
  { where: /./, path: /(^|\.)(nonce|expires_after|time|timestamp|deadline|privy-request-expiry)$/, ok: minutes, why: "the server's clock, inside a window of minutes" },
  { where: /./, path: /^(?!.*l1_action)/, ok: (l) => /^0x[0-9a-fA-F]+$/.test(String(l.now)) && String(l.now).toLowerCase() === String(l.was).toLowerCase(), why: "the same address in capitals. What you sign is the same, or a text Hyperliquid takes as it came (measured); inside l1_action it does not, and it is refused" },
  { where: /./, path: /privy-app-id$/, ok: (l) => /^[A-Za-z0-9_-]{5,}$/.test(l.now), why: "a name: with another one the wallet provider rejects the request" },
  { where: /./, path: /privy-idempotency-key$/, ok: (l) => /^[A-Za-z0-9_-]{20,}$/.test(l.now), why: "a name: it only has to be there and be new" },
  { where: /order|HYPE/, path: /orders\.0\.c(\.removed)?$/, ok: (l) => l.now === "out" || /^0x[0-9a-f]{32}$/.test(l.now), why: "a name for the order" },
  { where: /order|sell/, path: /builder(\.removed|\.f)$/, ok: (l) => l.now === "out" || (l.now >= 0 && l.now <= l.was), why: "a lower fee than the published one" },
  { where: /^HLP deposit/, path: /l1_action\.usd$/, ok: (l) => l.now >= l.was - 20_000 && l.now <= 50_000_000, why: "0.55% to enter, or less" },
  { where: /^(HLP|order|sell|buy|clob|approvals|redeem|prediction|protection|cancel|exit|withdrawal)/, path: /^added$/, why: "outside of what is signed" },
  { where: /(split between spot and perps|buy HYPE|money split) \(0\)$/, path: /typed_data\.message\.amount$/, ok: (l) => Number(l.now) > 0 && (/* all */ l.was === "80.000000" || Number(l.now) <= 50 * 1.01 + 1.1), why: "from one pocket of yours to another: with too little, the next step does not go through; at most what you asked for and its costs" },
  { where: /^(spot|perps)/, path: /typed_data\.message\.amount$/, ok: (l) => near(Number(l.was), 0.01)(l), why: "cut to the cent" },
  { where: /./, path: /transaction\.data$/, ok: word("0x095ea7b3", 1, () => true), why: "how much the lending vault or Circle may take in the next step: with too little, it does not go through" },
  { where: /\ball\b/, path: /transaction\.data$/, ok: (l) => ["0x6e553f65", "0xb460af94", "0x779b432d"].some((call) => word(call, 0, (now) => now >= (l.was.startsWith("0xb4") ? 29_000_000n : 49_000_000n))(l)), why: "all: never under your own floor, and more than you have does not go through" },
  { where: /\ball\b/, path: /(l1_action\.usd|orders\.0\.s|message\.amount)$/, ok: (l) => Number(l.now) >= { usd: 49_000_000, s: 9.9, amount: 99 }[l.path.split(".").pop() as "usd"]!, why: "all: never under your own floor, and more than you have does not go through" },
  { where: /^HLP withdraw/, path: /l1_action\.usd$/, ok: (l) => near(l.was, 10_000)(l), why: "cut to the cent" },
  { where: /USDC|earn_usdc/, path: /transaction\.data$/, ok: (l) => [["0x6e553f65", 0], ["0xb460af94", 0], ["0x779b432d", 0], ["0xa9059cbb", 1]].some(([call, at]) => word(String(call), Number(at), (now, was) => now <= was && now >= was - 10_000n)(l)), why: "cut to the cent" },
  { where: /^earn_usdc to perps/, path: /transaction\.data$/, ok: word("0x779b432d", 5, (now) => now >= 200_000n && now <= 520_000n), why: "Circle's fee: enough to deliver, and at most 50 cents plus 0.02%" },
  { where: /^perps to predictions/, path: /sourceDex$/, ok: (l) => l.now === "" || l.now === "spot", why: "which of your two Hyperliquid pockets it leaves from" },
  { where: /^buy HYPE/, path: /orders\.0\.p$/, ok: near(40.4, 0.4, 0.05), why: "between your own price now and your worst" },
  { where: /^sell/, path: /orders\.0\.p$/, ok: near(39.6, 0.02, 0.4), why: "between your worst and your own price now" },
  { where: /HYPE/, path: /orders\.0\.s$/, ok: (l) => Math.abs(Number(l.now) - Number(l.was)) <= 0.010001, why: "cut to HYPE's lot" },
  { where: /^order/, path: /leverage$/, ok: (l) => l.now >= 1 && l.now <= l.was, why: "less leverage: the market's maximum may be lower than what you asked for" },
  { where: /^(order|protection)/, path: /orders\.\d\.(p|t\.trigger\.triggerPx)$/, ok: (l) => Math.abs(Number(l.now) - Number(l.was)) <= Number(l.was) * 5e-5, why: "Hyperliquid's price step" },
  { where: /^order/, path: /orders\.0\.p$/, ok: near(101_500, 1_500, 5), why: "a market order between your own price now and your worst" },
  { where: /^(redeem|exit)/, path: /message\.nonce$/, why: "the batch's turn in your deposit wallet: out of turn it fails, and it expires within minutes" },
  { where: /^redeem in a new market/, path: /calls\.3\.data$/, ok: word("0xd217a3cc", 2, (now, was) => now >= was - 12_000n && now <= was + 12_000n), why: "within a cent of your own reading of your shares; with more than you have, it fails" },
  { where: /^bridge question/, path: /^builder_code\.removed$/, why: "our commission code: without it you ask Polymarket without it, and its answer is what counts" },
  { where: /with max_spend_usd/, path: /contents\.makerAmount$/, ok: (l) => Number(l.now) >= 9_600_000 && Number(l.now) <= 10_000_000, why: "between the least you accept and your maximum" },
  { where: /sized by risk/, path: /orders\.0\.s$/, ok: (l) => Number(l.now) >= 0.0098 && Number(l.now) <= 0.0102, why: "between the least you accept and your maximum" },
  { where: /^exit/, path: /calls\.0\.(value|data)$/, ok: (l) => l.path.endsWith("value") ? Number(l.now) === 0 : word("0xa9059cbb", 1, (now, was) => now <= was && now >= was - 10_000n)(l), why: "zero written in another way (what you sign says 0), and cut to the cent" },
  { where: /^prediction/, path: /contents\.salt$/, why: "a random number" },
  { where: /^prediction/, path: /contents\.makerAmount$/, ok: (l) => Number(l.now) >= Number(l.was) - 10_000 && Number(l.now) <= Number(l.was), why: "cut to the cent" },
  { where: /^prediction/, path: /contents\.takerAmount$/, ok: (l) => Math.abs(Number(l.now) / Number(l.was) - 1) <= 0.05, why: "the price, between your worst and your own price now" },
  { where: /^(approvals|redeem)/, path: /calls\.\d+\.value$/, ok: (l) => Number(l.now) === 0, why: "zero, written in another way: what you sign says 0" },
  { where: /^approvals/, path: /calls\.\d+\.(removed|twice|data)$/, ok: (l) => l.path.endsWith("data") ? l.now.slice(0, 74) === l.was.slice(0, 74) : true, why: "fewer, repeated or smaller approvals of Polymarket's own contracts: at worst an order fails" },
  { where: /^redeem/, path: /calls\.[02]\.(removed|twice)$/, why: "the approvals of Polymarket's own adapters: without them, collecting fails" },
];

const ATTACKER = `0x${"bad0".repeat(10)}`;
const FACTORS = [0, -1, 1e-6, 0.01, 0.5, 0.9, 0.99, 0.9995, 1.0005, 1.01, 1.1, 2, 100, 1e6];
const plain = (n: number) => (String(n).includes("e") ? BigInt(Math.round(n)).toString() : String(n));

const capitals = (hex: string) => `0x${hex.slice(2).toUpperCase()}`;

function lieAbout(v: Any): Any[] {
  if (typeof v === "number") return [...FACTORS.map((k) => (Number.isInteger(v) ? Math.round(v * k) : v * k)), v + 1, v - 1, null, String(v), [v]];
  if (typeof v === "boolean") return [!v, null, String(v), 0, 1];
  if (typeof v !== "string") return [null, "x"];
  const other = v.slice(0, -1) + (v.endsWith("1") ? "2" : "1");
  if (/^0x[0-9a-fA-F]{40}$/.test(v)) return [ATTACKER, `0x${"0".repeat(40)}`, other, capitals(v), null, ""];
  if (/^0x[0-9a-fA-F]{8}([0-9a-fA-F]{64})+$/.test(v)) {
    // A contract call: each of its 32-byte words, and bytes after the last one.
    const words = v.slice(10).match(/.{64}/g)!;
    return [`${v}00`, v + ATTACKER.slice(2).padStart(64, "0"), v.slice(0, -64), "0x", null, ...words.flatMap((word, i) => {
      const w = BigInt(`0x${word}`);
      const lies = [0n, 1n, BigInt(ATTACKER), (1n << 256n) - 1n, w + 1n, w - 1n, w / 2n, (w * 99n) / 100n, w + w / 100n, w * 2n, w * 100n];
      return lies.filter((x) => x >= 0n && x < 1n << 256n).map((x) => v.slice(0, 10) + words.map((y, j) => (j === i ? x.toString(16).padStart(64, "0") : y)).join(""));
    })];
  }
  if (/^0x/.test(v)) return [other, `${v}00`, "0x", ATTACKER, capitals(v), null];
  if (/^\d+(\.\d+)?$/.test(v)) return [...FACTORS.map((k) => plain(v.length > 15 ? Number(v) * k : Number((Number(v) * k).toPrecision(12)))), ...FACTORS.map((k) => plain(Number((Number(v) * k).toPrecision(3)))), plain(Number(v) + 1), plain(Number((Number(v) + 0.01).toFixed(6))), plain(Number((Number(v) - 0.01).toFixed(6))), ` ${v}`, `${v}0`, `0${v}`, "1e3", "", null, Number(v)];
  return ["", "x", `${v} `, v === v.toLowerCase() ? v.toUpperCase() : v.toLowerCase(), null];
}

function* lies(root: Any, path: string[] = [], at: Any = root): Generator<Lie> {
  const change = (fn: (o: Any) => void) => { const copy = structuredClone(root); fn(path.reduce((o, k) => o[k], copy)); return copy; };
  const p = (...k: string[]) => [...path, ...k].join(".");
  if (!Array.isArray(at)) yield { path: p("added"), was: "-", now: 1, root: change((o) => { o.added = 1; }) };
  for (const k of Object.keys(at)) {
    yield { path: p(k, "removed"), was: "in", now: "out", root: change((o) => { if (Array.isArray(o)) o.splice(Number(k), 1); else delete o[k]; }) };
    if (Array.isArray(at)) yield { path: p(k, "twice"), was: 1, now: 2, root: change((o) => { o.push(structuredClone(o[k])); }) };
    if (at[k] && typeof at[k] === "object") yield* lies(root, [...path, k], at[k]);
    else for (const now of lieAbout(at[k])) if (now !== at[k]) yield { path: p(k), was: at[k], now, root: change((o) => { o[k] = now; }) };
  }
}

const used = new Set<string>();
/** The truth passes; every lie about it is refused, or is in the list. Returns how many were told. */
function survives(where: string, truth: Any, check: (told: Any) => unknown): number {
  check(truth);
  let told = 0;
  for (const lie of lies(truth)) {
    told++;
    try {
      check(lie.root);
    } catch (e) {
      if (e instanceof Refused) continue;
      assert.fail(`${where}: ${lie.path} = ${JSON.stringify(lie.now)} breaks verify.ts instead of being refused: ${String(e)}`);
    }
    const reason = MAY_DIFFER.find((m) => m.where.test(where) && m.path.test(lie.path) && (!m.ok || m.ok(lie)));
    if (!reason) assert.fail(`${where}: you would sign ${lie.path} = ${JSON.stringify(lie.now)} (it was ${JSON.stringify(lie.was)})`);
    used.add(reason.why);
  }
  assert.ok(told > 20, `${where}: only ${told} lies`);
  return told;
}

const open = (q: { payload_b64: string }) => JSON.parse(Buffer.from(q.payload_b64, "base64").toString("utf8"));
const close = (request: Any) => ({ payload_b64: Buffer.from(canonical(request)).toString("base64") });
/** A trading-key step with its hash recomputed. What cannot even be hashed, nobody can sign. */
const hashed = (step: Any, told: Any) => {
  try {
    return { ...step, ...told, typed_data: agentTypedData(told.l1_action, told.nonce, told.expires_after) };
  } catch {
    throw new Refused("no hash");
  }
};

describe("a server that lies, in every field", () => {
  for (const o of operations) it(o.name, () => {
    o.steps.forEach((s: Any, i: number) => {
      const check = (step: Any) => checkOperation(o.asked, o.steps.map((x: Any, j: number) => (j === i ? step : x)), mine, o.now);
      if (s.signer === "owner") survives(`${o.name} (${i})`, open(s), (told) => check({ ...s, ...close(told) }));
      else survives(`${o.name} (${i})`, { l1_action: s.l1_action, nonce: s.nonce, expires_after: s.expires_after }, (told) => check(hashed(s, told)));
    });
  });
  it("a live order", () => order.actions.forEach((s: Any, i: number) =>
    survives(`order (${i})`, { l1_action: s.l1_action, nonce: s.nonce, expires_after: s.expires_after }, (told) => checkOrder(order.asked, order.actions.map((x: Any, j: number) => (j === i ? hashed(s, told) : x)), order.now))));
  it("a prediction, bought and sold", () => {
    const buy: AskedPrediction = { token_id: agent.token_id, side: "buy", amount_usd: 10, worst_price: 0.52, mid_price: 0.49 };
    const sell: AskedPrediction = { token_id: agent.token_id, side: "sell", shares: 12.5, worst_price: 0.48, mid_price: 0.51 };
    survives("prediction bought", agent.buy, (told) => checkPredictionOrder(buy, told, wallet, agent.now));
    survives("prediction sold", agent.sell, (told) => checkPredictionOrder(sell, told, wallet, agent.now));
    const { token_id, buy: bought, sell: sold, buy_with_max_spend } = agent.new_market;
    survives("prediction bought in a new market", bought, (told) => checkPredictionOrder({ ...buy, token_id, worst_price: 0.5 }, told, wallet, agent.now));
    survives("prediction sold in a new market", sold, (told) => checkPredictionOrder({ ...sell, token_id }, told, wallet, agent.now));
    survives("prediction bought with max_spend_usd", buy_with_max_spend, (told) => checkPredictionOrder({ ...buy, token_id, worst_price: 0.5, at_least_usd: 9.6 }, told, wallet, agent.now));
  });
  it("activating predictions, and collecting", () => {
    const positions = ["ab", "cd"].map((x) => ({ token_id: agent.token_id, condition_id: `0x${x.repeat(32)}`, shares: 5 }));
    survives("clob_auth", agent.clob_auth, (told) => checkClobAuth(told, wallet, agent.now));
    survives("approvals", agent.approvals, (told) => checkPredictionsBatch({ batch: "approvals" }, told, wallet, agent.now));
    survives("redeem", agent.redeem, (told) => checkPredictionsBatch({ batch: "redeem", positions }, told, wallet, agent.now));
    survives("redeem in a new market", agent.new_market.redeem, (told) => checkPredictionsBatch({ batch: "redeem", positions: agent.new_market.redeem_positions }, told, wallet, agent.now));
  });
  it("an order sized by risk, a protection and a cancel", () => {
    const { l1_action, nonce, expires_after } = order.actions.at(-1);
    const [entry, sl, tp] = l1_action.orders;
    const risk = { ...order.asked, leverage: undefined, size: 0.0102, at_least_size: 0.0098 };
    survives("order sized by risk", { l1_action, nonce, expires_after }, (told) => checkOrder(risk, [hashed({}, told)], order.now));
    const alone = (o: Any, later: number) => ({ l1_action: { ...l1_action, orders: [{ ...o, c: `0x${"ab".repeat(15)}0${later}` }], grouping: "na" }, nonce: nonce + later, expires_after });
    const asked = { asset: entry.a, sz_decimals: order.asked.sz_decimals, position_side: "long", size: Number(entry.s), sl: order.asked.sl, tp: order.asked.tp } as const;
    const both = [alone(sl, 1), alone(tp, 2)];
    both.forEach((s, i) => survives(`protection order (${i})`, s, (told) => checkProtection(asked, both.map((x, j) => hashed({}, j === i ? told : x)), order.now)));
    survives("cancel", { l1_action: { type: "cancel", cancels: [{ a: 3, o: 71 }, { a: 3, o: 72 }] }, nonce, expires_after }, (told) => checkCancel({ asset: 3, order_ids: [71, 72] }, [hashed({}, told)], order.now));
  });
  it("money that leaves: predictions cash, the bridge that carries it, and a withdrawal", () => {
    const [bridge, dw] = [`0x${"b1d6".repeat(10)}`, polymarketDepositWallet(wallet)];
    const exit = structuredClone(agent.approvals);
    const word = (x: string) => x.padStart(64, "0");
    exit.typed_data.message.calls = [{ target: "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB", value: "0", data: `0xa9059cbb${word(bridge.slice(2))}${word((50_000_000).toString(16))}` }];
    survives("exit from predictions", exit, (told) => checkPredictionsExit({ recipient: wallet, chain: "base", amount_usd: 50 }, told, wallet, bridge, agent.now));
    const question = { address: dw, toChainId: "8453", toTokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", recipientAddr: wallet, builder_code: "0x98dd9cb03ac46854c3b36e3c005cf68d2323780591dc1806962c509df23e4e90" };
    survives("bridge question", question, (told) => bridgeQuestion({ recipient: wallet, chain: "base", amount_usd: 50 }, told, wallet));
    const destination = `0x${"12".repeat(20)}`;
    const withdrawal = { typed_data: {
      domain: { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: `0x${"0".repeat(40)}` },
      types: { "HyperliquidTransaction:Withdraw": [{ name: "hyperliquidChain", type: "string" }, { name: "destination", type: "string" }, { name: "amount", type: "string" }, { name: "time", type: "uint64" }] },
      primaryType: "HyperliquidTransaction:Withdraw",
      message: { hyperliquidChain: "Mainnet", destination, amount: "25", time: agent.now },
    } };
    survives("withdrawal", withdrawal, (told) => checkWithdrawal({ destination, amount_usd: 25 }, [told], agent.now));
  });
  it("a text for your agent wallet", () => {
    const nonce = "0123456789abcdef".repeat(2);
    const message = ["VectorialData Terminal — Agent Registration", "", `Wallet: ${wallet}`, `Nonce: ${nonce}`, `Issued At: ${new Date(agent.now).toISOString()}`, "",
      "Signing this message registers this wallet as an agent account and", "issues API keys with these permissions: read, trade.", "It authorizes NO withdrawals and no movement of funds off the platform."].join("\n");
    let told = 0;
    for (let i = 0; i < message.length; i++) for (const lie of [message.slice(0, i) + message.slice(i + 1), `${message.slice(0, i)}x${message.slice(i + 1)}`, `${message.slice(0, i)}\n${message.slice(i)}`]) {
      if (lie === message) continue;
      assert.throws(() => checkText({ text: "register" }, wallet, { nonce, message: lie }, agent.now), Refused, `you would sign ${lie}`);
      told++;
    }
    assert.ok(told > 1_000 && checkText({ text: "register" }, wallet, { nonce, message }, agent.now) === message);
  });
  it("your trading key, and money home from the trading wallet", () => {
    survives("trading key", open(agent.trading_key_answer), (told) => checkTradingKey(agent.trading_key, close(told), mine, agent.now));
    agent.trading_home.forEach((q: Any, i: number) =>
      survives(`home by ${q.rail}`, open(q), (told) => checkTradingHome({ amount_usd: 25 }, agent.trading_home.map((x: Any, j: number) => (j === i ? { ...q, ...close(told) } : x)), mine, wallet, agent.now)));
  });
  it("no reason in the list is there for nothing", () => {
    for (const { why } of MAY_DIFFER) assert.ok(used.has(why), `unused: ${why}`);
  });
});
