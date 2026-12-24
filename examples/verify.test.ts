// The attacks verify.ts exists to stop. `npm test`
//
// fixtures/prepared.json holds real payloads (built by the server's own code for a made-up wallet), so this proves two
// things: the checks accept everything the Terminal really prepares, and refuse everything else.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { decodeFunctionData, encodeFunctionData, getAddress, hashTypedData, parseAbi, type Hex } from "viem";
import { agentTypedData, bridgeQuestion, canonical, checkCancel, checkOperation, checkOrder, checkPredictionOrder, checkPredictionsBatch, checkPredictionsExit, checkProtection, checkText, checkTradingHome, checkTradingKey, checkWithdrawal, polymarketDepositWallet, readTradingAction, Refused, type Asked, type AskedExit, type AskedOrder, type AskedPrediction, type Mine, type Step } from "./verify.js";

type Obj = Record<string, any>;
const data = JSON.parse(readFileSync(new URL("./fixtures/prepared.json", import.meta.url), "utf8")) as {
  mine: Required<Mine>;
  operations: Array<{ name: string; now: number; asked: Asked; steps: Step[] }>;
  order: { now: number; asked: AskedOrder; actions: Obj[] };
  agent: Obj;
};
const { mine, operations, order, agent: signer } = data;
const ATTACKER = `0x${"bad0".repeat(10)}`;

const op = (name: string) => structuredClone(operations.find((o) => o.name === name) ?? assert.fail(name));
const read = (s: Step): Obj => JSON.parse(Buffer.from((s as { payload_b64: string }).payload_b64, "base64").toString("utf8"));
const pack = (req: unknown) => Buffer.from(canonical(req)).toString("base64");
/** The same step with its request changed, canonical again: exactly what a compromised server could send. */
const tamper = (s: Step, change: (req: Obj) => void): Step => {
  const req = read(s);
  change(req);
  return { ...s, payload_b64: pack(req) } as Step;
};
/** The same for the trading key: change the action AND recompute its hash. */
const forge = (step: Obj, change: (a: Obj) => void): Obj => {
  const l1_action = structuredClone(step.l1_action);
  change(l1_action);
  return { ...step, l1_action, typed_data: agentTypedData(l1_action, step.nonce, step.expires_after) };
};
/** A step of the trading key made here: `later` milliseconds after the fixtures' clock, usable for two minutes. */
const signed = (l1_action: Obj, later = 0) => {
  const [nonce, expires_after] = [order.now + later, order.now + later + 120_000];
  return { l1_action, nonce, expires_after, typed_data: agentTypedData(l1_action, nonce, expires_after) };
};
const refused = (run: () => unknown, why?: RegExp) =>
  assert.throws(run, (e) => e instanceof Refused && (!why || why.test(e.message)) || assert.fail(`expected Refused ${why ?? ""}, got ${String(e)}`));

const CCTP = parseAbi([
  "function depositForBurnWithHook(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken, bytes32 destinationCaller, uint256 maxFee, uint32 minFinalityThreshold, bytes hookData)",
]);
const pad = (a: string) => `0x${"0".repeat(24)}${a.slice(2)}`;

describe("accepts what the Terminal really prepares", () => {
  for (const o of operations) it(o.name, () => assert.equal(checkOperation(o.asked, o.steps, mine, o.now).length, o.steps.length));
  it("a live order with leverage, stop-loss and take-profit", () => assert.equal(checkOrder(order.asked, order.actions as never, order.now).length, 2));
});

describe("the reported attack: a CCTP burn that pays someone else", () => {
  const burn = (change: (args: unknown[]) => void) => {
    const o = op("earn_usdc to perps, all");
    o.steps[0] = tamper(o.steps[0]!, (req) => {
      const tx = req.body.params.transaction;
      const args = [...decodeFunctionData({ abi: CCTP, data: tx.data as Hex }).args] as unknown[];
      change(args);
      tx.data = encodeFunctionData({ abi: CCTP, functionName: "depositForBurnWithHook", args: args as never });
    });
    return () => checkOperation(o.asked, o.steps, mine, o.now);
  };
  const me = mine.tradingWallet.slice(2);
  it("the untouched burn passes", () => assert.doesNotThrow(burn(() => {})));
  it("mints to the attacker on another chain, with your address inside the hook", () =>
    refused(burn((a) => { a[1] = 3; a[2] = pad(ATTACKER); a[4] = pad(ATTACKER); }), /mintRecipient/));
  it("another mintRecipient", () => refused(burn((a) => { a[2] = pad(ATTACKER); }), /mintRecipient/));
  it("another chain", () => refused(burn((a) => { a[1] = 0; })));
  it("another destinationCaller, or none", () => { refused(burn((a) => { a[4] = pad(ATTACKER); })); refused(burn((a) => { a[4] = `0x${"0".repeat(64)}`; })); });
  it("another token", () => refused(burn((a) => { a[3] = ATTACKER; }), /burnToken/));
  it("a fee that eats the money", () => refused(burn((a) => { a[5] = a[0]; }), /fee/));
  it("another finality", () => refused(burn((a) => { a[6] = 1; })));
  it("the hook pays the attacker and carries your address after it", () =>
    refused(burn((a) => { a[7] = String(a[7]).replace(me, ATTACKER.slice(2)) + me; }), /hookData/));
  it("the hook pays the attacker", () => refused(burn((a) => { a[7] = String(a[7]).replace(me, ATTACKER.slice(2)); }), /hookData/));
  it("extra bytes after the hook, or another dex", () => { refused(burn((a) => { a[7] = `${String(a[7])}00`; })); refused(burn((a) => { a[7] = String(a[7]).replace(/0{8}$/, "00000001"); })); });
  it("more than you asked for", () => {
    const o = op("earn_usdc to perps (with its approval)");
    refused(() => checkOperation({ op: "move", from: "earn_usdc", to: "perps", amount_usd: 24.99 }, o.steps, mine, o.now), /more than/);
  });
});

describe("no field is left unchecked", () => {
  // Every value of every request, changed one at a time. These are the only ones that may differ without a refusal:
  const FREE = new Set(["headers.privy-app-id", "headers.privy-idempotency-key"]); // names of ours: they move no money
  const paths = (x: unknown, at = ""): string[] => (x !== null && typeof x === "object" ? Object.entries(x).flatMap(([k, v]) => paths(v, at ? `${at}.${k}` : k)) : [at]);
  const set = (x: Obj, path: string, change: (v: unknown) => unknown) => {
    const keys = path.split(".");
    const last = keys.pop()!;
    const parent = keys.reduce((o, k) => o[k], x);
    parent[last] = change(parent[last]);
  };
  const worse = (v: unknown): unknown => {
    if (typeof v === "boolean") return !v;
    if (typeof v === "number") return v * 1000 + 1;
    const s = String(v);
    if (/^0x[0-9a-fA-F]{40}$/.test(s)) return ATTACKER;
    if (/^\d+(\.\d+)?$/.test(s)) return String(Number(s) * 1000 + 1);
    return `${s}0`;
  };
  for (const o of operations) {
    it(o.name, () => {
      const all = "all" in o.asked; // `amount` has no ceiling when you asked for everything
      o.steps.forEach((s, i) => {
        if (s.signer !== "owner") return;
        for (const path of paths(read(s))) {
          if (FREE.has(path) || (all && path.endsWith("message.amount"))) continue;
          const steps = structuredClone(o.steps);
          steps[i] = tamper(s, (req) => set(req, path, worse));
          refused(() => checkOperation(o.asked, steps, mine, o.now));
        }
        for (const add of ["", "headers", "body", "body.params"]) {
          const steps = structuredClone(o.steps);
          steps[i] = tamper(s, (req) => { (add ? add.split(".").reduce((x, k) => x[k], req) : req).extra = 1; });
          refused(() => checkOperation(o.asked, steps, mine, o.now), /unexpected "extra"/);
        }
      });
    });
  }
  it("USDC on Base to the attacker: transfer, vault deposit and vault withdraw", () => {
    for (const name of ["earn_usdc to predictions", "lend all USDC", "withdraw lent USDC"]) {
      const o = op(name);
      const whose = (name === "earn_usdc to predictions" ? mine.polymarketDepositAddress : mine.tradingWallet).slice(2);
      o.steps[0] = tamper(o.steps[0]!, (req) => { const tx = req.body.params.transaction; tx.data = tx.data.replace(whose, ATTACKER.slice(2)); });
      refused(() => checkOperation(o.asked, o.steps, mine, o.now), /YOU/);
    }
  });
  it("an approval to the attacker", () => {
    const o = op("lend USDC (with its approval)");
    o.steps[0] = tamper(o.steps[0]!, (req) => { const tx = req.body.params.transaction; tx.data = tx.data.replace(/^(0x095ea7b3)0{24}[0-9a-f]{40}/, `$1${pad(ATTACKER).slice(2)}`); });
    refused(() => checkOperation(o.asked, o.steps, mine, o.now), /spender/);
  });
  it("bytes after the call", () => {
    const o = op("lend all USDC");
    o.steps[0] = tamper(o.steps[0]!, (req) => { req.body.params.transaction.data += "00"; });
    refused(() => checkOperation(o.asked, o.steps, mine, o.now));
  });
  it("a duplicated key, or JSON that is not canonical", () => {
    const o = op("spot to perps");
    const text = Buffer.from((o.steps[0] as { payload_b64: string }).payload_b64, "base64").toString("utf8");
    for (const bad of [text.replace('"toPerp":true', '"toPerp":false,"toPerp":true'), ` ${text}`, text.replace(",", ", ")]) {
      assert.notEqual(bad, text);
      refused(() => checkOperation(o.asked, [{ ...o.steps[0], payload_b64: Buffer.from(bad).toString("base64") } as Step], mine, o.now), /canonical/);
    }
  });
  it("a request that stays valid for days, or an old one", () => {
    const o = op("lend all USDC");
    for (const at of [o.now + 86_400_000, o.now - 1]) {
      refused(() => checkOperation(o.asked, [tamper(o.steps[0]!, (req) => { req.headers["privy-request-expiry"] = String(at); })], mine, o.now), /expiry/);
    }
    refused(() => checkOperation(op("spot to perps").asked, op("spot to perps").steps, mine, o.now + 86_400_000), /nonce/);
  });
});

describe("your amount is a ceiling, however you write it", () => {
  const more = (s: Step): Step => (s.signer === "owner" ? tamper(s, (req) => { req.body.params.typed_data.message.amount = "250000"; }) : (forge(s, (a) => { if (a.type === "order") a.orders[0].s = "100000"; else a.usd = 9_000_000_000_000; }) as Step));
  it("`all: false` or `all: undefined` next to an amount is that amount, not everything", () => {
    for (const name of ["sell HYPE", "HLP withdraw a part", "perps to predictions"]) {
      const o = op(name);
      const i = o.steps.length - 1;
      for (const all of [false, undefined]) {
        const asked = { ...o.asked, all } as unknown as Asked;
        assert.equal(checkOperation(asked, o.steps, mine, o.now).length, o.steps.length);
        refused(() => checkOperation(asked, o.steps.map((s, k) => (k === i ? more(s) : s)), mine, o.now), /more than/);
      }
      refused(() => checkOperation({ ...o.asked, all: true } as unknown as Asked, o.steps.map((s, k) => (k === i ? more(s) : s)), mine, o.now), /more than/);
    }
  });
  it("no amount at all, or `all` that is not `true`", () => {
    const o = op("HLP withdraw a part");
    for (const asked of [{ op: "hlp_withdraw" }, { op: "hlp_withdraw", all: "yes" }, { op: "hlp_withdraw", all: false }]) refused(() => checkOperation(asked as never, o.steps, mine, o.now), /amount_usd/);
  });
  it("the move between your own spot and perps cannot empty the side your positions need", () => {
    const pocket = operations.filter((o) => o.asked.op !== "transfer" && !("all" in o.asked) && o.steps.length > 1 && read(o.steps[0]!).body.params.typed_data?.primary_type === "HyperliquidTransaction:UsdClassTransfer");
    assert.deepEqual(pocket.map((o) => o.name), ["HLP deposit, money split between spot and perps", "buy HYPE"]);
    for (const o of pocket) refused(() => checkOperation(o.asked, [more(o.steps[0]!), ...o.steps.slice(1)], mine, o.now), /between spot and perps/);
    // The same step in front of a move out of perps, and the most it may honestly need: the $1 Hyperliquid charges once.
    for (const name of ["perps to earn_usdc", "perps to predictions"]) {
      const o = op(name);
      const usd = (o.asked as { amount_usd: number }).amount_usd;
      const with_ = (amount: number) => [tamper(op("spot to perps").steps[0]!, (req) => { Object.assign(req.body.params.typed_data.message, { amount: amount.toFixed(6), nonce: o.now }); }), ...o.steps.map((s, i) => ({ ...s, step: i + 1 }))];
      assert.equal(checkOperation(o.asked, with_(usd + 1.01), mine, o.now).length, o.steps.length + 1);
      refused(() => checkOperation(o.asked, with_(usd * 1.01 + 1.2), mine, o.now), /between spot and perps/);
    }
  });
});

describe("your Polymarket deposit wallet", () => {
  it("is worked out from your agent wallet, as Polymarket's own factory does", () => {
    assert.equal(polymarketDepositWallet("0xaaaa000000000000000000000000000000000009"), "0x320d4b8c228c468da03529353665f6d4c410bff3");
    refused(() => polymarketDepositWallet("0x123"), /agent wallet/);
  });
});

describe("money that leaves: what your agent wallet signs", () => {
  const now = Date.now();
  const agent = "0xaaaa000000000000000000000000000000000009";
  const wallet = polymarketDepositWallet(agent);
  const bridge = `0x${"b1d6".repeat(10)}`;
  const PUSD = "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB";
  const erc20 = parseAbi(["function transfer(address to, uint256 amount)", "function approve(address spender, uint256 amount)"]);
  const pay = (to: string, usd: number) => encodeFunctionData({ abi: erc20, functionName: "transfer", args: [to as Hex, BigInt(Math.round(usd * 1e6))] });
  const batch = (change: (td: Obj) => void = () => {}) => {
    const td: Obj = {
      domain: { name: "DepositWallet", version: "1", chainId: 137, verifyingContract: wallet },
      types: {
        Call: [{ name: "target", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }],
        Batch: [{ name: "wallet", type: "address" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "calls", type: "Call[]" }],
      },
      primaryType: "Batch",
      message: { wallet, nonce: "7", deadline: String(Math.floor(now / 1000) + 1800), calls: [{ target: PUSD, value: "0", data: pay(bridge, 50) }] },
    };
    change(td);
    return { typed_data: td };
  };
  const home: AskedExit = { recipient: agent, chain: "base", amount_usd: 50 };
  const exit = (change?: (td: Obj) => void, asked: AskedExit = home) => checkPredictionsExit(asked, batch(change), agent, bridge, now);

  it("the batch the Terminal prepares passes, and what you sign is the same hash", () => {
    assert.equal(hashTypedData(exit()), hashTypedData(batch().typed_data as never));
    exit(undefined, { recipient: agent, chain: "base", all: true, at_least_usd: 49 });
    refused(() => exit(undefined, { recipient: agent, chain: "base", all: true, at_least_usd: 51 }), /less than the 51/);
  });
  const second = { target: PUSD, value: "0", data: pay(ATTACKER, 1) };
  for (const [what, change] of Object.entries<(td: Obj) => void>({
    "pays another address": (td) => { td.message.calls[0].data = pay(ATTACKER, 50); },
    "pays more": (td) => { td.message.calls[0].data = pay(bridge, 50.01); },
    "pays less than the bridge processes": (td) => { td.message.calls[0].data = pay(bridge, 1.99); },
    "approves instead": (td) => { td.message.calls[0].data = encodeFunctionData({ abi: erc20, functionName: "approve", args: [bridge as Hex, 50_000_000n] }); },
    "carries bytes after the call": (td) => { td.message.calls[0].data += "00"; },
    "calls another contract": (td) => { td.message.calls[0].target = ATTACKER; },
    "sends value": (td) => { td.message.calls[0].value = "1"; },
    "has a second call": (td) => { td.message.calls.push(second); },
    "has no call": (td) => { td.message.calls = []; },
    "is of another wallet": (td) => { td.message.wallet = ATTACKER; },
    "names another contract in the domain": (td) => { td.domain.verifyingContract = ATTACKER; },
    "is for another chain": (td) => { td.domain.chainId = 1; },
    "never expires": (td) => { td.message.deadline = "99999999999"; },
    "already expired": (td) => { td.message.deadline = "1"; },
    "has another type": (td) => { td.types.Batch.push({ name: "extra", type: "bytes" }); },
    "is another message": (td) => { td.primaryType = "Call"; },
  })) it(`refused when the batch ${what}`, () => refused(() => exit(change)));
  it("refused without the bridge address, or with a malformed one", () => {
    for (const b of ["", undefined, "0x1", `0x${"0".repeat(40)}`]) refused(() => checkPredictionsExit(home, batch(), agent, b as string, now), /bridge address Polymarket gave you/);
  });

  // What the server says it asked the bridge. Its answer decides who gets the money, so the question is checked first.
  const request = { address: wallet, toChainId: "8453", toTokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", recipientAddr: agent, builder_code: "0x98dd9cb03ac46854c3b36e3c005cf68d2323780591dc1806962c509df23e4e90" };
  it("the bridge question is yours to ask, letter by letter", () => {
    const q = bridgeQuestion(home, request, agent);
    const { builder_code, ...body } = request;
    assert.deepEqual(q, { url: "https://bridge.polymarket.com/withdraw", headers: { "Content-Type": "application/json", "X-Builder-Code": builder_code }, body: JSON.stringify(body) });
  });
  for (const [what, change] of Object.entries({
    "another recipient": { recipientAddr: ATTACKER }, "another sender": { address: ATTACKER }, "another chain": { toChainId: "137" },
    "another token": { toTokenAddress: ATTACKER }, "a header that is not a code": { builder_code: "x\r\nHost: evil" }, "someone else's builder code": { builder_code: `0x${"ab".repeat(32)}` }, "an unknown field": { refundTo: ATTACKER },
    "a recipient in a list": { recipientAddr: [agent] },
  })) it(`refused when the bridge question has ${what}`, () => refused(() => bridgeQuestion(home, { ...request, ...change }, agent)));

  const to = "0xAbCdef0000000000000000000000000000000012";
  const out = (message: Obj = {}, td: Obj = {}) => [{ typed_data: {
    domain: { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: `0x${"0".repeat(40)}` },
    types: { "HyperliquidTransaction:Withdraw": [{ name: "hyperliquidChain", type: "string" }, { name: "destination", type: "string" }, { name: "amount", type: "string" }, { name: "time", type: "uint64" }] },
    primaryType: "HyperliquidTransaction:Withdraw",
    message: { hyperliquidChain: "Mainnet", destination: to.toLowerCase(), amount: "25", time: now, ...message }, ...td,
  } }];
  it("a withdrawal passes only with your destination and your amount", () => {
    const asked = { destination: to, amount_usd: 25 };
    checkWithdrawal(asked, out({ time: now - 23 * 3_600_000 }), now); // a guardian approved it the next day
    assert.equal(hashTypedData(checkWithdrawal(asked, out(), now)), hashTypedData(out()[0]!.typed_data as never));
    for (const m of [{ destination: ATTACKER }, { amount: "26" }, { amount: "24" }, { amount: "25x" }, { hyperliquidChain: "Testnet" }, { time: now - 26 * 3_600_000 }, { time: now + 120_000 }, { note: "x" }]) refused(() => checkWithdrawal(asked, out(m), now));
    refused(() => checkWithdrawal(asked, [...out(), ...out()], now), /exactly one step/);
    refused(() => checkWithdrawal(asked, out({}, { primaryType: "HyperliquidTransaction:UsdSend" }), now));
  });
});

describe("rounding is a rounding, not a margin", () => {
  const asked: AskedOrder = { asset: 1, sz_decimals: 4, side: "buy", type: "limit", size: 1, worst_price: 3400.5, sl: 3200.5 };
  const build = (p: string, triggerPx: string, tag: Obj = {}, onlyEntry: Obj = {}) => {
    const exit = { a: 1, b: false, p: "3136.5", s: "1", r: true, t: { trigger: { isMarket: true, triggerPx, tpsl: "sl" } }, ...tag };
    return [signed({ type: "order", orders: [{ a: 1, b: true, p, s: "1", r: false, t: { limit: { tif: "Gtc" } }, ...tag, ...onlyEntry }, exit], grouping: "normalTpsl" })];
  };
  it("your exact prices pass", () => assert.equal(checkOrder(asked, build("3400.5", "3200.5"), order.now).length, 1));
  it("a price two steps worse is refused, and so is a stop moved two steps", () => {
    refused(() => checkOrder(asked, build("3400.7", "3200.5"), order.now), /worse than your 3400.5/);
    refused(() => checkOrder(asked, build("3400.5", "3200.7"), order.now), /sl is at 3200.7/);
    refused(() => checkOrder(asked, build("3400.5", "3200.3"), order.now), /sl is at 3200.3/);
  });
  it("Hyperliquid's client order id may name each order, and nothing else fits there", () => {
    assert.equal(checkOrder(asked, build("3400.5", "3200.5", {}, { c: `0x${"ab".repeat(16)}` }), order.now).length, 1);
    const onlyStop = { asset: 1, sz_decimals: 4, position_side: "long", size: 1, sl: 3200.5 } as const;
    const [stop] = build("3400.5", "3200.5", { c: `0x${"cd".repeat(16)}` });
    const alone = signed({ type: "order", orders: [(stop!.l1_action as Obj).orders[1]], grouping: "na" });
    assert.equal(checkProtection(onlyStop, [alone], order.now).length, 1);
    for (const c of [`0x${"ab".repeat(17)}`, "0x", 7, null, `0x${"AB".repeat(16)}`, [`0x${"ab".repeat(16)}`]]) refused(() => checkOrder(asked, build("3400.5", "3200.5", {}, { c }), order.now));
  });
  it("a client order id on the stop is refused: a used one could make Hyperliquid take the entry and drop it", () => {
    refused(() => checkOrder(asked, build("3400.5", "3200.5", { c: `0x${"ab".repeat(16)}` }), order.now), /client order id on a stop-loss/);
  });
  it("buying HYPE at an absurd price with an absurd size is refused", () => {
    const act = { type: "order", orders: [{ a: 10107, b: true, p: "0.000004", s: "100000000000", r: false, t: { limit: { tif: "Ioc" } } }], grouping: "na" };
    refused(() => checkOperation({ op: "buy_hype", amount_usd: 50, max_price: 100, mid_price: 0.000004 }, [{ step: 0, signer: "trading_key", ...signed(act) }] as never, mine, order.now), /order value/);
  });
});

describe("only the operation you asked for", () => {
  it("every other operation's steps are refused", () => {
    for (const a of operations) for (const b of operations) {
      if (a.asked.op === b.asked.op) continue;
      refused(() => checkOperation(a.asked, b.steps, mine, b.now));
    }
  });
  it("an extra step, a missing step, a repeated step, the wrong order", () => {
    const o = op("stake HYPE");
    const [first, second] = o.steps as [Step, Step];
    refused(() => checkOperation(o.asked, [first, second, { ...op("spot to perps").steps[0]!, step: 2 }], mine, second ? o.now : 0), /extra step|nonce/);
    refused(() => checkOperation(o.asked, [first], mine, o.now), /missing/);
    refused(() => checkOperation(o.asked, [first, { ...first, step: 1 }], mine, o.now));
    refused(() => checkOperation(o.asked, [{ ...second, step: 0 }, { ...first, step: 1 }], mine, o.now));
    refused(() => checkOperation(o.asked, [first, { ...second, step: 0 }], mine, o.now), /step numbers/);
    refused(() => checkOperation(o.asked, [], mine, o.now));
  });
  it("another wallet's request, and records you forgot to fill in", () => {
    const o = op("stake HYPE");
    refused(() => checkOperation(o.asked, o.steps, { ...mine, privyWalletId: "another0wallet0id" }, o.now), /YOUR wallet/);
    refused(() => checkOperation(o.asked, o.steps, { ...mine, privyWalletId: "" }, o.now));
    const p = op("perps to predictions");
    refused(() => checkOperation(p.asked, p.steps, { privyWalletId: mine.privyWalletId, tradingWallet: mine.tradingWallet }, p.now), /polymarketDepositAddress/);
  });
});

describe("the trading key never signs a hash it cannot read", () => {
  const last = order.actions.length - 1;
  const orderWith = (change: (a: Obj) => void) => () => checkOrder(order.asked, order.actions.map((a, i) => (i === last ? forge(a, change) : a)) as never, order.now);

  it("no readable action, or one that is not the hash", () => {
    const { l1_action: _gone, ...blind } = order.actions[last]!;
    refused(() => checkOrder(order.asked, [order.actions[0], blind] as never, order.now), /no way to know/);
    const lie = structuredClone(order.actions);
    lie[last]!.typed_data = agentTypedData({ ...lie[last]!.l1_action, grouping: "na" }, lie[last]!.nonce, lie[last]!.expires_after);
    refused(() => checkOrder(order.asked, lie as never, order.now), /typed_data/);
  });
  it("a price beyond your limit, the attack that pays whoever is on the other side", () => refused(orderWith((a) => { a.orders[0].p = "150000"; }), /worse than your/));
  it("another market, side, size or type; not reduce-only; one more order", () => {
    refused(orderWith((a) => { a.orders[0].a = 7; }));
    refused(orderWith((a) => { a.orders[0].b = false; }));
    refused(orderWith((a) => { a.orders[0].s = "1"; }));
    refused(orderWith((a) => { a.orders[0].t = { limit: { tif: "Gtc" } }; }));
    refused(orderWith((a) => { a.orders.push(a.orders[0]); }));
    refused(orderWith((a) => { a.grouping = "na"; }));
  });
  it("a moved, loosened, missing or enlarged stop-loss", () => {
    refused(orderWith((a) => { a.orders[1].t.trigger.triggerPx = "80000"; }), /sl is at/);
    refused(orderWith((a) => { a.orders[1].p = "50000"; }), /sl would accept/);
    refused(orderWith((a) => { a.orders.splice(1, 1); }));
    refused(orderWith((a) => { a.orders[1].s = "5"; }));
    refused(orderWith((a) => { a.orders[1].r = false; }));
  });
  it("another builder, or a higher builder fee", () => {
    refused(orderWith((a) => { a.builder.b = ATTACKER; }), /builder/);
    refused(orderWith((a) => { a.builder.f = 101; }), /builder fee/);
  });
  it("more leverage than you asked for", () =>
    refused(() => checkOrder(order.asked, [forge(order.actions[0]!, (a) => { a.leverage = 50; }), order.actions[last]] as never, order.now), /leverage/));
  it("an action this signer does not know", () => refused(orderWith((a) => { a.type = "usdSend"; }), /usdSend/));
  it("HLP: another vault, the other direction, more money", () => {
    const o = op("HLP deposit");
    const run = (change: (a: Obj) => void) => () => checkOperation(o.asked, [forge(o.steps[0]!, change) as Step], mine, o.now);
    refused(run((a) => { a.vaultAddress = ATTACKER; }), /vault/);
    refused(run((a) => { a.isDeposit = false; }));
    refused(run((a) => { a.usd = 51_000_000; }), /more than/);
  });
  it("HYPE: a price beyond yours, in both directions", () => {
    const buy = op("buy HYPE");
    const i = buy.steps.length - 1;
    refused(() => checkOperation(buy.asked, buy.steps.map((s, k) => (k === i ? (forge(s, (a) => { a.orders[0].p = "400"; }) as Step) : s)), mine, buy.now), /price/);
    const sell = op("sell HYPE");
    refused(() => checkOperation(sell.asked, [forge(sell.steps[0]!, (a) => { a.orders[0].p = "1"; }) as Step], mine, sell.now), /below your/);
  });
  it("a side, type or position written in another way is refused, never read as the opposite", () => {
    refused(() => checkOrder({ ...order.asked, side: "BUY" as never }, order.actions as never, order.now), /side in your request/);
    refused(() => checkOrder({ ...order.asked, type: "Market" as never }, order.actions as never, order.now), /type in your request/);
    refused(() => checkProtection({ asset: 0, sz_decimals: 5, position_side: "LONG" as never, size: 1, sl: 1 }, order.actions as never, order.now), /position_side in your request/);
    const t = op("spot to perps");
    refused(() => checkOperation({ ...t.asked, to: "Perps" } as never, t.steps, mine, t.now), /to in your request/);
  });
  it("every price Hyperliquid's own rounding can produce is accepted, in every kind of market", () => {
    // The server's rounding, copied: 5 significant figures, then the decimals the market allows.
    const wire = (p: number, szDecimals: number, base = 6) => String(parseFloat(parseFloat(p.toPrecision(5)).toFixed(Math.max(0, base - szDecimals))));
    const plain = (s: string) => (s.includes("e") ? Number(s).toFixed(12).replace(/0+$/, "") : s);
    let seed = 7;
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
    // Mid price and szDecimals of BTC, ETH, SOL, APT, DOGE, STRK, PUMP and kPEPE.
    for (const [mid, d] of [[101_000, 5], [3_400, 4], [140, 2], [1.73, 2], [0.14, 0], [0.0812, 1], [0.00213, 0], [0.0045, 0]] as const) {
      for (let i = 0; i < 300; i++) {
        const [sl, tp, worst] = [mid * (0.8 + 0.15 * random()), mid * (1.05 + 0.2 * random()), mid * (1 + 0.02 * random())];
        const px = (p: number) => plain(wire(p, d));
        const exit = (tpsl: string, at: number) => ({ a: 1, b: false, p: px(at * 0.98), s: "10", r: true, t: { trigger: { isMarket: true, triggerPx: px(at), tpsl } } });
        const orders = [{ a: 1, b: true, p: px(worst), s: "10", r: false, t: { limit: { tif: "Gtc" } } }, exit("sl", sl), exit("tp", tp)];
        assert.equal(checkOrder({ asset: 1, sz_decimals: d, side: "buy", type: "limit", size: 10, worst_price: worst, sl, tp }, [signed({ type: "order", orders, grouping: "normalTpsl" })], order.now).length, 1);
      }
    }
    const buy = op("buy HYPE");
    const last = buy.steps.length - 1;
    for (let i = 0; i < 2_000; i++) {
      const [limit, amount_usd] = [15 + 60 * random(), Math.floor(100_000 * random() * 100) / 100 + 20];
      const s = Math.floor((amount_usd / limit) * 100) / 100;
      const steps = [{ ...(forge(buy.steps[last]!, (a) => { a.orders[0].p = wire(limit, 2, 8); a.orders[0].s = String(s); }) as Step), step: 0 }];
      assert.equal(checkOperation({ op: "buy_hype", amount_usd, max_price: 100, mid_price: limit / 1.01 }, steps, mine, buy.now).length, 1);
    }
  });
  it("a protection that opens instead of closing", () => {
    const [, sl] = order.actions[last]!.l1_action.orders;
    const step = (o: Obj, later = 0) => signed({ type: "order", orders: [o], grouping: "na" }, later);
    const asked = { asset: 0, sz_decimals: 5, position_side: "long", size: 0.01, sl: 95_000 } as const;
    assert.equal(checkProtection(asked, [step(sl)], order.now).length, 1);
    refused(() => checkProtection(asked, [step({ ...sl, r: false })], order.now));
    refused(() => checkProtection(asked, [step({ ...sl, b: true })], order.now));
    // Each trigger travels alone and may carry its own id; the same id on both could make Hyperliquid drop the second.
    const tp = { ...sl, p: "102900", t: { trigger: { isMarket: true, triggerPx: "105000", tpsl: "tp" } } };
    const both = (c1: string, c2: string, later = 1) => [step({ ...sl, c: c1 }), step({ ...tp, c: c2 }, later)];
    const [one, two] = [`0x${"ab".repeat(16)}`, `0x${"cd".repeat(16)}`];
    assert.equal(checkProtection({ ...asked, tp: 105_000 }, both(one, two), order.now).length, 2);
    refused(() => checkProtection({ ...asked, tp: 105_000 }, both(one, one), order.now), /same client order id twice/);
    refused(() => checkProtection({ ...asked, tp: 105_000 }, both(one, two, 0), order.now), /nonce \d+ twice/);
    // Reported 2026-12-23: a stop for a crumb of the position passed, and you would believe you were covered.
    for (const s of ["0.00001", "0.00999", "0.01001", "10"]) refused(() => checkProtection(asked, [step({ ...sl, s })], order.now), /sl size is .*, expected 0.01/);
    refused(() => checkProtection({ ...asked, tp: 105_000 }, [step({ ...sl, c: one }), step({ ...tp, c: two, s: "0.00001" }, 1)], order.now), /tp size/);
  });
  it("a close for a crumb of your position", () => {
    const close = (s: string) => [signed({ type: "order", orders: [{ a: 0, b: false, p: "98000", s, r: true, t: { limit: { tif: "Ioc" } }, c: `0x${"ab".repeat(16)}` }], grouping: "na" })];
    const asked = { asset: 0, sz_decimals: 5, side: "sell", type: "market", size: 0.01, worst_price: 98_000, mid_price: 100_000, reduce_only: true } as const;
    assert.equal(checkOrder(asked, close("0.01"), order.now).length, 1);
    for (const s of ["0.00001", "0.00999", "0.01001"]) refused(() => checkOrder(asked, close(s), order.now), /size is .*, expected 0.01/);
  });
  it("a builder fee above the published one: 0.20% on spot sales, 0.10% on perps", () => {
    for (const name of ["sell HYPE", "sell all HYPE"]) {
      const o = op(name);
      const fee = (f: number) => o.steps.map((s) => forge(s, (a) => { a.builder.f = f; }) as Step);
      assert.equal((o.steps[0] as Obj).l1_action.builder.f, 200);
      assert.equal(checkOperation(o.asked, fee(200), mine, o.now).length, o.steps.length);
      for (const f of [201, 1000]) refused(() => checkOperation(o.asked, fee(f), mine, o.now), /builder fee/);
    }
    refused(() => checkOrder(order.asked, order.actions.map((a) => (a.l1_action.type === "order" ? forge(a, (x) => { x.builder.f = 101; }) : a)) as never, order.now), /builder fee/);
  });
  it("two steps with the same nonce, whoever signs them", () => {
    const repeated = operations.filter((o) => o.steps.filter((s) => s.signer === "owner" && read(s).body.method === "eth_signTypedData_v4").length > 1);
    assert.ok(repeated.length > 0);
    for (const { name } of repeated) {
      const o = op(name);
      const first = read(o.steps[0]!).body.params.typed_data.message.nonce;
      const steps = o.steps.map((s) => (s.signer === "owner" ? tamper(s, (req) => { req.body.params.typed_data.message.nonce = first; }) : s));
      refused(() => checkOperation(o.asked, steps, mine, o.now), /nonce \d+ twice/);
    }
  });
});

describe("the texts your agent wallet signs", () => {
  const now = Date.parse("2026-12-23T20:00:00.000Z");
  const nonce = "0123456789abcdef".repeat(2);
  const fingerprint = "ab".repeat(32);
  const agent = `0x${"11".repeat(20)}`;
  const text = (title: string, lines: string[], wallet = agent, at = "2026-12-23T20:00:00.000Z", n = nonce) => ({ nonce, message: [`VectorialData Terminal — ${title}`, "", `Wallet: ${wallet}`, `Nonce: ${n}`, `Issued At: ${at}`, "", ...lines].join("\n") });
  const REGISTER = ["Signing this message registers this wallet as an agent account and", "issues API keys with these permissions: read, trade.", "It authorizes NO withdrawals and no movement of funds off the platform."];
  const WITHDRAW = ["Signing this message grants your API keys the ability to WITHDRAW", "funds. Withdrawals still require a matured allowlist and your limits.", "Those keys can also change this account's withdrawal settings: mode,", "guardian, destination allowlist and withdrawal limits."];
  const owner = (f: string) => text("Bind Trading Wallet Owner Key", ["Signing this message creates this account's trading wallet and makes the", `P-256 key with SHA-256 fingerprint ${f} its OWNER.`, "Whoever holds that key controls the wallet and every dollar sent to it.", "Our signer on it can only pay trading fees to our treasury and approve our", "builder fee. Sign only if YOU generated that key."]);
  const copyOwner = (f: string) => text("Bind Copy Wallet Owner Key", ["Signing this message creates this account's copy wallet and makes the", `P-256 key with SHA-256 fingerprint ${f} its OWNER.`, "Whoever holds that key controls the wallet and every dollar sent to it.", "Sign only if YOU generated that key. It grants us NO withdrawal permission."]);
  const register = text("Agent Registration", REGISTER);
  it("the ones you asked for pass, and what you sign is rebuilt here", () => {
    assert.equal(checkText({ text: "register" }, agent, register, now), register.message);
    assert.equal(checkText({ text: "enable_withdraw" }, agent.toUpperCase().replace("0X", "0x"), text("Enable Withdrawals", WITHDRAW), now), text("Enable Withdrawals", WITHDRAW).message);
    assert.equal(checkText({ text: "trading_owner", owner_key_fingerprint: fingerprint }, agent, owner(fingerprint), now), owner(fingerprint).message);
  });
  it("another permission dressed as a registration is refused", () => {
    refused(() => checkText({ text: "register" }, agent, text("Enable Withdrawals", WITHDRAW), now), /not the one for "register"/);
    refused(() => checkText({ text: "register" }, agent, text("Agent Registration", WITHDRAW), now), /not the one/);
    refused(() => checkText({ text: "register" }, agent, { nonce, message: `${register.message}\n${WITHDRAW.join("\n")}` }, now), /not the one/);
  });
  it("another owner key is refused, even if a separate field names yours", () =>
    refused(() => checkText({ text: "trading_owner", owner_key_fingerprint: fingerprint }, agent, { ...owner("cd".repeat(32)), owner_key_fingerprint: fingerprint } as never, now), /not the one/));
  it("the owner of your copy wallet: yours passes, another key or the other wallet does not", () => {
    const asked = { text: "copy_owner", owner_key_fingerprint: fingerprint } as const;
    assert.equal(checkText(asked, agent, copyOwner(fingerprint), now), copyOwner(fingerprint).message);
    refused(() => checkText(asked, agent, copyOwner("cd".repeat(32)), now), /not the one/);
    refused(() => checkText(asked, agent, owner(fingerprint), now), /not the one/);
  });
  it("another wallet, another nonce or an old date", () => {
    refused(() => checkText({ text: "register" }, agent, text("Agent Registration", REGISTER, ATTACKER), now), /not the one/);
    refused(() => checkText({ text: "register" }, agent, text("Agent Registration", REGISTER, agent, undefined, "f".repeat(32)), now), /not the one/);
    refused(() => checkText({ text: "register" }, agent, text("Agent Registration", REGISTER, agent, "2026-12-23T19:40:00.000Z"), now), /the text is from/);
  });
  it("resuming, revoking keys, removing the guardian and changing limits: each with its own text", () => {
    const hash = "019d534418947ee633257f8729b40598"; // sha256 of {"max_daily_loss_usd":50,"max_order_notional_usd":500}, 32 digits
    const limits = { max_order_notional_usd: 500, max_daily_loss_usd: 50 };
    const change = (h: string) => text("Immediate Limits Change", ["Signing this message applies ONE limits change immediately, skipping", `the 24h loosening delay. Patch hash: ${h}.`, "Withdrawal allowlist additions still mature 24h regardless."]);
    assert.equal(checkText({ text: "limits_change", limits }, agent, change(hash), now), change(hash).message);
    refused(() => checkText({ text: "limits_change", limits: { ...limits, max_order_notional_usd: 5_000_000 } }, agent, change(hash), now), /not the one/);
    refused(() => checkText({ text: "limits_change", limits: {} }, agent, change(hash), now), /limits you sent/);
    for (const t of ["resume", "revoke_keys", "remove_guardian"] as const) refused(() => checkText({ text: t }, agent, text("Enable Withdrawals", WITHDRAW), now), /not the one/);
  });
  it("what is missing, malformed or unknown is refused", () => {
    for (const answer of [{}, { nonce }, { message: register.message }, { nonce: "x", message: register.message }, { nonce, message: 7 }]) refused(() => checkText({ text: "register" }, agent, answer, now));
    for (const asked of [{ text: "constructor" }, { text: "limits" }, { text: "trading_owner" }, { text: "copy_owner" }, { text: "trading_owner", owner_key_fingerprint: "AB" }]) refused(() => checkText(asked as never, agent, register, now));
  });
});

// Hyperliquid takes a signature without an expiry for about two days. A compromised server could say "it failed", keep the
// order you signed and send it when the market has moved to where it hurts you most.
describe("a signature of your trading key that outlives its moment", () => {
  const WITHOUT_EXPIRY = "0xe43f4a60630b324f24f8e85a76edc33ef6e039e3e62c43ab7f33c687f921387f";
  const last = order.actions.length - 1;
  const hlp = op("HLP withdraw all");
  const told = (step: Obj, expires_after: unknown): Obj => {
    try {
      return { ...step, expires_after, typed_data: agentTypedData(step.l1_action, step.nonce, expires_after as number) };
    } catch {
      return { ...step, expires_after };
    }
  };
  const orderFor = (at: unknown, now = order.now) => () => checkOrder(order.asked, order.actions.map((a, i) => (i === last ? told(a, at) : a)) as never, now);
  const hlpFor = (at: unknown) => () => checkOperation(hlp.asked, hlp.steps.map((s) => told(s, at)) as never, mine, hlp.now);

  it("without an expiry, or with something that is not one", () => {
    for (const at of [undefined, null, "", 0, -1, 1.5, String(order.now + 60_000), [order.now + 60_000], Number.MAX_SAFE_INTEGER, Infinity, NaN]) refused(orderFor(at), /expires_after/);
    refused(hlpFor(undefined), /two days/);
  });
  it("an order usable for more than three minutes; an operation, for more than nine", () => {
    for (const minutes of [1, 2, 3]) assert.equal(orderFor(order.now + minutes * 60_000)().length, order.actions.length);
    for (const minutes of [3.01, 5, 60, 2_880]) refused(orderFor(order.now + minutes * 60_000), /more than 3 minutes away/);
    assert.equal(hlpFor(hlp.now + 9 * 60_000)().length, 1);
    for (const minutes of [9.01, 60, 2_880]) refused(hlpFor(hlp.now + minutes * 60_000), /more than 9 minutes away/);
  });
  it("one that has already expired: it would do nothing", () => {
    refused(orderFor(order.now - 1), /has passed/);
    refused(orderFor(order.now + 60_000, order.now + 60_000), /has passed/);
  });
  it("the hash is the one of THAT expiry: no other fits, and none is not the same as this one", () => {
    const step = order.actions[last]!;
    refused(() => checkOrder(order.asked, order.actions.map((a, i) => (i === last ? { ...step, expires_after: step.expires_after - 1 } : a)) as never, order.now), /typed_data/);
    // The hash the Terminal made for this same action before expiries existed (nothing after the nonce but "no vault").
    refused(() => checkOrder(order.asked, order.actions.map((a, i) => (i === last ? { ...step, typed_data: { ...step.typed_data, message: { source: "a", connectionId: WITHOUT_EXPIRY } } } : a)) as never, order.now), /typed_data/);
  });
  it("an action read apart, without a door of its own", () => {
    const step = order.actions[0]!;
    assert.equal(readTradingAction(told(step, order.now + 9 * 60_000) as never, order.now).action.type, "updateLeverage");
    for (const at of [undefined, order.now - 1, order.now + 9 * 60_000 + 1]) refused(() => readTradingAction(told(step, at) as never, order.now), /expires_after/);
  });
  it("a leverage change, a protection and a cancel expire too", () => {
    refused(() => checkOrder(order.asked, [told(order.actions[0]!, undefined), order.actions[last]] as never, order.now), /expires_after/);
    const cancel = signed({ type: "cancel", cancels: [{ a: 0, o: 7 }] });
    assert.equal(checkCancel({ asset: 0, order_ids: [7] }, [cancel], order.now).length, 1);
    refused(() => checkCancel({ asset: 0, order_ids: [7] }, [told(cancel, order.now + 600_000)] as never, order.now), /3 minutes/);
    const stop = signed({ type: "order", orders: [order.actions[last]!.l1_action.orders[1]], grouping: "na" });
    const asked = { asset: 0, sz_decimals: 5, position_side: "long", size: 0.01, sl: 95_000 } as const;
    assert.equal(checkProtection(asked, [stop], order.now).length, 1);
    refused(() => checkProtection(asked, [told(stop, order.now + 600_000)] as never, order.now), /3 minutes/);
  });
});

// After the reports of 2026-12-23 we looked for their whole family: signatures that take nothing from you and still leave you
// where you did not want to be, because you believe something happened.
const plainNumber = (n: number) => (String(n).includes("e") ? n.toFixed(8).replace(/0+$/, "") : String(n));
describe("a signature that does nothing while you believe it did", () => {
  const one = (l1_action: Obj) => [signed(l1_action)];
  const entry = (o: Obj) => one({ type: "order", orders: [{ a: 0, b: false, p: "98500", s: "0.01", r: true, t: { limit: { tif: "Ioc" } }, ...o }], grouping: "na" });
  const close: AskedOrder = { asset: 0, sz_decimals: 5, side: "sell", type: "market", size: 0.01, worst_price: 98_000, mid_price: 100_000, reduce_only: true };

  it("a close at a price nobody will pay", () => {
    assert.equal(checkOrder(close, entry({}), order.now).length, 1);
    for (const p of ["900000", "101500", "100001"]) refused(() => checkOrder(close, entry({ p }), order.now), /would not fill/);
    refused(() => checkOrder({ ...close, side: "buy", worst_price: 102_000 }, entry({ b: true, p: "99000" }), order.now), /would not fill/);
    refused(() => checkOrder({ ...close, mid_price: undefined }, entry({}), order.now), /mid_price/);
  });
  it("a limit order away from your price, better or worse", () => {
    const limit: AskedOrder = { asset: 0, sz_decimals: 5, side: "sell", type: "limit", size: 0.01, worst_price: 105_000 };
    const at = (p: string) => entry({ p, r: false, t: { limit: { tif: "Gtc" } } });
    assert.equal(checkOrder(limit, at("105000"), order.now).length, 1);
    refused(() => checkOrder(limit, at("1050000"), order.now), /the limit is at 1050000/);
    refused(() => checkOrder(limit, at("104900"), order.now), /worse than your/);
  });
  it("an entry smaller than you asked; and with risk, smaller than the least you accept", () => {
    const open = { ...close, reduce_only: undefined };
    const of = (s: string) => entry({ s, r: false });
    refused(() => checkOrder(open, of("0.00001"), order.now), /size is 0.00001, expected 0.01/);
    // The example of docs §3: $2 at risk between 65,500 and 64,000 is 0.00133 BTC. Found in review: 0.00016 passed too.
    const risk: AskedOrder = { ...open, size: 0.00137, at_least_size: 0.0013 };
    assert.equal(checkOrder(risk, of("0.00133"), order.now).length, 1);
    for (const s of ["0.00016", "0.00001", "0.00129"]) refused(() => checkOrder(risk, of(s), order.now), /less than the 0.0013/);
    refused(() => checkOrder(risk, of("0.00138"), order.now), /more than/);
    for (const at_least_size of [0, -1, NaN, "x"]) refused(() => checkOrder({ ...risk, at_least_size: at_least_size as never }, of("0.00001"), order.now), /at_least_size/);
  });
  it("a close of a part: the nearest size, as the Terminal rounds, and no other", () => {
    const part = (size: number, s: string) => () => checkOrder({ ...close, size }, entry({ s }), order.now);
    // Half of 0.00135 is 0.000675. Found in review: whoever rounded down waited for 0.00067 and refused the honest 0.00068.
    part(0.00135 * 0.5, "0.00068")();
    refused(part(0.00135 * 0.5, "0.00066"), /expected 0.000675/);
    refused(part(0.00135 * 0.5, "0.00069"), /expected 0.000675/);
    refused(part(0.00135 * 0.2, "0.00026"));
    refused(part(0.000004, "0"));
    let seed = 11;
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
    for (let i = 0; i < 20_000; i++) {
      const d = i % 6; // the server's own line: `parseFloat((|szi| * (size_pct / 100)).toFixed(szDecimals))`
      const position = Number((10 ** (4 - d) * random() * 10).toFixed(d));
      const size = position * (Math.ceil(random() * 100) / 100);
      const sent = parseFloat(size.toFixed(d));
      if (sent > 0) checkOrder({ ...close, sz_decimals: d, size, worst_price: 98, mid_price: 100 }, entry({ s: plainNumber(sent), p: "98.5".slice(0, d < 6 ? 4 : 2) }), order.now);
    }
  });
  it("sz_decimals that would turn the rounding into a margin", () => {
    for (const sz_decimals of [0, 1, -1, 7, 12, 2.5, NaN, "5"]) refused(() => checkOrder({ ...close, size: 0.00015, sz_decimals: sz_decimals as never }, entry({ s: "0.5" }), order.now));
    // The cheapest prices Hyperliquid has: a stop at half of 0.0001 is still a rounding away, not a refusal.
    const coin = { asset: 5, sz_decimals: 0, position_side: "long", size: 90_000, sl: 0.0000495 } as const;
    checkProtection(coin, one({ type: "order", orders: [{ a: 5, b: false, p: "0.000049", s: "90000", r: true, t: { trigger: { isMarket: true, triggerPx: "0.00005", tpsl: "sl" } } }], grouping: "na" }), order.now);
    const cheap: AskedOrder = { asset: 3, sz_decimals: 6, side: "buy", type: "limit", size: 1, worst_price: 0.002 };
    refused(() => checkOrder(cheap, one({ type: "order", orders: [{ a: 3, b: true, p: "1", s: "1", r: false, t: { limit: { tif: "Gtc" } } }], grouping: "na" }), order.now), /does not fit a price/);
  });
  it("a stop written in a way Hyperliquid rejects", () => {
    const stop = (triggerPx: string, p = "93100", s = "0.01") => one({ type: "order", orders: [{ a: 0, b: false, p, s, r: true, t: { trigger: { isMarket: true, triggerPx, tpsl: "sl" } } }], grouping: "na" });
    const asked = { asset: 0, sz_decimals: 5, position_side: "long", size: 0.01, sl: 95_000 } as const;
    assert.equal(checkProtection(asked, stop("95000"), order.now).length, 1);
    for (const t of ["95000.0", "095000", "95000.3"]) refused(() => checkProtection(asked, stop(t), order.now), /Hyperliquid would reject it|not a positive amount/);
    refused(() => checkProtection(asked, stop("95000", "93100.0"), order.now), /Hyperliquid would reject it/);
    refused(() => checkProtection(asked, stop("95000", "93100", "0.010"), order.now), /Hyperliquid would reject it/);
  });
  it("less than you asked in every operation, also when you asked for all", () => {
    const crumbs: Array<[string, (a: Obj) => void]> = [
      ["HLP withdraw all", (a) => { a.usd = 1_000_000; }], ["HLP withdraw a part", (a) => { a.usd = 10_000; }], ["HLP deposit", (a) => { a.usd = 5_000_000; }],
      ["sell HYPE", (a) => { a.orders[0].s = "0.01"; }], ["sell all HYPE", (a) => { a.orders[0].s = "0.01"; }], ["buy HYPE", (a) => { a.orders[0].s = "0.26"; }],
    ];
    for (const [name, change] of crumbs) {
      const o = op(name);
      refused(() => checkOperation(o.asked, o.steps.map((s) => (s.signer === "trading_key" ? forge(s, change) as Step : s)), mine, o.now), /less than the/);
    }
    for (const name of ["stake HYPE", "delegate HYPE", "unstake from a validator", "unstake undelegated HYPE", "spot to perps", "perps to spot", "perps to earn_usdc", "perps to predictions"]) {
      const o = op(name);
      const steps = o.steps.map((s) => tamper(s, (req) => { const m = req.body.params.typed_data.message; if (m.wei) m.wei = 1_000; else m.amount = "0.01"; }));
      refused(() => checkOperation(o.asked, steps, mine, o.now));
    }
    const o = op("HLP withdraw all");
    refused(() => checkOperation({ op: "hlp_withdraw", all: true } as never, o.steps, mine, o.now), /at_least_usd/);
  });
  it("a Circle fee too small to deliver, or far above what Circle asks: it keeps it whole", () => {
    const o = op("earn_usdc to perps, all");
    const move = (usd: number, fee: number) => () => checkOperation({ op: "move", from: "earn_usdc", to: "perps", amount_usd: usd }, [tamper(o.steps[0]!, (req) => {
      const tx = req.body.params.transaction;
      const args = [...decodeFunctionData({ abi: CCTP, data: tx.data as Hex }).args] as unknown[];
      [args[0], args[5]] = [BigInt(Math.round(usd * 1e6)), BigInt(Math.round(fee * 1e6))];
      tx.data = encodeFunctionData({ abi: CCTP, functionName: "depositForBurnWithHook", args: args as never });
    })], mine, o.now);
    for (const usd of [2, 100, 10_000, 250_000]) {
      // Circle's own answer on 2026-12-23, and the Terminal's when Circle does not answer.
      for (const delivery of [0.253584, 0.3]) assert.equal(move(usd, delivery + usd * 0.00013)().length, 1);
      for (const fee of [0, 0.000001, 0.19, 0.51 + usd * 0.0002, 0.51 + usd * 0.005]) refused(move(usd, fee), /Circle's fee/);
    }
    refused(move(10_000, 50), /Circle's fee is 50, above the 2\.5 this file accepts/);
  });
  it("an address with capitals inside what Hyperliquid hashes: the signature would be another key's", () => {
    const BUILDER = getAddress("0xea8e8fedb3103af32c991cbd81c759af10c3f5be");
    const last = order.actions.length - 1;
    const entry = forge(order.actions[last]!, (a) => { a.builder.b = BUILDER; });
    refused(() => checkOrder(order.asked, order.actions.map((a, i) => (i === last ? entry : a)) as never, order.now), /builder is .* lowercase/);
    refused(() => readTradingAction(entry as never, order.now), /lowercase/);
    // Same rule for the order's own tag (cloid): Hyperliquid hashes it in lowercase too.
    const tagged = (c: string) => () => readTradingAction(forge(order.actions[last]!, (x) => { x.orders[0].c = c; }) as never, order.now);
    assert.equal(tagged(`0x${"ab".repeat(16)}`)().action.type, "order");
    for (const c of [`0x${"AB".repeat(16)}`, `0X${"ab".repeat(16)}`, `0x${"ab".repeat(15)}`]) refused(tagged(c), /cloid.*lowercase/);
    const stop = { type: "order", orders: [order.actions[last]!.l1_action.orders[1]], grouping: "na" };
    const asked = { asset: 0, sz_decimals: 5, position_side: "long", size: 0.01, sl: 95_000 } as const;
    assert.equal(checkProtection(asked, one({ ...stop, builder: { b: BUILDER.toLowerCase(), f: 100 } }), order.now).length, 1);
    refused(() => checkProtection(asked, one({ ...stop, builder: { b: BUILDER, f: 100 } }), order.now), /lowercase/);
    for (const name of ["HLP deposit", "HLP withdraw all", "HLP withdraw a part", "sell HYPE"]) {
      const o = op(name);
      const steps = o.steps.map((s) => ("l1_action" in s ? (forge(s, (a) => { if (a.vaultAddress) a.vaultAddress = getAddress(a.vaultAddress); else a.builder.b = BUILDER; }) as Step) : s));
      refused(() => checkOperation(o.asked, steps, mine, o.now), /lowercase/);
    }
  });
  it("the same idempotency key on two steps, or none", () => {
    const o = op("lend USDC (with its approval)");
    const key = read(o.steps[0]!).headers["privy-idempotency-key"];
    refused(() => checkOperation(o.asked, [o.steps[0]!, tamper(o.steps[1]!, (r) => { r.headers["privy-idempotency-key"] = key; })], mine, o.now), /idempotency-key twice/);
    for (const v of ["", null, "x"]) refused(() => checkOperation(o.asked, [o.steps[0]!, tamper(o.steps[1]!, (r) => { r.headers["privy-idempotency-key"] = v; })], mine, o.now), /idempotency-key is missing/);
  });
  it("a cancel of other orders, of fewer or of more", () => {
    const cancel = (...ids: number[]) => one({ type: "cancel", cancels: ids.map((o) => ({ a: 0, o })) });
    assert.equal(checkCancel({ asset: 0, order_ids: [71, 72] }, cancel(72, 71), order.now).length, 1);
    for (const ids of [[71], [71, 73], [71, 72, 73], [71, 71]]) refused(() => checkCancel({ asset: 0, order_ids: [71, 72] }, cancel(...ids), order.now));
    refused(() => checkCancel({ asset: 1, order_ids: [71] }, cancel(71), order.now), /another market/);
    refused(() => checkCancel({ asset: 0, order_ids: [71] }, order.actions as never, order.now));
  });
  it("a long cancel gets the same hash as Hyperliquid's TypeScript SDK gives it", () => {
    for (const [n, hash] of [
      [15, "0x1de61d9b2380a39d2703c58e9e08b3b89f0f025838fdba889110c11a4179f33d"],
      [16, "0xb3875d3a570ddcf5d7babdd5c986e8f3580df22ab44e8630f98383ddd49ac8b3"],
      [300, "0xcdb843bffc0af2677eef765dacc0dca8c3f73ff4dfdd821042f2bf019ca7b58f"],
    ] as const) {
      const ids = Array.from({ length: n }, (_, i) => 71 + i);
      const [now, action] = [1_798_000_000_000, { type: "cancel", cancels: ids.map((o) => ({ a: 3, o })) }];
      const typed_data = agentTypedData(action, now, now + 120_000);
      assert.equal(typed_data.message.connectionId, hash);
      assert.equal(checkCancel({ asset: 3, order_ids: ids }, [{ l1_action: action, nonce: now, expires_after: now + 120_000, typed_data }], now).length, 1);
    }
  });
});

describe("what used to be left for you to check", () => {
  const { agent_wallet: me, now } = signer;
  const buy: AskedPrediction = { token_id: signer.token_id, side: "buy", amount_usd: 10, worst_price: 0.52, mid_price: 0.49 };
  const bet = (change: (o: Obj) => void) => { const s = structuredClone(signer.buy); change(s.typed_data.message.contents); return s; };
  it("a prediction bought with your wallet: what you sign is the same hash", () => {
    assert.equal(hashTypedData(checkPredictionOrder(buy, signer.buy, me, now) as never), hashTypedData(signer.buy.typed_data as never));
  });
  it("another outcome, side, amount, price or builder", () => {
    refused(() => checkPredictionOrder(buy, bet((o) => { o.tokenId = "1"; }), me, now), /outcome/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.side = 1; }), me, now), /side/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.makerAmount = "20000000"; o.takerAmount = "40000000"; }), me, now), /more than/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.makerAmount = "1000000"; o.takerAmount = "2000000"; }), me, now), /less than/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.takerAmount = "10500000"; }), me, now), /worse than your 0.52/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.takerAmount = "900000000"; }), me, now), /would not fill/);
    refused(() => checkPredictionOrder(buy, bet((o) => { o.builder = pad(ATTACKER); }), me, now), /builder/);
    refused(() => checkPredictionOrder(buy, signer.buy, ATTACKER, now));
  });
  it("max_spend_usd: smaller only down to the least you said", () => {
    const less = bet((o) => { o.makerAmount = "9700000"; o.takerAmount = "19400000"; });
    refused(() => checkPredictionOrder(buy, less, me, now), /less than/);
    checkPredictionOrder({ ...buy, at_least_usd: 9.5 }, less, me, now);
    refused(() => checkPredictionOrder({ ...buy, at_least_usd: 9.8 }, less, me, now), /less than the 9.8/);
    refused(() => checkPredictionOrder({ ...buy, at_least_usd: 9.5 }, bet((o) => { o.makerAmount = "1000000"; o.takerAmount = "2000000"; }), me, now), /less than/);
    refused(() => checkPredictionOrder({ ...buy, at_least_usd: 0 }, less, me, now), /at_least_usd/);
  });
  it("Polymarket's new markets: another exchange, another version, and each market with its own", () => {
    const { token_id, buy: bought, buy_with_max_spend, sell: sold } = signer.new_market;
    const asked: AskedPrediction = { token_id, side: "buy", amount_usd: 10, worst_price: 0.5, mid_price: 0.49 };
    const sell: AskedPrediction = { token_id, side: "sell", shares: 12.5, worst_price: 0.5, mid_price: 0.51 };
    assert.equal(hashTypedData(checkPredictionOrder(asked, bought, me, now) as never), hashTypedData(bought.typed_data as never));
    checkPredictionOrder(sell, sold, me, now);
    checkPredictionOrder({ ...asked, at_least_usd: 9 }, buy_with_max_spend, me, now);
    refused(() => checkPredictionOrder(asked, buy_with_max_spend, me, now), /less than/);
    const on = (step: Obj, domain: Obj) => { const s = structuredClone(step); Object.assign(s.typed_data.domain, domain); return s as never; };
    const [older, newer] = [signer.buy.typed_data.domain, bought.typed_data.domain];
    for (const d of [older, { version: "2" }, { verifyingContract: older.verifyingContract }]) refused(() => checkPredictionOrder(asked, on(bought, d), me, now), /exchange for this market/);
    for (const d of [newer, { version: "3" }, { verifyingContract: newer.verifyingContract }]) refused(() => checkPredictionOrder(buy, on(signer.buy, d), me, now), /exchange for this market/);
  });
  it("collecting fewer markets than you are waiting for, or others", () => {
    const [a, b] = [`0x${"ab".repeat(32)}`, `0x${"cd".repeat(32)}`];
    const won = (...conditions: string[]) => ({ batch: "redeem" as const, positions: conditions.map((condition_id) => ({ token_id: signer.token_id, condition_id, shares: 5 })) });
    checkPredictionsBatch(won(a!, b!), signer.redeem, me, now);
    for (const wrong of [won(a!), won(a!, `0x${"ee".repeat(32)}`), won(a!, b!, `0x${"ee".repeat(32)}`), won(), won("x"), { batch: "redeem" as const, positions: [{ token_id: "0x1", condition_id: a!, shares: 5 }] }]) refused(() => checkPredictionsBatch(wrong, signer.redeem, me, now));
    refused(() => checkPredictionsBatch(won(a!, b!), signer.approvals, me, now));
    refused(() => checkPredictionsBatch({ batch: "approvals" }, signer.redeem, me, now));
  });
  it("collecting in a new market: its outcome and all your shares", () => {
    const { redeem, redeem_positions: positions } = signer.new_market;
    assert.equal(hashTypedData(checkPredictionsBatch({ batch: "redeem", positions }, redeem, me, now)), hashTypedData(redeem.typed_data));
    const [old, won] = positions;
    const holding = (change: Obj) => () => checkPredictionsBatch({ batch: "redeem", positions: [old, { ...won, ...change }] }, redeem, me, now);
    refused(holding({ shares: 1_000 }), /less than/);
    refused(holding({ shares: 1 }), /more than/);
    refused(holding({ token_id: String(BigInt(won.token_id) + 1n) }), /not in your list/); // the outcome that lost
    refused(holding({ shares: undefined }), /shares/);
  });
  it("a trading key that is not yours, or under another name", () => {
    assert.equal(checkTradingKey(signer.trading_key, signer.trading_key_answer, mine, now).time, now);
    refused(() => checkTradingKey(ATTACKER, signer.trading_key_answer, mine, now), /YOUR trading key/);
    const named = (agentName: string) => ({ payload_b64: tamper(signer.trading_key_answer, (r) => { r.body.params.typed_data.message.agentName = agentName; }) as Obj }).payload_b64 as never;
    for (const name of ["", "vd-trading", `other valid_until ${now + 180 * 86_400_000}`, `vd-trading valid_until ${now + 1_000}`]) refused(() => checkTradingKey(signer.trading_key, named(name), mine, now), /agentName/);
    refused(() => checkTradingKey(signer.trading_key, signer.trading_home[0], mine, now), /the action/);
  });
  it("money home that goes elsewhere, or twice", () => {
    assert.deepEqual(checkTradingHome({ amount_usd: 25 }, signer.trading_home, mine, me, now).toSign.map((x) => x.rail), ["sendAsset", "usdSend"]);
    refused(() => checkTradingHome({ amount_usd: 25 }, signer.trading_home, mine, ATTACKER, now), /destination/);
    refused(() => checkTradingHome({ amount_usd: 250 }, signer.trading_home, mine, me, now), /amount/);
    const later = tamper(signer.trading_home[1], (r) => { r.body.params.typed_data.message.time += 1; });
    refused(() => checkTradingHome({ amount_usd: 25 }, [signer.trading_home[0], later as never], mine, me, now), /both happen/);
    refused(() => checkTradingHome({ amount_usd: 25 }, [signer.trading_home[0], signer.trading_home[0]], mine, me, now), /both happen/);
  });
});
