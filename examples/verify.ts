// The checks behind examples 01 to 05: what to verify BEFORE your keys sign anything our server prepared.
//
// THE RULE: assume the server, the network or the prompt is compromised. So nothing here trusts the answer:
//
//   1. You say what you ASKED for (`Asked`). Every step must be one that request needs, in order. Anything else is refused,
//      even if it is harmless on its own.
//   2. Every field that decides where your money goes, or how much, is pinned: to your request, to your own records
//      (`Mine`) or to a public constant below. An unknown field, an extra byte or a missing step is a refusal.
//   3. Opaque Hyperliquid hashes are recomputed here from the readable action (`l1_action` + `nonce`). If they do not
//      match, or the readable action is missing, it is a refusal.
//   4. You sign what THIS file rebuilt, never the object that arrived.
//
// Prices are not on that list because no constant can pin them: bring your own limit from your own source (example 04
// reads Hyperliquid directly). A bad price in a thin market pays whoever is on the other side.
//
// Pure functions, no network. `npm test` runs the attacks this file exists to stop.
import { concat, decodeFunctionData, encodeAbiParameters, encodeFunctionData, getCreate2Address, keccak256, pad, parseAbi, toHex, type Hex } from "viem";

// ─── WHAT YOU KNOW ──────────────────────────────────────────────────────────

/** Your own records. Fill them from YOUR storage, never from an answer of ours. */
export type Mine = {
  /** The Privy wallet id you saved when you created the trading wallet (POST /trading/wallet). */
  privyWalletId: string;
  /** Your trading wallet address: the same on Hyperliquid and on Base. */
  tradingWallet: string;
  /** Only to move money into predictions: YOUR deposit wallet's Polymarket deposit address, looked up by you:
   *  POST https://bridge.polymarket.com/deposit {"address": polymarketDepositWallet(<your agent wallet>)} → address.evm */
  polymarketDepositAddress?: string;
};

type UsdAmount = { amount_usd: number } | { all: true };
type HypeAmount = { amount_hype: number } | { all: true };

/** What you asked the API to do. The request you send and the checks both come from this one object. */
export type Asked =
  | { op: "hlp_deposit"; amount_usd: number }
  | ({ op: "hlp_withdraw" } & UsdAmount)
  | { op: "buy_hype"; amount_usd: number; max_price: number }
  | ({ op: "sell_hype"; min_price: number } & HypeAmount)
  | { op: "stake_hype"; amount_hype: number; validator: string }
  | { op: "delegate_hype"; amount_hype: number; validator: string }
  | { op: "unstake_hype"; amount_hype: number; validator?: string }
  | ({ op: "usdc_deposit" } & UsdAmount)
  | ({ op: "usdc_withdraw" } & UsdAmount)
  | { op: "transfer"; amount_usd: number; to: "perps" | "spot" }
  | ({ op: "move"; from: "perps"; to: "earn_usdc" | "predictions" } & UsdAmount)
  | ({ op: "move"; from: "earn_usdc"; to: "perps" | "predictions" } & UsdAmount);

/** A perps order you asked for with an explicit size. `worst_price` is YOUR limit, from your own price source. */
export type AskedOrder = {
  /** Hyperliquid's asset index: the position of the coin in `meta.universe`, read by you from Hyperliquid. */
  asset: number;
  /** Its `szDecimals`, from the same place: how Hyperliquid rounds this market's sizes and prices. */
  sz_decimals: number;
  side: "buy" | "sell";
  type: "market" | "limit";
  size: number;
  worst_price: number;
  reduce_only?: boolean;
  leverage?: number;
  tp?: number;
  sl?: number;
};

/** A stop-loss and / or take-profit for a position you already hold (POST /positions/protect). */
export type AskedProtection = {
  asset: number;
  sz_decimals: number;
  position_side: "long" | "short";
  /** The size of YOUR position, read by you from Hyperliquid. */
  size: number;
  tp?: number;
  sl?: number;
};

// ─── WHAT ARRIVES ───────────────────────────────────────────────────────────

type TradingStep = { typed_data: unknown; l1_action?: unknown; nonce?: unknown };
export type Step =
  | { step: number; signer: "owner"; payload_b64: string }
  | ({ step: number; signer: "trading_key" } & TradingStep);

/** What to sign, rebuilt here. */
export type OwnerSignature = { signer: "owner"; bytes: Buffer };
export type TradingSignature = { signer: "trading_key"; typedData: AgentTypedData };
export type ToSign = OwnerSignature | TradingSignature;

export class Refused extends Error {
  constructor(why: string) {
    super(`REFUSED TO SIGN: ${why}`);
    this.name = "Refused";
  }
}
function refuse(why: string): never {
  throw new Refused(why);
}

// ─── PUBLIC CONSTANTS ───────────────────────────────────────────────────────
// Check them yourself: Circle's and Hyperliquid's docs, and the Terminal's /fees page.

const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
/** Polymarket's dollar on Polygon: what your deposit wallet holds. */
const PUSD = "0xc011a7e12a19f7b1f670d46f03b03f3342e82dfb";
const EARN_USDC_VAULT = "0x24ef51c6fa5892454482ec2ed2922f928c0560c3";
const CCTP_TOKEN_MESSENGER_V2 = "0x28b5a0e9c621a5badaa536219b3a228c8168cf5d";
/** Circle's forwarder on HyperEVM: it mints and credits the address written in the hook on Hyperliquid. */
const CCTP_HYPERCORE_FORWARDER = "0xb21d281dedb17ae5b501f6aa8256fe38c4e45757";
const CCTP_DOMAIN_HYPEREVM = 19;
const CCTP_DOMAIN_BASE = 6;
const CCTP_FAST_FINALITY = 1000;
const HLP_VAULT = "0xdfc24b077bc1425ad1dea75bcb6f8158e10df303";
const HYPE_SPOT_ASSET = 10_107; // 10000 + spot pair index 107 (HYPE/USDC)
const HYPE_SZ_DECIMALS = 2;
const HL_USDC_TOKEN = "USDC:0x6d1e7cde53ba9467b783cb7c530ce054";
/** The Terminal's builder address: the only one that may charge inside your fills. */
const TERMINAL_BUILDER = "0xea8e8fedb3103af32c991cbd81c759af10c3f5be";
/** The Terminal's builder code on Polymarket: it credits us the volume and changes the address its bridge answers with. */
const TERMINAL_POLYMARKET_CODE = "0x98dd9cb03ac46854c3b36e3c005cf68d2323780591dc1806962c509df23e4e90";
/** Builder fee ceilings in Hyperliquid's units (tenths of a basis point), equal to what /fees publishes: 0.10% on perps,
 *  0.20% on spot sales (Hyperliquid charges no builder fee on spot purchases). */
const MAX_BUILDER_FEE = { perps: 100, spot: 200 } as const;

const ERC20 = parseAbi(["function approve(address spender, uint256 amount)", "function transfer(address to, uint256 amount)"]);
const VAULT = parseAbi(["function deposit(uint256 assets, address onBehalf)", "function withdraw(uint256 assets, address receiver, address owner)"]);
const CCTP = parseAbi([
  "function depositForBurnWithHook(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken, bytes32 destinationCaller, uint256 maxFee, uint32 minFinalityThreshold, bytes hookData)",
]);
const CONTRACTS = { [BASE_USDC]: ERC20, [EARN_USDC_VAULT]: VAULT, [CCTP_TOKEN_MESSENGER_V2]: CCTP } as const;

const f = (name: string, type: string) => ({ name, type });
const EIP712_DOMAIN = [f("name", "string"), f("version", "string"), f("chainId", "uint256"), f("verifyingContract", "address")];
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/** The Hyperliquid actions an owner step may be, field by field. */
const HL_TYPES: Record<string, Array<{ name: string; type: string }>> = {
  CDeposit: [f("hyperliquidChain", "string"), f("wei", "uint64"), f("nonce", "uint64")],
  CWithdraw: [f("hyperliquidChain", "string"), f("wei", "uint64"), f("nonce", "uint64")],
  TokenDelegate: [f("hyperliquidChain", "string"), f("validator", "address"), f("wei", "uint64"), f("isUndelegate", "bool"), f("nonce", "uint64")],
  UsdClassTransfer: [f("hyperliquidChain", "string"), f("amount", "string"), f("toPerp", "bool"), f("nonce", "uint64")],
  SendAsset: [
    f("hyperliquidChain", "string"), f("destination", "string"), f("sourceDex", "string"), f("destinationDex", "string"),
    f("token", "string"), f("amount", "string"), f("fromSubAccount", "string"), f("nonce", "uint64"),
  ],
  SendToEvmWithData: [
    f("hyperliquidChain", "string"), f("token", "string"), f("amount", "string"), f("sourceDex", "string"),
    f("destinationRecipient", "string"), f("addressEncoding", "string"), f("destinationChainId", "uint32"),
    f("gasLimit", "uint64"), f("data", "bytes"), f("nonce", "uint64"),
  ],
};

/** What your agent wallet signs to move money out: a batch of your Polymarket deposit wallet, or a Hyperliquid withdrawal. */
const BATCH_TYPES = {
  Call: [f("target", "address"), f("value", "uint256"), f("data", "bytes")],
  Batch: [f("wallet", "address"), f("nonce", "uint256"), f("deadline", "uint256"), f("calls", "Call[]")],
};
const WITHDRAW_TYPES = { "HyperliquidTransaction:Withdraw": [f("hyperliquidChain", "string"), f("destination", "string"), f("amount", "string"), f("time", "uint64")] };

// ─── SMALL TOOLS ────────────────────────────────────────────────────────────

type Obj = Record<string, unknown>;
const isObj = (x: unknown): x is Obj => typeof x === "object" && x !== null && !Array.isArray(x);

/** RFC 8785 for the plain JSON we handle: sorted keys, no spaces. */
export function canonical(x: unknown): string {
  if (Array.isArray(x)) return `[${x.map(canonical).join(",")}]`;
  if (isObj(x)) return `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonical(x[k])}`).join(",")}}`;
  if (x === undefined || typeof x === "bigint" || (typeof x === "number" && !Number.isFinite(x))) refuse("a value that is not plain JSON");
  return JSON.stringify(x);
}

/** An object with exactly these keys (`optional` ones may be missing). */
function exact(x: unknown, what: string, keys: string[], optional: string[] = []): Obj {
  if (!isObj(x)) refuse(`${what} is not an object`);
  for (const k of keys) if (!(k in x)) refuse(`${what} has no "${k}"`);
  for (const k of Object.keys(x)) if (!keys.includes(k) && !optional.includes(k)) refuse(`${what} has an unexpected "${k}"`);
  return x;
}
function same(got: unknown, want: unknown, what: string): void {
  if (canonical(got) !== canonical(want)) refuse(`${what} is ${canonical(got)}, expected ${canonical(want)}`);
}
function address(x: unknown, what: string): string {
  const a = String(x).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(a) || a === ZERO_ADDRESS) refuse(`${what} is not an address: ${String(x)}`);
  return a;
}
/** A positive decimal string ("12.5"), as Hyperliquid writes amounts. No signs, no exponents. */
function decimal(x: unknown, what: string): number {
  if (typeof x !== "string" || !/^\d{1,15}(\.\d{1,18})?$/.test(x) || !(Number(x) > 0)) refuse(`${what} is not a positive amount: ${String(x)}`);
  return Number(x);
}
function integer(x: unknown, what: string): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0) refuse(`${what} is not a whole number: ${String(x)}`);
  return x;
}
/** A whole number written as text, as a uint256 travels in JSON. */
function uint(x: unknown, what: string): bigint {
  if (typeof x !== "string" || !/^\d{1,30}$/.test(x)) refuse(`${what} is not a whole number: ${String(x)}`);
  return BigInt(x);
}
/** Your own number: a typo there must stop you too. */
function yours(x: number | undefined, what: string): number {
  if (typeof x !== "number" || !Number.isFinite(x) || x <= 0) refuse(`${what} in your request must be > 0`);
  return x;
}
const EPS = 1e-9;
function atMost(got: number, max: number, what: string): void {
  if (!(got <= max * (1 + EPS))) refuse(`${what} is ${got}, more than the ${max} you asked for`);
}
/** Hyperliquid's optional client order id. It names an order so it can be looked up; it moves nothing. */
const isTag = (c: unknown): boolean => c === undefined || (typeof c === "string" && /^0x[0-9a-f]{32}$/.test(c));
/** `all: true` alone has no ceiling, and does not need one: every route it applies to ends in an account of yours. With an
 *  amount next to it, or as `all: false`, the amount is the ceiling. */
const ceiling = (a: { all?: unknown }, amount: number | undefined, what: string) => (a.all === true && amount === undefined ? Infinity : yours(amount, what));
const usdLimit = (a: { all?: unknown; amount_usd?: number }) => ceiling(a, a.amount_usd, "amount_usd");
const hypeLimit = (a: { all?: unknown; amount_hype?: number }) => ceiling(a, a.amount_hype, "amount_hype");
/** A word of your request that is not one of these would be read as "the other one": a refusal instead. */
function oneOf<T extends string>(x: T, options: readonly T[], what: string): T {
  if (!options.includes(x)) refuse(`${what} in your request is ${String(x)}, not ${options.join(" or ")}`);
  return x;
}
const bytes32 = (a: string) => `0x${"0".repeat(24)}${a.slice(2)}`;

/** Hyperliquid accepts a nonce from two days ago to one day ahead: a signature you never saw used would stay alive. */
function freshNonce(x: unknown, now: number, minutes = 10): number {
  const n = integer(x, "nonce");
  if (n < now - minutes * 60_000 || n > now + 60_000) refuse(`nonce ${n} is not from the last ${minutes} minutes`);
  return n;
}

// ─── READING A STEP ─────────────────────────────────────────────────────────

/** A step, read and proven to be exactly what it says. `name` is what the plan of an operation matches. */
type Read = { name: string; fields: Obj; toSign: ToSign; nonce?: number };

function readOwner(payload_b64: string, mine: Mine, now: number): Read {
  const bytes = Buffer.from(payload_b64, "base64");
  const text = bytes.toString("utf8");
  let req: unknown;
  try {
    req = JSON.parse(text);
  } catch {
    refuse("the owner payload is not JSON");
  }
  // One reading only: no duplicate keys, odd spacing or bytes that another JSON parser could understand differently.
  if (canonical(req) !== text) refuse("the owner payload is not canonical JSON");
  const r = exact(req, "the request", ["version", "method", "url", "headers", "body"]);
  same(r.version, 1, "version");
  same(r.method, "POST", "method");
  if (!/^[a-z0-9]{10,64}$/i.test(mine.privyWalletId)) refuse("your privyWalletId is missing or malformed");
  same(r.url, `https://api.privy.io/v1/wallets/${mine.privyWalletId}/rpc`, "url (YOUR wallet)");
  const body = isObj(r.body) ? r.body : refuse("the request has no body");
  const toSign: ToSign = { signer: "owner", bytes };

  if (body.method === "eth_signTypedData_v4") {
    exact(r.headers, "headers", ["privy-app-id"]);
    const td = exact(exact(exact(body, "body", ["method", "params"]).params, "params", ["typed_data"]).typed_data, "typed_data", ["domain", "types", "message", "primary_type"]);
    const primary = String(td.primary_type);
    const name = primary.replace(/^HyperliquidTransaction:/, "");
    const fields = Object.hasOwn(HL_TYPES, name) ? HL_TYPES[name]! : refuse(`typed data ${primary}`);
    same(primary, `HyperliquidTransaction:${name}`, "primary_type");
    same(td.domain, { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: ZERO_ADDRESS }, "domain");
    same(td.types, { EIP712Domain: EIP712_DOMAIN, [primary]: fields }, "types");
    const message = exact(td.message, "message", fields.map((x) => x.name));
    same(message.hyperliquidChain, "Mainnet", "hyperliquidChain");
    return { name, fields: message, toSign, nonce: freshNonce(message.nonce, now) };
  }

  if (body.method === "eth_sendTransaction") {
    const h = exact(r.headers, "headers", ["privy-app-id", "privy-idempotency-key", "privy-request-expiry"]);
    const expiry = Number(h["privy-request-expiry"]);
    // Without an expiry, whoever keeps your signature could send this transaction whenever it suits them.
    if (!Number.isSafeInteger(expiry) || expiry <= now || expiry > now + 15 * 60_000) refuse(`request expiry ${String(h["privy-request-expiry"])}`);
    const b = exact(body, "body", ["method", "caip2", "chain_type", "sponsor", "sponsor_options", "params"]);
    same(b.caip2, "eip155:8453", "caip2 (Base)");
    same(b.chain_type, "ethereum", "chain_type");
    same([b.sponsor, b.sponsor_options], [true, { asset: "usdc" }], "sponsor (your wallet pays gas in USDC)");
    const tx = exact(exact(b.params, "params", ["transaction"]).transaction, "transaction", ["to", "data", "value", "chain_id"]);
    same([tx.value, tx.chain_id], ["0x0", 8453], "value and chain_id");
    const to = String(tx.to) as keyof typeof CONTRACTS;
    const abi = Object.hasOwn(CONTRACTS, to) ? CONTRACTS[to] : refuse(`call to unknown contract ${to}`);
    const data = String(tx.data) as Hex;
    let call: { functionName: string; args: readonly unknown[] };
    try {
      call = decodeFunctionData({ abi, data } as Parameters<typeof decodeFunctionData>[0]) as unknown as typeof call;
    } catch {
      refuse(`unknown call to ${to}`);
    }
    // Encoded again from what was read: no trailing bytes, no odd offsets.
    const again = encodeFunctionData({ abi, functionName: call.functionName, args: call.args } as unknown as Parameters<typeof encodeFunctionData>[0]);
    if (again !== data) refuse("the calldata has something besides the call it shows");
    const args = call.args.map((a) => (typeof a === "string" ? a.toLowerCase() : a));
    return { name: `${to}.${call.functionName}`, fields: { args }, toSign };
  }
  refuse(`rpc method ${String(body.method)}`);
}

// ─── HYPERLIQUID'S OPAQUE ACTIONS ───────────────────────────────────────────
// Orders, cancels, leverage and vault transfers are signed as a hash (`connectionId`) of the action in msgpack plus its
// nonce. The hash says nothing, so it is recomputed from the readable action. If this encoder were ever wrong the hashes
// would differ and it would refuse: it fails closed.

function msgpack(x: unknown): number[] {
  if (x === true) return [0xc3];
  if (x === false) return [0xc2];
  if (typeof x === "number") {
    if (!Number.isSafeInteger(x) || x < 0) refuse(`number ${x} in the action`);
    if (x < 0x80) return [x];
    if (x < 0x100) return [0xcc, x];
    if (x < 0x10000) return [0xcd, x >> 8, x & 0xff];
    if (x < 0x100000000) return [0xce, ...bigEndian(x, 4)];
    return [0xcf, ...bigEndian(x, 8)];
  }
  if (typeof x === "string") {
    const b = [...Buffer.from(x, "utf8")];
    if (b.length < 32) return [0xa0 | b.length, ...b];
    if (b.length < 0x100) return [0xd9, b.length, ...b];
    refuse("a long text in the action");
  }
  if (Array.isArray(x) && x.length < 16) return [0x90 | x.length, ...x.flatMap(msgpack)];
  if (isObj(x) && Object.keys(x).length < 16) return [0x80 | Object.keys(x).length, ...Object.entries(x).flatMap(([k, v]) => [...msgpack(k), ...msgpack(v)])];
  refuse("something in the action that this signer does not read");
}
function bigEndian(n: number, size: number): number[] {
  const hex = n.toString(16).padStart(size * 2, "0");
  return hex.match(/../g)!.map((h) => parseInt(h, 16));
}

const AGENT_TYPES = { Agent: [f("source", "string"), f("connectionId", "bytes32")] };
const EXCHANGE_DOMAIN = { name: "Exchange", version: "1", chainId: 1337, verifyingContract: ZERO_ADDRESS } as const;
export type AgentTypedData = {
  domain: typeof EXCHANGE_DOMAIN;
  types: typeof AGENT_TYPES;
  primaryType: "Agent";
  message: { source: "a"; connectionId: Hex };
};

/** The EIP-712 payload Hyperliquid mainnet expects for this action and nonce (no vault, no expiry). */
export function agentTypedData(action: Obj, nonce: number): AgentTypedData {
  const connectionId = keccak256(concat([Uint8Array.from(msgpack(action)), Uint8Array.from(bigEndian(nonce, 8)), Uint8Array.from([0])]));
  return { domain: EXCHANGE_DOMAIN, types: AGENT_TYPES, primaryType: "Agent", message: { source: "a", connectionId } };
}

/** The action, rebuilt key by key in the order Hyperliquid hashes it. Unknown actions and unknown keys are refused. */
function rebuildAction(x: unknown): Obj {
  const type = isObj(x) ? x.type : undefined;
  if (type === "vaultTransfer") {
    const a = exact(x, "vaultTransfer", ["type", "vaultAddress", "isDeposit", "usd"]);
    return { type, vaultAddress: a.vaultAddress, isDeposit: a.isDeposit, usd: a.usd };
  }
  if (type === "updateLeverage") {
    const a = exact(x, "updateLeverage", ["type", "asset", "isCross", "leverage"]);
    return { type, asset: a.asset, isCross: a.isCross, leverage: a.leverage };
  }
  if (type === "cancel") {
    const a = exact(x, "cancel", ["type", "cancels"]);
    if (!Array.isArray(a.cancels)) refuse("cancels is not a list");
    return { type, cancels: a.cancels.map((c) => { const y = exact(c, "cancel", ["a", "o"]); return { a: y.a, o: y.o }; }) };
  }
  if (type === "order") {
    const a = exact(x, "order", ["type", "orders", "grouping"], ["builder"]);
    if (!Array.isArray(a.orders)) refuse("orders is not a list");
    const orders = a.orders.map((o) => {
      const y = exact(o, "order", ["a", "b", "p", "s", "r", "t"], ["c"]);
      return { a: y.a, b: y.b, p: y.p, s: y.s, r: y.r, t: rebuildKind(y.t), ...(y.c === undefined ? {} : { c: y.c }) };
    });
    if (a.builder === undefined) return { type, orders, grouping: a.grouping };
    const b = exact(a.builder, "builder", ["b", "f"]);
    return { type, orders, grouping: a.grouping, builder: { b: b.b, f: b.f } };
  }
  refuse(`Hyperliquid action "${String(type)}"`);
}
function rebuildKind(t: unknown): Obj {
  if (isObj(t) && "limit" in t) return { limit: { tif: exact(exact(t, "order type", ["limit"]).limit, "limit", ["tif"]).tif } };
  const g = exact(exact(t, "order type", ["trigger"]).trigger, "trigger", ["isMarket", "triggerPx", "tpsl"]);
  return { trigger: { isMarket: g.isMarket, triggerPx: g.triggerPx, tpsl: g.tpsl } };
}

function readTrading(s: TradingStep, now: number): Read {
  if (s.l1_action === undefined || s.nonce === undefined) refuse("a trading-key step without its readable action (l1_action, nonce): there is no way to know what it does");
  const action = rebuildAction(s.l1_action);
  const nonce = freshNonce(s.nonce, now);
  const typedData = agentTypedData(action, nonce);
  const got = exact(s.typed_data, "typed_data", ["domain", "types", "primaryType", "message"]);
  same(got, typedData, "typed_data (the hash of the action shown)");
  return { name: String(action.type), fields: action, toSign: { signer: "trading_key", typedData }, nonce };
}

// ─── WHAT EACH OPERATION IS ALLOWED TO BE ───────────────────────────────────

type Expected = { name: string; optional?: true; check: (fields: Obj) => void };

/** USDC between your own spot and perps balances, when the money is not all on one side. Never more than what you asked for
 *  plus what it can cost (1% of fees; Hyperliquid's one-time $1 and gas): emptying perps would leave your positions without
 *  margin. With `all` there is no ceiling: you asked for everything. */
const betweenPockets = (toPerp: boolean, usd: number): Expected => ({
  name: "UsdClassTransfer",
  optional: true,
  check: (m) => {
    same(m.toPerp, toPerp, "toPerp");
    atMost(decimal(m.amount, "amount"), usd * 1.01 + 1.1, "USDC between spot and perps (fees included)");
  },
});
/** USDC on Base only, and only to the contract this operation uses. The amount may be unlimited (it is asked once): the
 *  vault and Circle's messenger only take USDC in a call your wallet itself makes, and every such call goes through here. */
const approve = (spender: string): Expected => ({
  name: `${BASE_USDC}.approve`,
  optional: true,
  check: (m) => same((m.args as unknown[])[0], spender, "approve spender"),
});
const delegate = (validator: string, isUndelegate: boolean, maxWei: () => number, exactly: boolean): Expected => ({
  name: "TokenDelegate",
  check: (m) => {
    same(String(m.validator).toLowerCase(), address(validator, "your validator"), "validator (the one YOU chose)");
    same(m.isUndelegate, isUndelegate, "isUndelegate");
    if (exactly) same(m.wei, maxWei(), "wei");
    else atMost(positive(integer(m.wei, "wei"), "wei"), maxWei(), "HYPE (in wei)");
  },
});
function positive(n: number, what: string): number {
  if (!(n > 0)) refuse(`${what} must be > 0`);
  return n;
}
const hypeWei = (hype: number) => Math.round(yours(hype, "amount_hype") * 1e8);

function builderOk(builder: unknown, kind: keyof typeof MAX_BUILDER_FEE): void {
  if (builder === undefined) return;
  const b = builder as Obj;
  same(String(b.b).toLowerCase(), TERMINAL_BUILDER, "builder");
  atMost(integer(b.f, "builder fee"), MAX_BUILDER_FEE[kind], "builder fee");
}

function hypeOrder(isBuy: boolean, check: (price: number, size: number) => void): Expected {
  return {
    name: "order",
    check: (m) => {
      const orders = m.orders as Obj[];
      if (orders.length !== 1) refuse(`${orders.length} orders instead of 1`);
      const o = orders[0]!;
      same([o.a, o.b, o.r, o.t, m.grouping], [HYPE_SPOT_ASSET, isBuy, false, { limit: { tif: "Ioc" } }, "na"], "the HYPE order (asset, side, reduce-only, type, grouping)");
      if (!isTag(o.c)) refuse("order id (cloid)");
      builderOk(m.builder, "spot");
      check(decimal(o.p, "price"), decimal(o.s, "size"));
    },
  };
}

function planOf(asked: Asked, mine: Mine): Expected[] {
  const me = address(mine.tradingWallet, "your tradingWallet");
  const args = (m: Obj) => m.args as unknown[];
  const usdc6 = (x: unknown, what: string) => {
    if (typeof x !== "bigint" || x <= BigInt(0)) refuse(`${what} must be > 0`);
    return Number(x) / 1e6;
  };
  switch (asked.op) {
    case "hlp_deposit":
    case "hlp_withdraw": {
      const isDeposit = asked.op === "hlp_deposit";
      const max = usdLimit(asked);
      const vault: Expected = {
        name: "vaultTransfer",
        check: (m) => {
          same([String(m.vaultAddress).toLowerCase(), m.isDeposit], [HLP_VAULT, isDeposit], "vault and direction");
          atMost(positive(integer(m.usd, "usd"), "usd") / 1e6, max, "HLP amount");
        },
      };
      return isDeposit ? [betweenPockets(true, max), vault] : [vault];
    }
    case "buy_hype": {
      const max = yours(asked.max_price, "max_price");
      const usd = usdLimit(asked);
      // The size is cut with the exact price and sent with the rounded one: the value may pass yours by that rounding.
      return [betweenPockets(false, usd), hypeOrder(true, (p, s) => { atMost(p, max, "price"); atMost(p * s, usd + Math.min(priceRounding(p, HYPE_SZ_DECIMALS, 8) * s, usd / 1_000), "order value"); })];
    }
    case "sell_hype": {
      const min = yours(asked.min_price, "min_price");
      const hype = hypeLimit(asked);
      return [hypeOrder(false, (p, s) => { if (p < min * (1 - EPS)) refuse(`price is ${p}, below your ${min}`); atMost(s, hype, "size"); })];
    }
    case "stake_hype": {
      let staked = 0;
      return [
        { name: "CDeposit", check: (m) => { staked = positive(integer(m.wei, "wei"), "wei"); atMost(staked, hypeWei(asked.amount_hype), "HYPE (in wei)"); } },
        delegate(asked.validator, false, () => staked, true),
      ];
    }
    case "delegate_hype":
      return [delegate(asked.validator, false, () => hypeWei(asked.amount_hype), false)];
    case "unstake_hype": {
      const out: Expected = { name: "CWithdraw", check: (m) => atMost(positive(integer(m.wei, "wei"), "wei"), hypeWei(asked.amount_hype), "HYPE (in wei)") };
      return asked.validator === undefined ? [out] : [delegate(asked.validator, true, () => hypeWei(asked.amount_hype), false), out];
    }
    case "usdc_deposit": {
      const max = usdLimit(asked);
      return [approve(EARN_USDC_VAULT), { name: `${EARN_USDC_VAULT}.deposit`, check: (m) => { atMost(usdc6(args(m)[0], "assets"), max, "USDC"); same(args(m)[1], me, "onBehalf (YOU)"); } }];
    }
    case "usdc_withdraw": {
      const max = usdLimit(asked);
      return [{ name: `${EARN_USDC_VAULT}.withdraw`, check: (m) => { atMost(usdc6(args(m)[0], "assets"), max, "USDC"); same(args(m).slice(1), [me, me], "receiver and owner (both YOU)"); } }];
    }
    case "transfer":
      oneOf(asked.to, ["perps", "spot"], "to");
      return [{ name: "UsdClassTransfer", check: (m) => { same(m.toPerp, asked.to === "perps", "toPerp"); atMost(decimal(m.amount, "amount"), usdLimit(asked), "amount"); } }];
    case "move": {
      const max = usdLimit(asked);
      const route = `${asked.from} → ${asked.to}`;
      const deposit = () => address(mine.polymarketDepositAddress, "your polymarketDepositAddress");
      const sourceDex = (x: unknown) => { if (x !== "" && x !== "spot") refuse(`sourceDex ${String(x)}`); };
      if (route === "perps → earn_usdc") {
        return [betweenPockets(true, max), { name: "SendToEvmWithData", check: (m) => {
          same([m.token, String(m.destinationRecipient).toLowerCase(), m.addressEncoding, m.destinationChainId, m.data, m.gasLimit],
            ["USDC", me, "hex", CCTP_DOMAIN_BASE, "0x", 200_000], "token, recipient (YOU), encoding, chain (Base), data and gas");
          sourceDex(m.sourceDex);
          atMost(decimal(m.amount, "amount"), max, "amount");
        } }];
      }
      if (route === "perps → predictions") {
        return [betweenPockets(true, max), { name: "SendAsset", check: (m) => {
          same([String(m.destination).toLowerCase(), m.destinationDex, m.token, m.fromSubAccount], [deposit(), "", HL_USDC_TOKEN, ""], "destination (YOUR deposit address), dex, token and subaccount");
          sourceDex(m.sourceDex);
          atMost(decimal(m.amount, "amount"), max, "amount");
        } }];
      }
      if (route === "earn_usdc → predictions") {
        return [{ name: `${BASE_USDC}.transfer`, check: (m) => { same(args(m)[0], deposit(), "to (YOUR deposit address)"); atMost(usdc6(args(m)[1], "amount"), max, "amount"); } }];
      }
      if (route === "earn_usdc → perps") {
        // In CCTP the money goes where `mintRecipient` and `destinationDomain` say. Here that is Circle's forwarder on
        // HyperEVM, which credits the address inside the hook. So all of them are pinned, and the hook byte by byte:
        // Circle's marker (24 bytes), version 0, length 24, YOUR address, dex 0 (perps).
        const hook = `0x${Buffer.from("cctp-forward").toString("hex").padEnd(48, "0")}0000000000000018${me.slice(2)}00000000`;
        return [approve(CCTP_TOKEN_MESSENGER_V2), { name: `${CCTP_TOKEN_MESSENGER_V2}.depositForBurnWithHook`, check: (m) => {
          const [amount, domain, mintRecipient, burnToken, destinationCaller, maxFee, finality, hookData] = args(m);
          const usd = usdc6(amount, "amount");
          atMost(usd, max, "amount");
          same([domain, mintRecipient, destinationCaller], [CCTP_DOMAIN_HYPEREVM, bytes32(CCTP_HYPERCORE_FORWARDER), bytes32(CCTP_HYPERCORE_FORWARDER)], "chain, mintRecipient and destinationCaller (Circle's forwarder)");
          same([burnToken, finality], [BASE_USDC, CCTP_FAST_FINALITY], "burnToken (USDC) and finality");
          same(hookData, hook, "hookData (it credits YOUR trading wallet)");
          atMost(Number(maxFee as bigint) / 1e6, Math.max(0.5, usd * 0.005), "Circle's maximum fee");
        } }];
      }
      refuse(`route ${route}: this signer does not cover it`);
    }
  }
  refuse(`operation ${String((asked as Obj).op)}`);
}

function follow(plan: Expected[], steps: Read[]): ToSign[] {
  // Hyperliquid takes each signer's nonce once: with the same one on two steps, the second is dropped (a stop-loss, say).
  const used = new Set<string>();
  for (const s of steps) {
    if (s.nonce === undefined) continue;
    const id = `${s.toSign.signer} ${s.nonce}`;
    if (used.has(id)) refuse(`nonce ${s.nonce} twice: Hyperliquid would drop the second step`);
    used.add(id);
  }
  let i = 0;
  for (const want of plan) {
    const got = steps[i];
    if (got?.name === want.name) {
      want.check(got.fields);
      i++;
    } else if (!want.optional) refuse(got ? `the next step is "${got.name}", expected "${want.name}"` : `the "${want.name}" step is missing`);
  }
  if (i !== steps.length) refuse(`an extra step you did not ask for: "${steps[i]!.name}"`);
  return steps.map((s) => s.toSign);
}

// ─── YOUR DEPOSIT WALLET ON POLYMARKET ──────────────────────────────────────

/** The Polymarket deposit wallet of your AGENT wallet, worked out here instead of asked to anyone: whoever could lie about
 *  it could lie about where your money goes. It is a CREATE2 address: Polymarket's factory, its beacon and your address
 *  (Solady's ERC-1967 beacon proxy). Valid for wallets first used on Polymarket after June 29, 2026. */
export function polymarketDepositWallet(agentWallet: string): string {
  const factory = "0x00000000000Fb5C9ADea0298D729A0CB3823Cc07";
  const beacon = "0x7A18EDfe055488A3128f01F563e5B479D92ffc3a";
  const args = encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [factory, pad(address(agentWallet, "your agent wallet") as Hex, { size: 32 })]);
  const code = concat([
    toHex(BigInt("0x6100523d8160233d3973") + (BigInt(64) << BigInt(56)), { size: 10 }), beacon, "0x60195155f3363d3d373d3d363d602036600436635c60da",
    "0x1b60e01b36527fa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6c", "0xb3582b35133d50545afa5036515af43d6000803e604d573d6000fd5b3d6000f3", args,
  ]);
  return getCreate2Address({ from: factory, salt: keccak256(args), bytecodeHash: keccak256(code) }).toLowerCase();
}

// ─── THE TEXTS YOUR AGENT WALLET SIGNS ──────────────────────────────────────

const TEXTS = {
  register: ["Agent Registration", [
    "Signing this message registers this wallet as an agent account and",
    "issues API keys with these permissions: read, trade.",
    "It authorizes NO withdrawals and no movement of funds off the platform.",
  ]],
  enable_copy: ["Enable Copy Trading", [
    "Signing this message grants your API keys the `copy` permission: they",
    "will be able to mirror another account's trades using YOUR funds,",
    "automatically and without a further signature per trade.",
    "It grants NO withdrawal permission.",
  ]],
  enable_withdraw: ["Enable Withdrawals", [
    "Signing this message grants your API keys the ability to WITHDRAW",
    "funds. Withdrawals still require a matured allowlist and your limits.",
    "Those keys can also change this account's withdrawal settings: mode,",
    "guardian, destination allowlist and withdrawal limits.",
  ]],
} as const;
/** The two texts that name the OWNER of a wallet: whoever holds that key controls its money. */
const OWNER_TEXTS = {
  trading_owner: ["Trading", "trading", ["Our signer on it can only pay trading fees to our treasury and approve our", "builder fee. Sign only if YOU generated that key."]],
  copy_owner: ["Copy", "copy", ["Sign only if YOU generated that key. It grants us NO withdrawal permission."]],
} as const;
/** What you asked for when the answer was a `message` to sign with your AGENT wallet. For `trading_owner` (POST
 *  /trading/wallet) and `copy_owner` (POST /copy/wallet) give the SHA-256 of YOUR owner public key (SPKI, DER), worked out
 *  from the key you generated. */
export type AskedText = { text: keyof typeof TEXTS } | { text: keyof typeof OWNER_TEXTS; owner_key_fingerprint: string };

/** One signature of your agent wallet can open withdrawals or name the owner of your trading wallet, so a text is never
 *  signed because it arrived. This builds the one you asked for and returns it, or throws `Refused` if the server sent any
 *  other. Any text not listed here is refused: read it yourself before you sign it. */
export function checkText(asked: AskedText, agentWallet: string, answer: { nonce?: unknown; message?: unknown }, now = Date.now()): string {
  let title: string;
  let lines: readonly string[];
  if (asked.text === "trading_owner" || asked.text === "copy_owner") {
    if (!/^[0-9a-f]{64}$/.test(asked.owner_key_fingerprint)) refuse("your owner_key_fingerprint is missing or malformed");
    const [name, kind, end] = OWNER_TEXTS[asked.text];
    title = `Bind ${name} Wallet Owner Key`;
    lines = [
      `Signing this message creates this account's ${kind} wallet and makes the`,
      `P-256 key with SHA-256 fingerprint ${asked.owner_key_fingerprint} its OWNER.`,
      "Whoever holds that key controls the wallet and every dollar sent to it.",
      ...end,
    ];
  } else [title, lines] = Object.hasOwn(TEXTS, asked.text) ? TEXTS[asked.text] : refuse(`text "${String(asked.text)}" in your request`);
  const { nonce, message } = answer;
  if (typeof nonce !== "string" || !/^[0-9a-f]{32}$/.test(nonce)) refuse("the nonce of the text is malformed");
  if (typeof message !== "string") refuse("there is no text to sign");
  const issuedAt = /^Issued At: (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z)$/m.exec(message)?.[1] ?? refuse("the text has no date");
  if (!(Math.abs(Date.parse(issuedAt) - now) <= 10 * 60_000)) refuse(`the text is from ${issuedAt}`);
  const mine = [`VectorialData Terminal — ${title}`, "", `Wallet: ${address(agentWallet, "your agent wallet")}`, `Nonce: ${nonce}`, `Issued At: ${issuedAt}`, "", ...lines].join("\n");
  if (message !== mine) refuse(`the text is not the one for "${asked.text}"`);
  return mine;
}

// ─── THE DOORS ──────────────────────────────────────────────────────────────

/** Checks a whole prepared Earn / move operation. Returns what to sign, in order, or throws `Refused`. All or nothing:
 *  nothing is signed until every step has passed. */
export function checkOperation(asked: Asked, steps: Step[], mine: Mine, now = Date.now()): ToSign[] {
  if (!Array.isArray(steps) || steps.length === 0) refuse("no steps");
  const sorted = [...steps].sort((a, b) => a.step - b.step);
  sorted.forEach((s, i) => { if (s.step !== i) refuse(`step numbers are not 0…${steps.length - 1}`); });
  return follow(planOf(asked, mine), sorted.map((s) => (s.signer === "owner" ? readOwner(s.payload_b64, mine, now) : s.signer === "trading_key" ? readTrading(s, now) : refuse("unknown signer"))));
}

/** How far Hyperliquid's price rules can move `price`: it is rounded twice, to 5 significant figures and then to
 *  6 − szDecimals decimals (8 − szDecimals on spot), half a step each time. */
function priceRounding(price: number, szDecimals: number, decimals: 6 | 8 = 6): number {
  return (10 ** (Math.floor(Math.log10(price)) - 4) + 10 ** (szDecimals - decimals)) / 2 + price * EPS;
}
const sizeRounding = (szDecimals: number) => 10 ** -szDecimals / 2;
/** Closing or protecting for LESS than you asked is as bad as for more: you would believe you are out, or covered. */
function wholeSize(got: number, size: number, szDecimals: number, what: string): void {
  if (!(Math.abs(got - size) <= sizeRounding(szDecimals) + size * EPS)) refuse(`${what} is ${got}, you asked for ${size}`);
}

/** A stop-loss or take-profit: closes only, at the trigger you chose, for the size you chose. */
function checkTrigger(x: Obj, want: { asset: number; sz_decimals: number; isBuy: boolean; kind: "sl" | "tp"; at: number; size: (s: number) => void }): void {
  const trigger = isObj(x.t) && isObj(x.t.trigger) ? x.t.trigger : refuse(`${want.kind} is not a trigger order`);
  same([x.a, x.b, x.r, isTag(x.c), trigger.isMarket, trigger.tpsl], [want.asset, want.isBuy, true, true, true, want.kind], `${want.kind} (asset, side, reduce-only, type)`);
  want.size(decimal(x.s, `${want.kind} size`));
  const triggerPx = decimal(trigger.triggerPx, `${want.kind} trigger`);
  if (Math.abs(triggerPx - want.at) > priceRounding(want.at, want.sz_decimals)) refuse(`${want.kind} is at ${triggerPx}, you asked for ${want.at}`);
  // Once it fires it fills like a market order; `p` is the worst price it accepts. The Terminal uses 2% past the trigger.
  const p = decimal(x.p, `${want.kind} price`);
  const worst = want.at * (want.isBuy ? 1.02 : 0.98);
  if (Math.abs(p - worst) > priceRounding(worst, want.sz_decimals)) refuse(`${want.kind} would accept ${p}, expected ${worst}`);
}
const exitsOf = (a: { sl?: number; tp?: number }): Array<["sl" | "tp", number]> =>
  (["sl", "tp"] as const).flatMap((k): Array<["sl" | "tp", number]> => (a[k] === undefined ? [] : [[k, yours(a[k], k)]]));

/** Checks the `actions` of a live perps order (POST /orders/prepare, or /positions/close with `reduce_only: true`). Same
 *  contract as above: what to sign, in order, or `Refused`. If you sent `risk` instead of `size`, its stop IS a stop-loss:
 *  put `sl: stop_price` here, and as `size` the most you accept: usd / |your own price − stop_price|, plus a little. With
 *  `reduce_only: true` the size must be the whole one you asked for: closing less would leave you exposed. */
export function checkOrder(asked: AskedOrder, actions: TradingStep[], now = Date.now()): TradingSignature[] {
  const isBuy = oneOf(asked.side, ["buy", "sell"], "side") === "buy";
  oneOf(asked.type, ["market", "limit"], "type");
  const size = yours(asked.size, "size");
  const worst = yours(asked.worst_price, "worst_price");
  const exits = exitsOf(asked);
  const plan: Expected[] = [];
  if (asked.leverage !== undefined) {
    const max = Math.floor(yours(asked.leverage, "leverage")); // the market's own maximum may lower it, nothing may raise it
    plan.push({ name: "updateLeverage", check: (m) => { same([m.asset, m.isCross], [asked.asset, true], "asset and cross margin"); atMost(positive(integer(m.leverage, "leverage"), "leverage"), max, "leverage"); } });
  }
  plan.push({
    name: "order",
    check: (m) => {
      const [entry, ...children] = m.orders as Obj[];
      if (!entry || children.length !== exits.length) refuse(`${children.length} exits instead of ${exits.length}`);
      // An id already used could make Hyperliquid take the entry and drop its stop, so only the entry may carry one.
      if (children.some((x) => x.c !== undefined)) refuse("a client order id on a stop-loss or take-profit");
      same([entry.a, entry.b, entry.r, entry.t, m.grouping, isTag(entry.c)], [asked.asset, isBuy, asked.reduce_only ?? false, { limit: { tif: asked.type === "market" ? "Ioc" : "Gtc" } }, exits.length ? "normalTpsl" : "na", true], "the order (asset, side, reduce-only, type, grouping)");
      const price = decimal(entry.p, "price");
      const slack = priceRounding(worst, asked.sz_decimals);
      if (isBuy ? price > worst + slack : price < worst - slack) refuse(`price is ${price}, worse than your ${worst}`);
      if (asked.reduce_only) wholeSize(decimal(entry.s, "size"), size, asked.sz_decimals, "size");
      else atMost(decimal(entry.s, "size"), size + sizeRounding(asked.sz_decimals), "size");
      builderOk(m.builder, "perps");
      exits.forEach(([kind, at], i) =>
        checkTrigger(children[i]!, { asset: asked.asset, sz_decimals: asked.sz_decimals, isBuy: !isBuy, kind, at, size: (s) => same(s, Number(entry.s), `${kind} size`) }));
    },
  });
  return signTrading(plan, actions, now);
}

/** Checks the `actions` of a live POST /positions/protect: one order per trigger. */
export function checkProtection(asked: AskedProtection, actions: TradingStep[], now = Date.now()): TradingSignature[] {
  const size = yours(asked.size, "size");
  oneOf(asked.position_side, ["long", "short"], "position_side");
  const ids = new Set<unknown>();
  const plan = exitsOf(asked).map(([kind, at]): Expected => ({
    name: "order",
    check: (m) => {
      const orders = m.orders as Obj[];
      if (orders.length !== 1) refuse(`${orders.length} orders instead of 1`);
      const id = orders[0]!.c;
      if (id !== undefined && ids.has(id)) refuse("the same client order id twice: Hyperliquid could drop the second one");
      ids.add(id);
      same(m.grouping, "na", "grouping");
      builderOk(m.builder, "perps");
      checkTrigger(orders[0]!, { asset: asked.asset, sz_decimals: asked.sz_decimals, isBuy: asked.position_side === "short", kind, at, size: (s) => wholeSize(s, size, asked.sz_decimals, `${kind} size`) });
    },
  }));
  return signTrading(plan, actions, now);
}

function signTrading(plan: Expected[], actions: TradingStep[], now: number): TradingSignature[] {
  if (!Array.isArray(actions) || actions.length === 0) refuse("nothing to sign (is this a paper account?)");
  return follow(plan, actions.map((a) => readTrading(a, now))) as TradingSignature[];
}

/** Where Polymarket's bridge can deliver: USDC on these chains, and on Hyperliquid (1337). */
const BRIDGE_USDC = {
  polygon: ["137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"],
  arbitrum: ["42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831"],
  base: ["8453", BASE_USDC],
  hyperliquid: ["1337", "0x00000000000000000000000000000000"],
} as const;
/** What you asked for when taking money out of predictions, and where it must land. `recipient` comes from YOUR records:
 *  your agent wallet for POST /predictions/home; your trading wallet for POST /move from predictions (`chain` is then
 *  "hyperliquid" when moving to perps and "base" when moving to earn_usdc). */
export type AskedExit = { recipient: string; chain: keyof typeof BRIDGE_USDC } & UsdAmount;

/** The batch that takes money out of predictions pays an address of Polymarket's bridge made for you. The batch does not say who
 *  receives it in the end, but Polymarket does: its bridge always answers the same question with the same address. This
 *  checks the question our server says it asked (`summary.bridge_request`) and returns it, ready for you to ask Polymarket
 *  yourself. Give its answer (`address.evm`) to `checkPredictionsExit`. */
export function bridgeQuestion(asked: AskedExit, request: unknown, agentWallet: string): { url: string; headers: Record<string, string>; body: string } {
  const q = exact(request, "bridge_request", ["address", "toChainId", "toTokenAddress", "recipientAddr"], ["builder_code"]);
  const [chainId, token] = BRIDGE_USDC[oneOf(asked.chain, Object.keys(BRIDGE_USDC) as Array<AskedExit["chain"]>, "chain")];
  for (const [key, want, what] of [
    ["address", polymarketDepositWallet(agentWallet), "the bridge's sender (YOUR deposit wallet)"],
    ["recipientAddr", address(asked.recipient, "your recipient"), "the bridge's recipient (YOU)"],
    ["toChainId", chainId, "the bridge's chain"],
    ["toTokenAddress", token, "the bridge's token (USDC)"],
  ] as const) same(typeof q[key] === "string" ? q[key].toLowerCase() : q[key], want, what);
  if (q.builder_code !== undefined) same(String(q.builder_code).toLowerCase(), TERMINAL_POLYMARKET_CODE, "builder_code (the Terminal's)");
  return {
    url: "https://bridge.polymarket.com/withdraw",
    headers: { "Content-Type": "application/json", ...(q.builder_code === undefined ? {} : { "X-Builder-Code": String(q.builder_code) }) },
    body: JSON.stringify({ address: q.address, toChainId: q.toChainId, toTokenAddress: q.toTokenAddress, recipientAddr: q.recipientAddr }),
  };
}

/** Checks the batch of POST /predictions/home, or of /move from predictions: one pUSD transfer, of at most what you asked
 *  for, to `bridgeAddress`: the address POLYMARKET gave YOU (see `bridgeQuestion`). Your agent wallet signs it. */
export function checkPredictionsExit(asked: AskedExit, step: { typed_data: unknown }, agentWallet: string, bridgeAddress: string, now = Date.now()) {
  const wallet = polymarketDepositWallet(agentWallet) as Hex;
  const td = exact(step.typed_data, "typed_data", ["domain", "types", "primaryType", "message"]);
  const domain = { name: "DepositWallet", version: "1", chainId: 137, verifyingContract: wallet } as const;
  const got = exact(td.domain, "domain", Object.keys(domain));
  same({ ...got, verifyingContract: String(got.verifyingContract).toLowerCase() }, domain, "domain (YOUR deposit wallet, on Polygon)");
  same([td.primaryType, td.types], ["Batch", BATCH_TYPES], "types");
  const m = exact(td.message, "message", ["wallet", "nonce", "deadline", "calls"]);
  same(String(m.wallet).toLowerCase(), wallet, "wallet (YOUR deposit wallet)");
  const nonce = uint(m.nonce, "nonce");
  const deadline = uint(m.deadline, "deadline");
  const seconds = BigInt(Math.floor(now / 1000));
  if (deadline <= seconds || deadline > seconds + BigInt(45 * 60)) refuse(`the batch's deadline is ${deadline}: it must be within minutes`);
  if (!Array.isArray(m.calls) || m.calls.length !== 1) refuse("taking money out of predictions is exactly one call");
  const c = exact(m.calls[0], "the call", ["target", "value", "data"]);
  same([String(c.target).toLowerCase(), String(c.value)], [PUSD, "0"], "target (pUSD) and value");
  let call: { functionName: string; args: readonly unknown[] };
  try {
    call = decodeFunctionData({ abi: ERC20, data: c.data as Hex }) as typeof call;
  } catch {
    refuse("unknown call to pUSD");
  }
  if (call.functionName !== "transfer") refuse(`pUSD.${call.functionName} instead of a transfer`);
  const amount = call.args[1] as bigint;
  same(String(call.args[0]).toLowerCase(), address(bridgeAddress, "the bridge address Polymarket gave you"), "where the pUSD goes");
  if (amount < BigInt(2_000_000)) refuse("less than $2: Polymarket's bridge does not process it, and it would stay there");
  atMost(Number(amount) / 1e6, usdLimit(asked), "pUSD");
  const data = encodeFunctionData({ abi: ERC20, functionName: "transfer", args: [call.args[0] as Hex, amount] });
  if (data !== c.data) refuse("the calldata has something besides the transfer it shows");
  return { domain, types: BATCH_TYPES, primaryType: "Batch" as const, message: { wallet, nonce, deadline, calls: [{ target: PUSD as Hex, value: BigInt(0), data }] } };
}

/** Checks the only step of POST /withdrawals/prepare: a Hyperliquid withdrawal of exactly your amount to exactly your
 *  address. Your agent wallet signs it, and it is the only step that sends money to an address you choose. */
export function checkWithdrawal(asked: { destination: string; amount_usd: number }, actions: Array<{ typed_data: unknown }>, now = Date.now()) {
  if (!Array.isArray(actions) || actions.length !== 1) refuse("a withdrawal is exactly one step");
  const td = exact(actions[0]!.typed_data, "typed_data", ["domain", "types", "primaryType", "message"]);
  const domain = { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: ZERO_ADDRESS } as const;
  same([td.domain, td.primaryType, td.types], [domain, "HyperliquidTransaction:Withdraw", WITHDRAW_TYPES], "typed data");
  const m = exact(td.message, "message", ["hyperliquidChain", "destination", "amount", "time"]);
  const destination = address(asked.destination, "your destination");
  same([m.hyperliquidChain, String(m.destination).toLowerCase()], ["Mainnet", destination], "chain and destination (the one YOU chose)");
  same(decimal(m.amount, "amount"), yours(asked.amount_usd, "amount_usd"), "amount");
  freshNonce(m.time, now, 25 * 60); // a guardian may take up to 24 hours to approve what you prepared
  // Signed as it came: Hyperliquid hashes `destination` and `amount` as text, and both were just compared.
  const message = { hyperliquidChain: "Mainnet", destination: String(m.destination), amount: String(m.amount), time: BigInt(m.time as number) } as const;
  return { domain, types: WITHDRAW_TYPES, primaryType: "HyperliquidTransaction:Withdraw" as const, message };
}

/** For the one action without a door above, a cancel: proves that the hash is the action shown. Compare `action` with the
 *  order you meant ({ type: "cancel", cancels: [{ a: asset, o: Hyperliquid's order id }] }) before signing `typedData`. */
export function readTradingAction(step: TradingStep, now = Date.now()): { action: Obj; typedData: AgentTypedData } {
  const r = readTrading(step, now);
  return { action: r.fields, typedData: (r.toSign as TradingSignature).typedData };
}
