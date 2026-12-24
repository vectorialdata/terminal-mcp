// The checks behind examples 01 to 05: what to verify BEFORE your keys sign anything our server prepared.
//
// THE RULE: assume the server, the network or the prompt is compromised. So nothing here trusts the answer:
//
//   1. You say what you ASKED for (`Asked`). Every step must be one that request needs, in order. Anything else is refused,
//      even if it is harmless on its own.
//   2. Every field that decides where your money goes, or how much, is pinned: to your request, to your own records
//      (`Mine`) or to a public constant below. An unknown field, an extra byte or a missing step is a refusal.
//   3. Opaque Hyperliquid hashes are recomputed here from the readable action (`l1_action` + `nonce` + `expires_after`). If
//      they do not match, the readable action is missing or it does not expire within minutes, it is a refusal.
//   4. You sign what THIS file rebuilt, never the object that arrived.
//
// Prices are not on that list because no constant can pin them: bring your own limit from your own source (example 04
// reads Hyperliquid directly). A bad price in a thin market pays whoever is on the other side.
//
// Pure functions, no network. `npm test` runs the attacks this file exists to stop.
import { createHash } from "node:crypto";
import { concat, decodeFunctionData, encodeAbiParameters, encodeFunctionData, getCreate2Address, keccak256, pad, parseAbi, toHex, type Hex } from "viem";

/** Compare it with the one in github.com/vectorialdata/terminal-mcp: if yours is older, replace the file. */
export const VERIFY_VERSION = "2026-12-23.5";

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

/** With `all: true` nothing in the answer says how much "all" is, so you do: the least you accept, from your own balance (a
 *  little under it: the Terminal leaves cents aside for gas and pending fees). Without it, one cent would pass as "all".
 *  `at_least_*` and `mid_price` are for this file: leave them out of the request you send. */
type UsdAmount = { amount_usd: number } | { all: true; at_least_usd: number };
type HypeAmount = { amount_hype: number } | { all: true; at_least_hype: number };

/** What you asked the API to do. The request you send and the checks both come from this one object. */
export type Asked =
  | { op: "hlp_deposit"; amount_usd: number }
  | ({ op: "hlp_withdraw" } & UsdAmount)
  | { op: "buy_hype"; amount_usd: number; max_price: number; mid_price: number }
  | ({ op: "sell_hype"; min_price: number; mid_price: number } & HypeAmount)
  | { op: "stake_hype"; amount_hype: number; validator: string }
  | { op: "delegate_hype"; amount_hype: number; validator: string }
  | { op: "unstake_hype"; amount_hype: number; validator?: string }
  | ({ op: "usdc_deposit" } & UsdAmount)
  | ({ op: "usdc_withdraw" } & UsdAmount)
  | { op: "transfer"; amount_usd: number; to: "perps" | "spot" }
  | ({ op: "move"; from: "perps"; to: "earn_usdc" | "predictions" } & UsdAmount)
  | ({ op: "move"; from: "earn_usdc"; to: "perps" | "predictions" } & UsdAmount);

/** A perps order you asked for with an explicit size. `worst_price` is YOUR limit, from your own price source; in a limit
 *  order, its price. */
export type AskedOrder = {
  /** Hyperliquid's asset index: the position of the coin in `meta.universe`, read by you from Hyperliquid. */
  asset: number;
  /** Its `szDecimals`, from the same place: how Hyperliquid rounds this market's sizes and prices. */
  sz_decimals: number;
  side: "buy" | "sell";
  type: "market" | "limit";
  /** The size you asked for. If it has more decimals than the market, do not round it: what arrives must be the nearest size
   *  this market trades. In a close of a part (`size_pct`), your position × size_pct / 100. */
  size: number;
  /** Required if you sent `risk` instead of `size`, because then the Terminal works the size out: the least you accept, and
   *  `size` is the most. */
  at_least_size?: number;
  worst_price: number;
  /** Required for a market order: the price now, read by you from Hyperliquid. One priced on the wrong side of the market
   *  never fills, and you would believe you are in, or out. */
  mid_price?: number;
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

type TradingStep = { typed_data: unknown; l1_action?: unknown; nonce?: unknown; expires_after?: unknown };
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
// Check them yourself at the source: Circle's, Hyperliquid's, Morpho's and Polymarket's docs. Ours are listed in docs §3.

const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
/** Polymarket's dollar on Polygon: what your deposit wallet holds. */
const PUSD = "0xc011a7e12a19f7b1f670d46f03b03f3342e82dfb";
/** Polymarket's contracts on Polygon, the ones its own SDK (@polymarket/client) asks you to approve: its two exchanges, the one
 *  for its new markets (and combos), its adapters, its router, the one that collects winners by itself, and the two that hold your positions. */
const PREDICTION_EXCHANGES: readonly string[] = ["0xe111180000d2663c0091e4f400237545b87b996b", "0xe2222d279d744050d28e00520010520000310f59"];
const EXCHANGE_V3 = "0xe3333700ca9d93003f00f0f71f8515005f6c00aa";
const NEG_RISK_ADAPTER = "0xd91e80cf2e7be2e162c6513ced06f1dd0da35296";
const REDEEM_ADAPTERS = ["0xada100db00ca00073811820692005400218fce1f", "0xada2005600dec949baf300f4c6120000bdb6eaab"] as const;
const POLYMARKET_ROUTER = "0x12121212006e4cd160d18e3f00711da5c3372600";
const AUTO_REDEEM = "0xa1200000d0002264c9a1698e001292d00e1b00af";
const CONDITIONAL_TOKENS = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";
const POSITION_MANAGER = "0x006f54f7f9a22e0000cc2ab60031000000ae9fef";
const PUSD_SPENDERS: readonly string[] = [...PREDICTION_EXCHANGES, EXCHANGE_V3, NEG_RISK_ADAPTER, ...REDEEM_ADAPTERS, POLYMARKET_ROUTER];
const CTF_OPERATORS: readonly string[] = [...PREDICTION_EXCHANGES, NEG_RISK_ADAPTER, ...REDEEM_ADAPTERS, AUTO_REDEEM];
const POSITION_OPERATORS: readonly string[] = [POLYMARKET_ROUTER, EXCHANGE_V3, AUTO_REDEEM];
const EARN_USDC_VAULT = "0x24ef51c6fa5892454482ec2ed2922f928c0560c3";
const CCTP_TOKEN_MESSENGER_V2 = "0x28b5a0e9c621a5badaa536219b3a228c8168cf5d";
/** Circle's forwarder on HyperEVM: it mints and credits the address written in the hook on Hyperliquid. */
const CCTP_HYPERCORE_FORWARDER = "0xb21d281dedb17ae5b501f6aa8256fe38c4e45757";
const CCTP_DOMAIN_HYPEREVM = 19;
const CCTP_DOMAIN_BASE = 6;
const CCTP_FAST_FINALITY = 1000;
/** The most Circle may keep from Base to Hyperliquid, in USDC. In December 2026 it asks $0.25 to deliver, which moves with
 *  HyperEVM's gas, plus 0.013% of the amount. Read it yourself:
 *  iris-api.circle.com/v2/burn/USDC/fees/6/19?forward=true&hyperCoreDeposit=true (`forwardFee.high`, in millionths, and
 *  `minimumFee`, in basis points). Over this, wait for the gas to come down. */
const CIRCLE_FEE = { delivery: 0.5, rate: 0.0002 } as const;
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
  // The next two only pass through their own doors, checkTradingKey and checkTradingHome. No operation accepts them.
  ApproveAgent: [f("hyperliquidChain", "string"), f("agentAddress", "address"), f("agentName", "string"), f("nonce", "uint64")],
  UsdSend: [f("hyperliquidChain", "string"), f("destination", "string"), f("amount", "string"), f("time", "uint64")],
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
const OPERATOR = parseAbi(["function setApprovalForAll(address operator, bool approved)"]);
const REDEEM = parseAbi(["function redeemPositions(address collateralToken, bytes32 parentCollectionId, bytes32 conditionId, uint256[] indexSets)"]);
const REDEEM_V3 = parseAbi(["function redeem(bytes31 conditionId, uint256 outcomeIndex, uint256 amount)"]);
const BATCH_TYPES = {
  Call: [f("target", "address"), f("value", "uint256"), f("data", "bytes")],
  Batch: [f("wallet", "address"), f("nonce", "uint256"), f("deadline", "uint256"), f("calls", "Call[]")],
};
const CLOB_AUTH_TYPES = { ClobAuth: [f("address", "address"), f("timestamp", "string"), f("nonce", "uint256"), f("message", "string")] };
const PREDICTION_TYPES = {
  Order: [
    f("salt", "uint256"), f("maker", "address"), f("signer", "address"), f("tokenId", "uint256"), f("makerAmount", "uint256"), f("takerAmount", "uint256"),
    f("side", "uint8"), f("signatureType", "uint8"), f("timestamp", "uint256"), f("metadata", "bytes32"), f("builder", "bytes32"),
  ],
  TypedDataSign: [f("contents", "Order"), f("name", "string"), f("version", "string"), f("chainId", "uint256"), f("verifyingContract", "address"), f("salt", "bytes32")],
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
/** A positive decimal string ("12.5"), as Hyperliquid writes amounts. No signs, no exponents, no zeros in front. */
function decimal(x: unknown, what: string): number {
  if (typeof x !== "string" || !/^(0|[1-9]\d{0,14})(\.\d{1,18})?$/.test(x) || !(Number(x) > 0)) refuse(`${what} is not a positive amount: ${String(x)}`);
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
/** What you accept. Less than you asked for is as bad as more: you would believe your money is out, or in, when it is not. */
type Range = { min: number; max: number };
/** The Terminal cuts dollars to the cent and HYPE sales to the lot: that is the only "less" that passes. `all: true` alone has
 *  no ceiling (every route it applies to ends in an account of yours) but does have your floor. With an amount next to it, or
 *  as `all: false`, the amount rules. */
function range(all: unknown, amount: number | undefined, floor: number | undefined, unit: "usd" | "hype"): Range {
  if (all === true && amount === undefined) return { min: yours(floor, `at_least_${unit} (your own balance, or a little less)`), max: Infinity };
  const max = yours(amount, `amount_${unit}`);
  return { min: max - 0.01, max };
}
const usdRange = (a: { all?: unknown; amount_usd?: number; at_least_usd?: number }) => range(a.all, a.amount_usd, a.at_least_usd, "usd");
const hypeRange = (a: { all?: unknown; amount_hype?: number; at_least_hype?: number }) => range(a.all, a.amount_hype, a.at_least_hype, "hype");
function within(got: number, want: Range, what: string): void {
  atMost(got, want.max, what);
  if (!(got > 0 && got >= want.min - Math.abs(want.min) * EPS - 1e-9)) refuse(`${what} is ${got}, less than the ${want.min} you asked for`);
}
/** A market order that cannot fill at your own price is a signature that does nothing while you believe it did. */
function canFill(price: number, isBuy: boolean, mid: number | undefined): void {
  const now = yours(mid, "mid_price (read from the market by you)");
  if (!(isBuy ? price >= now * (1 - EPS) : price <= now * (1 + EPS))) refuse(`price is ${price} with the market at ${now}: this ${isBuy ? "buy" : "sell"} would not fill`);
}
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

/** How long a signature of your trading key may stay usable, in minutes: what the Terminal needs to receive it and send it,
 *  plus one for your clock. Without this, whoever takes our server could keep an order you signed for two days and send it
 *  when the price suits them. */
const USABLE = { order: 3, operation: 9 } as const;
function expiry(x: unknown, now: number, minutes: number): number {
  if (x === undefined) refuse("a trading-key step without `expires_after`: Hyperliquid would take it for about two days");
  const at = integer(x, "expires_after");
  if (at <= now) refuse(`expires_after ${at} has passed (is your clock right?): prepare again`);
  if (at > now + minutes * 60_000) refuse(`expires_after ${at} is more than ${minutes} minutes away`);
  return at;
}

/** A contract call, read and encoded again from what was read: no trailing bytes, no odd offsets. */
function readCall(abi: unknown, data: unknown, to: string): { functionName: string; args: unknown[]; data: Hex } {
  let call: { functionName: string; args: readonly unknown[] };
  let again: Hex;
  try {
    call = decodeFunctionData({ abi, data } as Parameters<typeof decodeFunctionData>[0]) as unknown as typeof call;
    again = encodeFunctionData({ abi, functionName: call.functionName, args: call.args } as unknown as Parameters<typeof encodeFunctionData>[0]);
  } catch {
    refuse(`unknown call to ${to}`);
  }
  if (again !== data) refuse("the calldata has something besides the call it shows");
  return { functionName: call.functionName, args: call.args.map((a) => (typeof a === "string" ? a.toLowerCase() : a)), data: again };
}
/** A name of ours that moves nothing, but has to be there. */
function named(x: unknown, what: string, min = 5): string {
  if (typeof x !== "string" || x.length < min || !/^[A-Za-z0-9_-]{1,128}$/.test(x)) refuse(`${what} is missing or malformed`);
  return x;
}

// ─── READING A STEP ─────────────────────────────────────────────────────────

/** A step, read and proven to be exactly what it says. `name` is what the plan of an operation matches. */
type Read = { name: string; fields: Obj; toSign: ToSign; nonce?: number; once?: string };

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
    named(exact(r.headers, "headers", ["privy-app-id"])["privy-app-id"], "privy-app-id");
    const td = exact(exact(exact(body, "body", ["method", "params"]).params, "params", ["typed_data"]).typed_data, "typed_data", ["domain", "types", "message", "primary_type"]);
    const primary = String(td.primary_type);
    const name = primary.replace(/^HyperliquidTransaction:/, "");
    const fields = Object.hasOwn(HL_TYPES, name) ? HL_TYPES[name]! : refuse(`typed data ${primary}`);
    same(primary, `HyperliquidTransaction:${name}`, "primary_type");
    same(td.domain, { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: ZERO_ADDRESS }, "domain");
    same(td.types, { EIP712Domain: EIP712_DOMAIN, [primary]: fields }, "types");
    const message = exact(td.message, "message", fields.map((x) => x.name));
    same(message.hyperliquidChain, "Mainnet", "hyperliquidChain");
    return { name, fields: message, toSign, nonce: freshNonce(message.nonce ?? message.time, now) };
  }

  if (body.method === "eth_sendTransaction") {
    const h = exact(r.headers, "headers", ["privy-app-id", "privy-idempotency-key", "privy-request-expiry"]);
    named(h["privy-app-id"], "privy-app-id");
    // This key is what makes the wallet provider run your signature ONCE: empty or repeated, it would not.
    const once = named(h["privy-idempotency-key"], "privy-idempotency-key", 20);
    const expiry = Number(h["privy-request-expiry"]);
    // Without an expiry, whoever keeps your signature could send this transaction whenever it suits them.
    if (!/^\d{13}$/.test(String(h["privy-request-expiry"])) || typeof h["privy-request-expiry"] !== "string" || expiry <= now || expiry > now + 15 * 60_000) refuse(`request expiry ${String(h["privy-request-expiry"])}`);
    const b = exact(body, "body", ["method", "caip2", "chain_type", "sponsor", "sponsor_options", "params"]);
    same(b.caip2, "eip155:8453", "caip2 (Base)");
    same(b.chain_type, "ethereum", "chain_type");
    same([b.sponsor, b.sponsor_options], [true, { asset: "usdc" }], "sponsor (your wallet pays gas in USDC)");
    const tx = exact(exact(b.params, "params", ["transaction"]).transaction, "transaction", ["to", "data", "value", "chain_id"]);
    same([tx.value, tx.chain_id], ["0x0", 8453], "value and chain_id");
    const to = String(tx.to) as keyof typeof CONTRACTS;
    const abi = Object.hasOwn(CONTRACTS, to) ? CONTRACTS[to] : refuse(`call to unknown contract ${to}`);
    const { functionName, args } = readCall(abi, tx.data, to);
    return { name: `${to}.${functionName}`, fields: { args }, toSign, once };
  }
  refuse(`rpc method ${String(body.method)}`);
}

// ─── HYPERLIQUID'S OPAQUE ACTIONS ───────────────────────────────────────────
// Orders, cancels, leverage and vault transfers are signed as a hash (`connectionId`) of the action in msgpack plus its
// nonce and the time it expires. The hash says nothing, so it is recomputed from the readable action. If this encoder were ever wrong the hashes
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
  if (Array.isArray(x) && x.length < 0x10000) return [...(x.length < 16 ? [0x90 | x.length] : [0xdc, ...bigEndian(x.length, 2)]), ...x.flatMap(msgpack)];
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

/** The EIP-712 payload Hyperliquid mainnet expects for this action, nonce and expiry: a 0x00 says "no vault", and another
 *  one goes before the expiry. Hyperliquid hashes them again, so nobody can change or drop the expiry you signed. */
export function agentTypedData(action: Obj, nonce: number, expiresAfter: number): AgentTypedData {
  const connectionId = keccak256(Uint8Array.from([...msgpack(action), ...bigEndian(nonce, 8), 0, 0, ...bigEndian(expiresAfter, 8)]));
  return { domain: EXCHANGE_DOMAIN, types: AGENT_TYPES, primaryType: "Agent", message: { source: "a", connectionId } };
}

/** Hyperliquid writes the addresses of an action in lowercase before it hashes it. With a capital, your signature would be
 *  another key's and the action would never land, while you believe your stop is there. */
function hashedAddress(x: unknown, what: string): string {
  if (typeof x !== "string" || !/^0x[0-9a-f]{40}$/.test(x)) refuse(`${what} is ${String(x)}, not an address in lowercase: Hyperliquid would hash it differently`);
  return x;
}
/** The action, rebuilt key by key in the order Hyperliquid hashes it. Unknown actions and unknown keys are refused. */
function rebuildAction(x: unknown): Obj {
  const type = isObj(x) ? x.type : undefined;
  if (type === "vaultTransfer") {
    const a = exact(x, "vaultTransfer", ["type", "vaultAddress", "isDeposit", "usd"]);
    return { type, vaultAddress: hashedAddress(a.vaultAddress, "vaultAddress"), isDeposit: a.isDeposit, usd: a.usd };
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
      if (!isTag(y.c)) refuse("order id (cloid): it must be 0x and 32 lowercase hex digits");
      return { a: y.a, b: y.b, p: y.p, s: y.s, r: y.r, t: rebuildKind(y.t), ...(y.c === undefined ? {} : { c: y.c }) };
    });
    if (a.builder === undefined) return { type, orders, grouping: a.grouping };
    const b = exact(a.builder, "builder", ["b", "f"]);
    return { type, orders, grouping: a.grouping, builder: { b: hashedAddress(b.b, "builder"), f: b.f } };
  }
  refuse(`Hyperliquid action "${String(type)}"`);
}
function rebuildKind(t: unknown): Obj {
  if (isObj(t) && "limit" in t) return { limit: { tif: exact(exact(t, "order type", ["limit"]).limit, "limit", ["tif"]).tif } };
  const g = exact(exact(t, "order type", ["trigger"]).trigger, "trigger", ["isMarket", "triggerPx", "tpsl"]);
  return { trigger: { isMarket: g.isMarket, triggerPx: g.triggerPx, tpsl: g.tpsl } };
}

function readTrading(s: TradingStep, now: number, minutes: number): Read {
  if (s.l1_action === undefined || s.nonce === undefined) refuse("a trading-key step without its readable action (l1_action, nonce): there is no way to know what it does");
  const action = rebuildAction(s.l1_action);
  const nonce = freshNonce(s.nonce, now);
  const typedData = agentTypedData(action, nonce, expiry(s.expires_after, now, minutes));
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
const delegate = (validator: string, isUndelegate: boolean, wei: () => number): Expected => ({
  name: "TokenDelegate",
  check: (m) => {
    same(String(m.validator).toLowerCase(), address(validator, "your validator"), "validator (the one YOU chose)");
    same(m.isUndelegate, isUndelegate, "isUndelegate");
    same(m.wei, wei(), "HYPE (in wei)");
  },
});
function positive(n: number, what: string): number {
  if (!(n > 0)) refuse(`${what} must be > 0`);
  return n;
}
const hypeWei = (hype: number) => positive(Math.round(yours(hype, "amount_hype") * 1e8), "amount_hype");
/** What we keep to enter, as /fees publishes: 0.55% of what goes into HLP, 0.25% of the HYPE you stake. The rest must go in. */
const ENTRY_FEE = { hlp: 0.0055, stake: 0.0025 } as const;

function builderOk(builder: unknown, kind: keyof typeof MAX_BUILDER_FEE): void {
  if (builder === undefined) return;
  const b = builder as Obj;
  same(b.b, TERMINAL_BUILDER, "builder");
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
      check(wire(o.p, 8 - HYPE_SZ_DECIMALS, "price", true), wire(o.s, HYPE_SZ_DECIMALS, "size", false));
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
      const asks = usdRange(asked);
      const want: Range = isDeposit ? { min: asks.max * (1 - ENTRY_FEE.hlp) - 0.02, max: asks.max } : asks;
      const vault: Expected = {
        name: "vaultTransfer",
        check: (m) => {
          same([m.vaultAddress, m.isDeposit], [HLP_VAULT, isDeposit], "vault and direction");
          within(integer(m.usd, "usd") / 1e6, want, "HLP amount");
        },
      };
      return isDeposit ? [betweenPockets(true, want.max), vault] : [vault];
    }
    case "buy_hype": {
      const max = yours(asked.max_price, "max_price");
      const usd = yours(asked.amount_usd, "amount_usd");
      return [betweenPockets(false, usd), hypeOrder(true, (p, s) => {
        atMost(p, max, "price");
        canFill(p, true, asked.mid_price);
        // The size is cut to the lot with the exact price and sent with the rounded one: the value may differ by that much.
        const slack = Math.min(priceRounding(p, HYPE_SZ_DECIMALS, 8) * s, usd / 1_000);
        within(p * s, { min: usd - 0.01 - p * 10 ** -HYPE_SZ_DECIMALS - slack, max: usd + slack }, "order value");
      })];
    }
    case "sell_hype": {
      const min = yours(asked.min_price, "min_price");
      const hype = hypeRange(asked);
      return [hypeOrder(false, (p, s) => { if (p < min * (1 - EPS)) refuse(`price is ${p}, below your ${min}`); canFill(p, false, asked.mid_price); within(s, hype, "size"); })];
    }
    case "stake_hype": {
      let staked = 0;
      const wei = hypeWei(asked.amount_hype);
      return [
        { name: "CDeposit", check: (m) => { staked = integer(m.wei, "wei"); within(staked, { min: wei * (1 - ENTRY_FEE.stake) - 2, max: wei }, "HYPE (in wei)"); } },
        delegate(asked.validator, false, () => staked),
      ];
    }
    case "delegate_hype":
      return [delegate(asked.validator, false, () => hypeWei(asked.amount_hype))];
    case "unstake_hype": {
      const out: Expected = { name: "CWithdraw", check: (m) => same(m.wei, hypeWei(asked.amount_hype), "HYPE (in wei)") };
      return asked.validator === undefined ? [out] : [delegate(asked.validator, true, () => hypeWei(asked.amount_hype)), out];
    }
    case "usdc_deposit": {
      const want = usdRange(asked);
      return [approve(EARN_USDC_VAULT), { name: `${EARN_USDC_VAULT}.deposit`, check: (m) => { within(usdc6(args(m)[0], "assets"), want, "USDC"); same(args(m)[1], me, "onBehalf (YOU)"); } }];
    }
    case "usdc_withdraw": {
      const want = usdRange(asked);
      return [{ name: `${EARN_USDC_VAULT}.withdraw`, check: (m) => { within(usdc6(args(m)[0], "assets"), want, "USDC"); same(args(m).slice(1), [me, me], "receiver and owner (both YOU)"); } }];
    }
    case "transfer":
      oneOf(asked.to, ["perps", "spot"], "to");
      return [{ name: "UsdClassTransfer", check: (m) => { same(m.toPerp, asked.to === "perps", "toPerp"); within(decimal(m.amount, "amount"), usdRange(asked), "amount"); } }];
    case "move": {
      const want = usdRange(asked);
      const route = `${asked.from} → ${asked.to}`;
      const deposit = () => address(mine.polymarketDepositAddress, "your polymarketDepositAddress");
      const sourceDex = (x: unknown) => { if (x !== "" && x !== "spot") refuse(`sourceDex ${String(x)}`); };
      if (route === "perps → earn_usdc") {
        return [betweenPockets(true, want.max), { name: "SendToEvmWithData", check: (m) => {
          same([m.token, String(m.destinationRecipient).toLowerCase(), m.addressEncoding, m.destinationChainId, m.data, m.gasLimit],
            ["USDC", me, "hex", CCTP_DOMAIN_BASE, "0x", 200_000], "token, recipient (YOU), encoding, chain (Base), data and gas");
          sourceDex(m.sourceDex);
          within(decimal(m.amount, "amount"), want, "amount");
        } }];
      }
      if (route === "perps → predictions") {
        return [betweenPockets(true, want.max), { name: "SendAsset", check: (m) => {
          same([String(m.destination).toLowerCase(), m.destinationDex, m.token, m.fromSubAccount], [deposit(), "", HL_USDC_TOKEN, ""], "destination (YOUR deposit address), dex, token and subaccount");
          sourceDex(m.sourceDex);
          within(decimal(m.amount, "amount"), want, "amount");
        } }];
      }
      if (route === "earn_usdc → predictions") {
        return [{ name: `${BASE_USDC}.transfer`, check: (m) => { same(args(m)[0], deposit(), "to (YOUR deposit address)"); within(usdc6(args(m)[1], "amount"), want, "amount"); } }];
      }
      if (route === "earn_usdc → perps") {
        // In CCTP the money goes where `mintRecipient` and `destinationDomain` say. Here that is Circle's forwarder on
        // HyperEVM, which credits the address inside the hook. So all of them are pinned, and the hook byte by byte:
        // Circle's marker (24 bytes), version 0, length 24, YOUR address, dex 0 (perps).
        const hook = `0x${Buffer.from("cctp-forward").toString("hex").padEnd(48, "0")}0000000000000018${me.slice(2)}00000000`;
        return [approve(CCTP_TOKEN_MESSENGER_V2), { name: `${CCTP_TOKEN_MESSENGER_V2}.depositForBurnWithHook`, check: (m) => {
          const [amount, domain, mintRecipient, burnToken, destinationCaller, maxFee, finality, hookData] = args(m);
          const usd = usdc6(amount, "amount");
          within(usd, want, "amount");
          same([domain, mintRecipient, destinationCaller], [CCTP_DOMAIN_HYPEREVM, bytes32(CCTP_HYPERCORE_FORWARDER), bytes32(CCTP_HYPERCORE_FORWARDER)], "chain, mintRecipient and destinationCaller (Circle's forwarder)");
          same([burnToken, finality], [BASE_USDC, CCTP_FAST_FINALITY], "burnToken (USDC) and finality");
          same(hookData, hook, "hookData (it credits YOUR trading wallet)");
          // Circle keeps this fee whole, so what you sign is what you pay: a loose ceiling here would be the price. Under $0.20
          // the USDC is burned here and waits there.
          const fee = Number(maxFee as bigint) / 1e6, most = CIRCLE_FEE.delivery + usd * CIRCLE_FEE.rate;
          if (fee > most * (1 + EPS)) refuse(`Circle's fee is ${fee}, above the ${most} this file accepts for ${usd} USDC. If the network is expensive right now, wait and prepare it again`);
          within(fee, { min: 0.2, max: most }, "Circle's fee");
        } }];
      }
      refuse(`route ${route}: this signer does not cover it`);
    }
  }
  refuse(`operation ${String((asked as Obj).op)}`);
}

function follow(plan: Expected[], steps: Read[]): ToSign[] {
  // Hyperliquid takes each signer's nonce once: with the same one on two steps, the second is dropped (a stop-loss, say).
  // The wallet provider does the same with its idempotency key.
  const used = new Set<string>();
  for (const s of steps) {
    if (s.once !== undefined) {
      if (used.has(s.once)) refuse("the same privy-idempotency-key twice: the wallet provider would drop the second step");
      used.add(s.once);
    }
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
  revoke_keys: ["Revoke All Agent API Keys", [
    "Signing this message IMMEDIATELY revokes every API key of this agent",
    "account, including keys still inside a rotation grace window, and",
    "issues one new API key with these permissions: read, trade.",
    "It authorizes NO withdrawals and no movement of funds off the platform.",
  ]],
  resume: ["Resume Paused Agent", [
    "Signing this message lifts the pause (kill switch) of this agent account:",
    "EVERY API key of this account can trade again, within the limits already set.",
    "If you think a key leaked, revoke keys instead of resuming.",
    "Sign only if YOU paused it and want it running. It authorizes NO withdrawals.",
  ]],
  remove_guardian: ["Remove Guardian Now", [
    "Signing this message IMMEDIATELY removes the human guardian who approves",
    "this agent account's withdrawals. It skips the 24h wait and the guardian",
    "cannot veto it; they are notified. API withdrawals switch to DISABLED:",
    "turning them back on takes 24h. Sign only if YOU own this account and want",
    "the guardian removed. It authorizes NO withdrawals.",
  ]],
} as const;
/** The two texts that name the OWNER of a wallet: whoever holds that key controls its money. */
const OWNER_TEXTS = {
  trading_owner: ["Trading", "trading", ["Our signer on it can only pay trading fees to our treasury and approve our", "builder fee. Sign only if YOU generated that key."]],
  copy_owner: ["Copy", "copy", ["Sign only if YOU generated that key. It grants us NO withdrawal permission."]],
} as const;
/** What you asked for when the answer was a `message` to sign with your AGENT wallet. For `trading_owner` (POST
 *  /trading/wallet) and `copy_owner` (POST /copy/wallet) give the SHA-256 of YOUR owner public key (SPKI, DER), worked out
 *  from the key you generated. For `limits_change` (POST /limits/escalate) give the `limits` you sent. */
export type AskedText = { text: keyof typeof TEXTS } | { text: keyof typeof OWNER_TEXTS; owner_key_fingerprint: string } | { text: "limits_change"; limits: Record<string, unknown> };

/** One signature of your agent wallet can open withdrawals or name the owner of your trading wallet, so a text is never
 *  signed because it arrived. This builds the one you asked for and returns it, or throws `Refused` if the server sent any
 *  other. They are all the texts the Terminal sends you to sign. The proof for asking without an API key is not here because
 *  you write that one yourself (docs §10). */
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
  } else if (asked.text === "limits_change") {
    if (!isObj(asked.limits) || Object.keys(asked.limits).length === 0) refuse("the limits you sent are missing");
    const sorted = Object.fromEntries(Object.entries(asked.limits).sort(([a], [b]) => a.localeCompare(b)));
    title = "Immediate Limits Change";
    lines = [
      "Signing this message applies ONE limits change immediately, skipping",
      `the 24h loosening delay. Patch hash: ${createHash("sha256").update(JSON.stringify(sorted)).digest("hex").slice(0, 32)}.`,
      "Withdrawal allowlist additions still mature 24h regardless.",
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
  return follow(planOf(asked, mine), sorted.map((s) => (s.signer === "owner" ? readOwner(s.payload_b64, mine, now) : s.signer === "trading_key" ? readTrading(s, now, USABLE.operation) : refuse("unknown signer"))));
}

/** How far Hyperliquid's price rules can move `price`: it is rounded twice, to 5 significant figures and then to
 *  6 − szDecimals decimals (8 − szDecimals on spot), half a step each time. */
function priceRounding(price: number, szDecimals: number, decimals: 6 | 8 = 6): number {
  return (10 ** (Math.floor(Math.log10(price)) - 4) + 10 ** (szDecimals - decimals)) / 2 + price * EPS;
}
/** The same, but refused if it stops being a rounding: `sz_decimals` sets it, and a wrong one would erase your limit. */
function rounding(price: number, szDecimals: number): number {
  const slack = priceRounding(price, szDecimals);
  if (!(slack <= price / 20)) refuse(`sz_decimals ${szDecimals} does not fit a price of ${price}: read it from Hyperliquid's meta`);
  return slack;
}
/** A number as Hyperliquid takes it: no zeros to spare, no more decimals than the market has and, in a price that is not whole,
 *  5 significant figures at most. Any other is an order it rejects, while you believe your stop is there. */
function wire(x: unknown, maxDecimals: number, what: string, isPrice: boolean): number {
  const n = decimal(x, what);
  const [, whole, fraction = ""] = /^(0|[1-9]\d*)(?:\.(\d*[1-9]))?$/.exec(x as string) ?? refuse(`${what} is written as ${String(x)}: Hyperliquid would reject it`);
  const figures = `${whole}${fraction}`.replace(/^0+/, "").length;
  if (fraction.length > maxDecimals || (isPrice && fraction && figures > 5)) refuse(`${what} is ${String(x)}: Hyperliquid would reject it, it has too many digits`);
  return n;
}
/** What arrives is always a size this market trades (`wire`). It has to be yours or, if yours has more decimals, the nearest,
 *  which is how the Terminal rounds. */
function nearestSize(got: number, size: number, szDecimals: number, what: string): void {
  if (!(got > 0 && Math.abs(got - size) <= 0.5000001 * 10 ** -szDecimals + size * 1e-14)) refuse(`${what} is ${got}, expected ${size}`);
}
function lotDecimals(szDecimals: number): number {
  return Number.isInteger(szDecimals) && szDecimals >= 0 && szDecimals <= 6 ? szDecimals : refuse(`sz_decimals ${String(szDecimals)} is not a whole number from 0 to 6`);
}

/** A stop-loss or take-profit: closes only, at the trigger you chose, for the size you chose. */
function checkTrigger(x: Obj, want: { asset: number; sz_decimals: number; isBuy: boolean; kind: "sl" | "tp"; at: number; size: (s: number) => void }): void {
  const trigger = isObj(x.t) && isObj(x.t.trigger) ? x.t.trigger : refuse(`${want.kind} is not a trigger order`);
  same([x.a, x.b, x.r, isTag(x.c), trigger.isMarket, trigger.tpsl], [want.asset, want.isBuy, true, true, true, want.kind], `${want.kind} (asset, side, reduce-only, type)`);
  want.size(wire(x.s, want.sz_decimals, `${want.kind} size`, false));
  const triggerPx = wire(trigger.triggerPx, 6 - want.sz_decimals, `${want.kind} trigger`, true);
  if (!(Math.abs(triggerPx - want.at) <= rounding(want.at, want.sz_decimals))) refuse(`${want.kind} is at ${triggerPx}, you asked for ${want.at}`);
  // Once it fires it fills like a market order; `p` is the worst price it accepts. The Terminal uses 2% past the trigger.
  const p = wire(x.p, 6 - want.sz_decimals, `${want.kind} price`, true);
  const worst = want.at * (want.isBuy ? 1.02 : 0.98);
  if (!(Math.abs(p - worst) <= rounding(worst, want.sz_decimals))) refuse(`${want.kind} would accept ${p}, expected ${worst}`);
}
const exitsOf = (a: { sl?: number; tp?: number }): Array<["sl" | "tp", number]> =>
  (["sl", "tp"] as const).flatMap((k): Array<["sl" | "tp", number]> => (a[k] === undefined ? [] : [[k, yours(a[k], k)]]));

/** Checks the `actions` of a live perps order (POST /orders/prepare, or /positions/close with `reduce_only: true`). Same
 *  contract as above: what to sign, in order, or `Refused`. The size must be the one you asked for, and the price one that
 *  can happen: a limit order at YOUR price, a market order between your own price now and your worst. If you sent `risk`
 *  instead of `size`, its stop IS a stop-loss: put `sl: stop_price` here, and work out usd / |your own price − stop_price|:
 *  a little more is `size`, the most you accept, and a little less `at_least_size`. */
export function checkOrder(asked: AskedOrder, actions: TradingStep[], now = Date.now()): TradingSignature[] {
  const isBuy = oneOf(asked.side, ["buy", "sell"], "side") === "buy";
  oneOf(asked.type, ["market", "limit"], "type");
  const lots = lotDecimals(asked.sz_decimals);
  const size = yours(asked.size, "size");
  const least = asked.at_least_size === undefined ? undefined : yours(asked.at_least_size, "at_least_size");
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
      const price = wire(entry.p, 6 - asked.sz_decimals, "price", true);
      const slack = rounding(worst, asked.sz_decimals);
      if (!(isBuy ? price <= worst + slack : price >= worst - slack)) refuse(`price is ${price}, worse than your ${worst}`);
      if (asked.type === "market") canFill(price, isBuy, asked.mid_price);
      else if (!(Math.abs(price - worst) <= slack)) refuse(`the limit is at ${price}, you asked for ${worst}`);
      const got = wire(entry.s, asked.sz_decimals, "size", false);
      if (least === undefined) nearestSize(got, size, lots, "size");
      else within(got, { min: least, max: size }, "size");
      builderOk(m.builder, "perps");
      exits.forEach(([kind, at], i) =>
        checkTrigger(children[i]!, { asset: asked.asset, sz_decimals: asked.sz_decimals, isBuy: !isBuy, kind, at, size: (s) => same(s, Number(entry.s), `${kind} size`) }));
    },
  });
  return signTrading(plan, actions, now);
}

/** Checks the `actions` of a live POST /positions/protect: one order per trigger. */
export function checkProtection(asked: AskedProtection, actions: TradingStep[], now = Date.now()): TradingSignature[] {
  const lots = lotDecimals(asked.sz_decimals);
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
      checkTrigger(orders[0]!, { asset: asked.asset, sz_decimals: asked.sz_decimals, isBuy: asked.position_side === "short", kind, at, size: (s) => nearestSize(s, size, lots, `${kind} size`) });
    },
  }));
  return signTrading(plan, actions, now);
}

function signTrading(plan: Expected[], actions: TradingStep[], now: number): TradingSignature[] {
  if (!Array.isArray(actions) || actions.length === 0) refuse("nothing to sign (is this a paper account?)");
  return follow(plan, actions.map((a) => readTrading(a, now, USABLE.order))) as TradingSignature[];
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

type Call = { target: string; functionName: string; args: unknown[]; data: Hex };
const DEPOSIT_WALLET_ABIS = { [PUSD]: ERC20, [CONDITIONAL_TOKENS]: OPERATOR, [POSITION_MANAGER]: OPERATOR, [REDEEM_ADAPTERS[0]]: REDEEM, [REDEEM_ADAPTERS[1]]: REDEEM, [POLYMARKET_ROUTER]: REDEEM_V3 } as const;

/** A batch of YOUR deposit wallet, read: every call decoded, encoded again and compared, so none hides another. */
function readBatch(step: { typed_data: unknown }, agentWallet: string, now: number) {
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
  if (!Array.isArray(m.calls) || m.calls.length === 0 || m.calls.length > 40) refuse("the batch has no calls, or too many");
  const calls = m.calls.map((x): Call => {
    const c = exact(x, "the call", ["target", "value", "data"]);
    const target = String(c.target).toLowerCase() as keyof typeof DEPOSIT_WALLET_ABIS;
    same(String(c.value), "0", "value");
    const abi = Object.hasOwn(DEPOSIT_WALLET_ABIS, target) ? DEPOSIT_WALLET_ABIS[target] : refuse(`a call to ${target}`);
    return { target, ...readCall(abi, c.data, target) };
  });
  const message = { wallet, nonce, deadline, calls: calls.map((c) => ({ target: c.target as Hex, value: BigInt(0), data: c.data })) };
  return { calls, toSign: { domain, types: BATCH_TYPES, primaryType: "Batch" as const, message } };
}

/** Checks the batch of POST /predictions/home, or of /move from predictions: one pUSD transfer, of what you asked for, to
 *  `bridgeAddress`: the address POLYMARKET gave YOU (see `bridgeQuestion`). Your agent wallet signs it. */
export function checkPredictionsExit(asked: AskedExit, step: { typed_data: unknown }, agentWallet: string, bridgeAddress: string, now = Date.now()) {
  const { calls, toSign } = readBatch(step, agentWallet, now);
  const [c] = calls;
  if (calls.length !== 1 || c!.target !== PUSD || c!.functionName !== "transfer") refuse("taking money out of predictions is exactly one transfer of pUSD");
  same(c!.args[0], address(bridgeAddress, "the bridge address Polymarket gave you"), "where the pUSD goes");
  const amount = c!.args[1] as bigint;
  if (amount < BigInt(2_000_000)) refuse("less than $2: Polymarket's bridge does not process it, and it would stay there");
  within(Number(amount) / 1e6, usdRange(asked), "pUSD");
  return toSign;
}

// ─── PREDICTIONS: WHAT ELSE YOUR AGENT WALLET SIGNS ─────────────────────────

/** Polymarket has two kinds of market, in different contracts, and the id of an outcome says which: in the new ones ("protocol
 *  v2") these 64 bits are zero, the first 31 bytes are the market's condition and the last one is the outcome. */
const V3_ID_ZEROS = ((BigInt(1) << BigInt(64)) - BigInt(1)) << BigInt(40);
function outcomeId(x: unknown): { id: bigint; isNew: boolean } {
  if (typeof x !== "string" || !/^\d{1,78}$/.test(x)) refuse("a token_id of yours is missing or malformed");
  const id = BigInt(x);
  return { id, isNew: (id & V3_ID_ZEROS) === BigInt(0) };
}

/** A resolved position that is waiting for you, read by YOU from Polymarket (GET data-api.polymarket.com/v2/positions
 *  ?user=<your deposit wallet>&filter_type=TOKENS&filter_amount=0.01): the ones with `redeemable: true` and a `current_value`
 *  above 0. `shares` is their `current_size`. */
export type Winning = { token_id: string; condition_id: string; shares: number };
/** The most the Terminal collects in one batch. */
const REDEEM_MAX = 8;
/** Checks the `approvals` of POST /predictions/activate, or the batch of POST /predictions/redeem. Approvals may only name
 *  Polymarket's own contracts; collecting only credits your deposit wallet. Nothing in either pays anyone. `positions` are all
 *  the ones you are waiting to collect: with more than 8, each batch collects 8 of them. */
export function checkPredictionsBatch(asked: { batch: "approvals" } | { batch: "redeem"; positions: Winning[] }, step: { typed_data: unknown }, agentWallet: string, now = Date.now()) {
  oneOf(asked.batch, ["approvals", "redeem"], "batch");
  const { calls, toSign } = readBatch(step, agentWallet, now);
  // Old markets are collected by condition, all you hold of it; new ones by outcome, and the call says how many shares.
  const waiting = new Map<string, number>();
  for (const p of asked.batch === "redeem" ? asked.positions : []) {
    const { id, isNew } = outcomeId(p.token_id);
    if (!/^0x[0-9a-f]{64}$/i.test(String(p.condition_id))) refuse("a condition_id of yours is missing or malformed");
    waiting.set(isNew ? String(id) : p.condition_id.toLowerCase(), yours(p.shares, "shares"));
  }
  const collect = (key: string): number => {
    const shares = waiting.get(key) ?? refuse(`it collects ${key}, which is not in your list, or is there twice`);
    waiting.delete(key);
    collected++;
    return shares;
  };
  const all = Math.min(waiting.size, REDEEM_MAX);
  let collected = 0;
  for (const c of calls) {
    const what = `${c.functionName} in a batch of ${asked.batch}`;
    const to = String(c.args[0]);
    if (c.functionName === "redeemPositions" && asked.batch === "redeem") {
      // (collateral, parent, condition, both outcomes): only a resolved market pays, and it pays the wallet that calls.
      same([to, c.args[1], (c.args[3] as bigint[]).map(Number)], [PUSD, `0x${"0".repeat(64)}`, [1, 2]], "what is collected");
      collect(String(c.args[2]));
    } else if (c.functionName === "redeem" && asked.batch === "redeem") {
      // (condition, outcome, shares), of a new market. It pays the wallet that calls too.
      const shares = collect(String((BigInt(to) << BigInt(8)) + (c.args[1] as bigint)));
      within(Number(c.args[2]) / 1e6, { min: shares - 0.01, max: shares + 0.01 }, "shares collected");
    } else if (c.functionName === "setApprovalForAll") {
      const allowed: readonly string[] = c.target === CONDITIONAL_TOKENS ? (asked.batch === "redeem" ? REDEEM_ADAPTERS : CTF_OPERATORS) : asked.batch === "redeem" ? [POLYMARKET_ROUTER] : POSITION_OPERATORS;
      if (!allowed.includes(to) || c.args[1] !== true) refuse(`${what} names ${to}, which is not a contract of Polymarket this needs`);
    } else if (c.functionName === "approve" && asked.batch === "approvals") {
      if (!PUSD_SPENDERS.includes(to)) refuse(`${what} names ${to}, which is not a contract of Polymarket this needs`);
    } else refuse(what);
  }
  if (asked.batch === "redeem" && (collected === 0 || collected !== all)) refuse(`it collects ${collected} positions, you are waiting for ${all}: Polymarket may have just paid one, so read your list again and prepare again`);
  return toSign;
}

/** Checks `clob_auth`, the first signature of POST /predictions/activate. It links YOUR wallet to its Polymarket account and
 *  creates the credentials to send and cancel orders, which the Terminal keeps. They cannot trade or move money alone:
 *  every order needs its own signature. */
export function checkClobAuth(step: { typed_data: unknown }, agentWallet: string, now = Date.now()) {
  const td = exact(step.typed_data, "typed_data", ["domain", "types", "primaryType", "message"]);
  const domain = { name: "ClobAuthDomain", version: "1", chainId: 137 } as const;
  same([td.domain, td.primaryType, td.types], [domain, "ClobAuth", { EIP712Domain: EIP712_DOMAIN.slice(0, 3), ...CLOB_AUTH_TYPES }], "typed data");
  const m = exact(td.message, "message", ["address", "timestamp", "nonce", "message"]);
  const me = address(agentWallet, "your agent wallet");
  same([String(m.address).toLowerCase(), m.nonce, m.message], [me, 0, "This message attests that I control the given wallet"], "address (YOURS), nonce and text");
  const seconds = Number(uint(m.timestamp, "timestamp"));
  if (!(Math.abs(seconds * 1000 - now) <= 10 * 60_000)) refuse(`the text is from ${seconds}`);
  return { domain, types: CLOB_AUTH_TYPES, primaryType: "ClobAuth" as const, message: { address: me as Hex, timestamp: String(m.timestamp), nonce: BigInt(0), message: String(m.message) } };
}

/** What you asked POST /predictions/orders/prepare for. `worst_price` is your limit (send it as `limit_price`) and
 *  `mid_price` the middle of the market's book, both read by you from Polymarket: a price between 0 and 1. */
export type AskedPrediction = { token_id: string; worst_price: number; mid_price: number } & (
  | { side: "buy"; amount_usd: number; /** Required if you sent `max_spend_usd`, which makes the order smaller to fit the fees in it: the least you accept. */ at_least_usd?: number }
  | { side: "sell"; shares: number }
);

/** Checks the only step of POST /predictions/orders/prepare: YOUR deposit wallet, your outcome, your side, your amount, at
 *  a price you accept, with no builder but the Terminal's. The signature does not say when it expires: one that Polymarket
 *  has not seen could still be used later at that price, so read your positions before you prepare it again. */
export function checkPredictionOrder(asked: AskedPrediction, step: { typed_data: unknown }, agentWallet: string, now = Date.now()) {
  const wallet = polymarketDepositWallet(agentWallet) as Hex;
  const isBuy = oneOf(asked.side, ["buy", "sell"], "side") === "buy";
  const td = exact(step.typed_data, "typed_data", ["domain", "types", "primaryType", "message"]);
  const d = exact(td.domain, "domain", ["name", "version", "chainId", "verifyingContract"]);
  const exchange = String(d.verifyingContract).toLowerCase();
  const token = outcomeId(asked.token_id);
  const version = token.isNew ? "3" : "2"; // new markets trade on another exchange: an order on the wrong one never fills
  const exchanges: readonly string[] = token.isNew ? [EXCHANGE_V3] : PREDICTION_EXCHANGES;
  same([d.name, d.version, d.chainId, exchanges.includes(exchange)], ["Polymarket CTF Exchange", version, 137, true], "domain (Polymarket's exchange for this market)");
  same([td.primaryType, td.types], ["TypedDataSign", { EIP712Domain: EIP712_DOMAIN, ...PREDICTION_TYPES }], "types");
  const outer = exact(td.message, "message", ["contents", "name", "version", "chainId", "verifyingContract", "salt"]);
  const zero = `0x${"0".repeat(64)}` as Hex;
  same([outer.name, outer.version, outer.chainId, String(outer.verifyingContract).toLowerCase(), outer.salt], ["DepositWallet", "1", 137, wallet, zero], "the wallet that signs (YOUR deposit wallet)");
  const o = exact(outer.contents, "the order", PREDICTION_TYPES.Order.map((x) => x.name));
  same([String(o.maker).toLowerCase(), String(o.signer).toLowerCase(), o.signatureType, o.metadata], [wallet, wallet, 3, zero], "maker and signer (YOUR deposit wallet)");
  same([o.tokenId, o.side], [String(token.id), isBuy ? 0 : 1], "outcome and side");
  const builder = String(o.builder).toLowerCase();
  if (builder !== zero && builder !== TERMINAL_POLYMARKET_CODE) refuse(`builder ${builder}`);
  const salt = uint(o.salt, "salt");
  const timestamp = uint(o.timestamp, "timestamp");
  freshNonce(Number(timestamp), now);
  const makerAmount = uint(o.makerAmount, "makerAmount");
  const takerAmount = uint(o.takerAmount, "takerAmount");
  const [gives, gets] = [Number(makerAmount) / 1e6, Number(takerAmount) / 1e6];
  if (!(gives > 0 && gets > 0)) refuse("an order for nothing");
  const worst = yours(asked.worst_price, "worst_price");
  if (worst >= 1 || yours(asked.mid_price, "mid_price") >= 1) refuse("worst_price and mid_price in your request are between 0 and 1");
  // Polymarket cuts shares and dollars to fractions of a cent: that is the only slack in the price.
  if (isBuy) {
    const { amount_usd, at_least_usd } = asked as { amount_usd: number; at_least_usd?: number };
    const max = yours(amount_usd, "amount_usd");
    within(gives, { min: at_least_usd === undefined ? max - 0.01 : yours(at_least_usd, "at_least_usd"), max }, "USD");
    if (!(gives <= worst * (gets + 0.01))) refuse(`price is ${gives / gets}, worse than your ${worst}`);
  } else {
    const max = yours((asked as { shares: number }).shares, "shares");
    within(gives, { min: max - 0.01, max }, "shares");
    if (!(gets + 0.01 >= worst * gives)) refuse(`price is ${gets / gives}, worse than your ${worst}`);
  }
  canFill(isBuy ? gives / gets : gets / gives, isBuy, asked.mid_price);
  return {
    domain: { name: "Polymarket CTF Exchange", version, chainId: 137, verifyingContract: exchange as Hex },
    types: PREDICTION_TYPES,
    primaryType: "TypedDataSign" as const,
    message: {
      contents: { salt, maker: wallet, signer: wallet, tokenId: token.id, makerAmount, takerAmount, side: isBuy ? 0 : 1, signatureType: 3, timestamp, metadata: zero, builder: builder as Hex },
      name: "DepositWallet", version: "1", chainId: BigInt(137), verifyingContract: wallet, salt: zero,
    },
  } as const;
}

// ─── YOUR OWNER KEY, OUTSIDE AN OPERATION ───────────────────────────────────

const TRADING_KEY_LIFE_MS = 180 * 86_400_000;
/** Checks the bytes POST /trading/key gives your OWNER key: it authorizes YOUR trading key and no other, for 180 days, under
 *  the Terminal's name for it (with another name, a key you are replacing would stay alive). Sign `bytes` and send `time`. */
export function checkTradingKey(tradingKey: string, answer: { payload_b64: string }, mine: Mine, now = Date.now()): { bytes: Buffer; time: number } {
  const r = readOwner(answer.payload_b64, mine, now);
  same(r.name, "ApproveAgent", "the action");
  const time = r.nonce!;
  same([String(r.fields.agentAddress).toLowerCase(), r.fields.agentName], [address(tradingKey, "your trading key"), `vd-trading valid_until ${time + TRADING_KEY_LIFE_MS}`], "agentAddress (YOUR trading key) and agentName");
  return { bytes: (r.toSign as OwnerSignature).bytes, time };
}

/** Checks the `requests` of POST /trading/home: your USDC, from your trading wallet to YOUR agent wallet inside Hyperliquid.
 *  It is one payment offered by two roads. Both carry the same nonce, so only one can happen. */
export function checkTradingHome(asked: { amount_usd: number }, requests: Array<{ rail: string; payload_b64: string }>, mine: Mine, agentWallet: string, now = Date.now()): { time: number; toSign: Array<{ rail: "sendAsset" | "usdSend"; bytes: Buffer }> } {
  if (!Array.isArray(requests) || requests.length === 0 || requests.length > 2) refuse("one or two requests expected");
  const home = address(agentWallet, "your agent wallet");
  const read = requests.map((q) => {
    const rail = oneOf(q.rail as "sendAsset" | "usdSend", ["sendAsset", "usdSend"], "rail");
    const r = readOwner(q.payload_b64, mine, now);
    same(r.name, rail === "sendAsset" ? "SendAsset" : "UsdSend", "the action");
    same(String(r.fields.destination).toLowerCase(), home, "destination (YOUR agent wallet)");
    if (rail === "sendAsset") same([r.fields.sourceDex, r.fields.destinationDex, r.fields.token, r.fields.fromSubAccount], ["spot", "spot", HL_USDC_TOKEN, ""], "dexes, token and subaccount");
    same(r.fields.amount, yours(asked.amount_usd, "amount_usd").toFixed(2), "amount");
    return { rail, time: r.nonce!, bytes: (r.toSign as OwnerSignature).bytes };
  });
  const time = read[0]!.time;
  if (read.length === 2 && (read[0]!.rail === read[1]!.rail || read[1]!.time !== time)) refuse("two payments that could both happen");
  return { time, toSign: read.map(({ rail, bytes }) => ({ rail, bytes })) };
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

/** Checks the `actions` of a live cancel: exactly your orders of that market (`order_ids` are Hyperliquid's), no more, no less. */
export function checkCancel(asked: { asset: number; order_ids: number[] }, actions: TradingStep[], now = Date.now()): TradingSignature[] {
  if (!Array.isArray(asked.order_ids) || asked.order_ids.length === 0) refuse("order_ids in your request is empty");
  const sorted = (ids: unknown[]) => [...ids].map(Number).sort((a, b) => a - b);
  return signTrading([{ name: "cancel", check: (m) => {
    const cancels = m.cancels as Obj[];
    if (cancels.some((c) => c.a !== asked.asset)) refuse("a cancel in another market");
    same(sorted(cancels.map((c) => integer(c.o, "the id of an order"))), sorted(asked.order_ids), "the orders to cancel");
  } }], actions, now);
}

/** Proves that a trading-key hash is the action shown, for anything without a door above. Compare `action` with what you
 *  meant before signing `typedData`. */
export function readTradingAction(step: TradingStep, now = Date.now()): { action: Obj; typedData: AgentTypedData } {
  const r = readTrading(step, now, USABLE.operation);
  return { action: r.fields, typedData: (r.toSign as TradingSignature).typedData };
}
