// 02 — Sign and submit a LIVE Earn / move operation, refusing anything you did not ask for.
//
// Every live Earn tool (earn_hlp_deposit, stake_hype, earn_usdc_deposit, move_funds, …) returns:
//   { operation_id, summary, signatures_needed: [ { step, signer: "owner" | "trading_key", … } ], expires_at }
// You sign EVERY step, in order, and POST /operations/submit within 5 minutes.
//
//   · owner steps: `payload_b64` is base64 of the exact JSON request to the wallet provider, signed with your OWNER P-256 key.
//   · trading_key steps: `typed_data` is an opaque hash; `l1_action`, `nonce` and `expires_after` are what it stands
//     for. The hash is recomputed here, so what you read is what you sign, and it is worth nothing in a few minutes.
//
// The checks live in verify.ts. They compare each step with what you ASKED for, not with what the server says it is doing.
// A signer that signs blind is the one way a compromised server, network or prompt could make your agent pay someone else.
//
//   VD_API_KEY=… OWNER_KEY_PEM=… TRADING_KEY=0x… PRIVY_WALLET_ID=… TRADING_WALLET=0x… npx tsx 02-sign-operation.ts
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { call } from "./client.js";
import { checkOperation, type Asked, type Mine, type Step } from "./verify.js";

/** Checks the whole operation first; signs only if every step passed. */
export async function signOperation(asked: Asked, steps: Step[], mine: Mine, ownerKeyPem: string, tradingKey: Hex): Promise<string[]> {
  const toSign = checkOperation(asked, steps, mine); // throws `Refused` on anything unexpected
  const owner = createPrivateKey(ownerKeyPem);
  const trader = privateKeyToAccount(tradingKey);
  const out: string[] = [];
  for (const s of toSign) {
    out.push(
      s.signer === "owner"
        ? sign("sha256", s.bytes, owner).toString("base64") // ECDSA P-256 over SHA-256, DER, base64
        : await trader.signTypedData(s.typedData),
    );
  }
  return out;
}

/** What your HLP position is worth, straight from Hyperliquid: "all" means nothing if the one answering says how much it is. */
async function hlpValue(wallet: string): Promise<number> {
  const HLP = "0xdfc24b077bc1425ad1dea75bcb6f8158e10df303";
  const r = await fetch("https://api.hyperliquid.xyz/info", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ type: "userVaultEquities", user: wallet }) });
  const vaults = (await r.json()) as Array<{ vaultAddress: string; equity: string }>;
  return Number(vaults.find((v) => v.vaultAddress.toLowerCase() === HLP)?.equity ?? 0);
}

async function main() {
  const apiKey = process.env.VD_API_KEY;
  const ownerKeyPem = process.env.OWNER_KEY_PEM;
  const tradingKey = process.env.TRADING_KEY as Hex | undefined;
  if (!apiKey || !ownerKeyPem || !tradingKey) throw new Error("Set VD_API_KEY, OWNER_KEY_PEM and TRADING_KEY.");

  // From YOUR storage: what you saved when you created the trading wallet. Never from an answer of the API.
  const mine: Mine = {
    privyWalletId: process.env.PRIVY_WALLET_ID ?? "",
    tradingWallet: process.env.TRADING_WALLET ?? "",
  };

  // Example: withdraw your whole HLP position back to your trading wallet (an exit: works even while paused).
  // Its value moves all the time: 2% under what Hyperliquid says now is the least this agent signs as "all".
  const value = await hlpValue(mine.tradingWallet);
  if (!(value > 0)) throw new Error("Hyperliquid shows nothing of yours in HLP.");
  const asked: Asked = { op: "hlp_withdraw", all: true, at_least_usd: value * 0.98 };
  const op = await call<{ operation_id: string; summary: unknown; signatures_needed: Step[] }>("POST", "/earn/hlp/withdraw", { all: true }, apiKey);
  console.log("Prepared:", op.summary);
  const signatures = await signOperation(asked, op.signatures_needed, mine, ownerKeyPem, tradingKey);

  // owner_public_key lets the server verify every owner signature BEFORE sending anything (required with Base steps).
  const ownerPublicKey = createPublicKey(createPrivateKey(ownerKeyPem)).export({ type: "spki", format: "pem" }).toString();
  const result = await call("POST", "/operations/submit", { operation_id: op.operation_id, signatures, owner_public_key: ownerPublicKey }, apiKey);
  console.log("Result:", result); // status: done | partial | failed | uncertain (uncertain = check balances before retrying)
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
