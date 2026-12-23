// 05 — TAKING MONEY OUT, signed by your agent wallet only if it goes where YOU said.
//
//   home      predictions → your agent wallet, as USDC on Base. The batch pays an address of Polymarket's bridge made for
//             you, and nothing in it says who receives it in the end. So this asks POLYMARKET, not us, before signing.
//   withdraw  Hyperliquid → an address you allowlisted (docs §7), as USDC on Arbitrum.
//
//   AGENT_WALLET_KEY=0x… VD_API_KEY=… npx tsx 05-money-out.ts home 5
//   AGENT_WALLET_KEY=0x… VD_API_KEY=… npx tsx 05-money-out.ts withdraw 25 0xYourAllowlistedAddress
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { call } from "./client.js";
import { bridgeQuestion, checkPredictionsExit, checkWithdrawal, type AskedExit } from "./verify.js";

type Prepared = { batch_id: string; actions: Array<{ typed_data: unknown }>; summary: { bridge_request?: unknown } };

async function main() {
  const [what, usd, destination] = process.argv.slice(2);
  const key = process.env.AGENT_WALLET_KEY as Hex | undefined;
  const apiKey = process.env.VD_API_KEY;
  if (!key || !apiKey) throw new Error("Set AGENT_WALLET_KEY and VD_API_KEY.");
  const agent = privateKeyToAccount(key);
  const amount_usd = Number(usd);

  if (what === "home") {
    const asked: AskedExit = { recipient: agent.address, chain: "base", amount_usd };
    const prep = await call<Prepared>("POST", "/predictions/home", { amount_usd, to_chain: asked.chain }, apiKey);
    const { url, headers, body } = bridgeQuestion(asked, prep.summary.bridge_request, agent.address);
    const answer = (await (await fetch(url, { method: "POST", headers, body })).json()) as { address?: { evm?: string } };
    const toSign = checkPredictionsExit(asked, prep.actions[0]!, agent.address, answer.address?.evm ?? ""); // throws `Refused`
    const signatures = [await agent.signTypedData(toSign)];
    console.log("Result:", await call("POST", "/predictions/batches/submit", { batch_id: prep.batch_id, signatures }, apiKey));
  } else if (what === "withdraw" && destination) {
    const prep = await call<{ intent_id: string; actions: Array<{ typed_data: unknown }> }>("POST", "/withdrawals/prepare", { destination, amount_usd }, apiKey);
    const toSign = checkWithdrawal({ destination, amount_usd }, prep.actions); // throws `Refused`
    const signatures = [await agent.signTypedData(toSign)];
    console.log("Result:", await call("POST", "/intents/submit", { intent_id: prep.intent_id, signatures }, apiKey));
  } else {
    throw new Error("Usage: 05-money-out.ts home <usd> | withdraw <usd> <address>");
  }
}

main().catch((e) => {
  console.error("Failed:", e.code ?? e.name ?? "", e.message);
  process.exit(1);
});
