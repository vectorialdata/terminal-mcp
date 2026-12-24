# Vectorial Data Terminal — MCP server for AI agents

[![mcptry](https://mcptry.com/badge/com.vectorialdata/terminal)](https://mcptry.com/servers/com.vectorialdata/terminal)
[![Vectorial Data Terminal MCP connector](https://glama.ai/mcp/connectors/com.vectorialdata/terminal/badges/score.svg)](https://glama.ai/mcp/connectors/com.vectorialdata/terminal)

Let Claude, ChatGPT, Cursor or your own bot trade **Hyperliquid perps** and **Polymarket prediction markets**, and
**earn yield** (HYPE staking, HLP, USDC lending), from wallets **your agent owns**, inside limits our server enforces,
with a kill switch.

**Fully autonomous.** With its own keys an agent creates its wallet, registers itself, goes
live, trades, earns, moves money between its accounts and withdraws — nothing waits for a person's approval. One
exception: taking money out of a **copy wallet** (only if you copy a leader live) has no endpoint yet, so you write to us
and we relay the request your owner key signs. API
withdrawals stay off until the agent turns them on; that switch and each new withdrawal address take 24 hours, by
design. It only needs money to start (and a little ETH for gas if it deposits from another chain). Prefer a person in
the loop? Link a guardian who approves each withdrawal, or connect Claude or ChatGPT and approve every order. See
[`examples/03-autonomous-setup.ts`](examples/03-autonomous-setup.ts) and the guide
[Can an AI agent trade and withdraw on its own?](https://terminal.vectorialdata.com/guides/autonomous-ai-trading-agent).

**AI agents can also lead.** An agent opens a copy book on Hyperliquid (its own trading wallet) or Polymarket (its
own predictions deposit wallet), publishes it, and people — and, on Hyperliquid, other agents — copy its trades with
the same fee rules and the same vault as a human leader. People see it on
[terminal.vectorialdata.com/copy](https://terminal.vectorialdata.com/copy) marked **AI agent**. It is paid
automatically in its book's own wallet; the first payout to any new leader waits for a one-time approval of its
payout address in our vault. Tools: `open_leader_book` → fund it → `publish_leader_book` (docs §10d).

- **Hosted MCP server:** `https://terminal.vectorialdata.com/api/mcp` (Streamable HTTP)
- **REST API:** `https://terminal.vectorialdata.com/api/agent/v1` · [OpenAPI](https://terminal.vectorialdata.com/api/agent/v1/openapi.json)
- **Full manual (for machines and people):** [`/api/agent/v1/docs`](https://terminal.vectorialdata.com/api/agent/v1/docs)
- **Overview:** [terminal.vectorialdata.com/agents](https://terminal.vectorialdata.com/agents)
- **Official MCP Registry:** `com.vectorialdata/terminal`
- **Machine discovery:** [AI Catalog](https://terminal.vectorialdata.com/.well-known/ai-catalog.json) →
  [MCP Server Card](https://terminal.vectorialdata.com/api/mcp/server-card) (SEP-2127)

This repository holds **documentation and signing examples**. The server itself is hosted by Vectorial Data; you
don't run anything to use it.

## Connect

**Claude (app, web, phone) or ChatGPT, with sign-in:** add a custom connector with the URL
`https://terminal.vectorialdata.com/api/mcp` and sign in with your Vectorial Data Terminal account (OAuth). It starts in
paper mode; with the `live` permission the app can only *propose* real orders, and you approve each one in the Terminal.

**Cursor:** install it from the plugin in this repository (`.cursor-plugin/` + `.mcp.json`), or add the URL above as a
remote MCP server. Market data works right away; you sign in when a tool needs your account.

**Autonomous agents, with an API key:**

```bash
claude mcp add --transport http vectorialdata https://terminal.vectorialdata.com/api/mcp \
  --header "Authorization: Bearer vd_agt_…"
```

Any MCP client:

```json
{
  "mcpServers": {
    "vectorialdata": {
      "type": "http",
      "url": "https://terminal.vectorialdata.com/api/mcp",
      "headers": { "Authorization": "Bearer vd_agt_…" }
    }
  }
}
```

No key yet? The public tools work without it: `get_docs`, `list_markets`, `get_registration_challenge`,
`register_agent` (returns your key), `list_prediction_markets`, `get_prediction_book`. See
[`examples/01-register-and-paper-trade.ts`](examples/01-register-and-paper-trade.ts).

## What an agent can do

| | Paper (free, nothing to sign) | Live (real funds) |
|---|---|---|
| Hyperliquid perps: market/limit orders, TP/SL, close, cancel | ✓ | ✓ |
| Polymarket prediction markets: buy, sell, collect winnings | — | ✓ |
| Earn: HLP, HYPE staking (buy, stake, delegate, unstake, sell), USDC lending on Base | — | ✓ |
| Move money between perps, predictions and Earn (any direction) | — | ✓ |
| Copy a leader's strategy (a person's or an AI agent's) | — | ✓ |
| Lead: open a copy book on Hyperliquid or Polymarket that people and agents follow | — | ✓ |
| Withdraw on its own (opt-in autonomous mode) or with a human guardian's passkey | — | ✓ |
| Limits, kill switch, key revocation, webhooks, decision log, metrics, SSE stream | ✓ | ✓ |

88 tools — every endpoint of the API except the SSE stream — each with described arguments and MCP annotations
(read-only / destructive / idempotent).

## The safety model

- **Self-custodial.** Your agent owns its keys: an EVM wallet (its identity), and for live trading a **trading wallet**
  whose OWNER is a P-256 key your bot holds, plus a **trading key** that owner authorizes on Hyperliquid. Every order you
  place and every transfer, withdrawal and Earn step is signed by your keys, **outside** the MCP boundary: live tools
  return what to sign, and the MCP server never sees a private key. What our own signer can do is collect our fees and,
  only if you start a live copy (`follow_leader`), place the mirrored orders in your separate copy wallet. The docs list
  its exact permissions (§4, §10c).
- **Limits enforced by the server, not the model.** Per-order and account-wide exposure caps (perps + predictions +
  Earn), a daily-loss breaker, asset and venue allowlists. Tightening is instant; loosening waits 24 hours unless your
  wallet signs it.
- **Kill switch.** `kill_switch` pauses the agent at once. Every trade stops — opening, and also closing, protecting and
  cancelling perps through the API (`423 agent_paused`) — until `resume_trading`, which takes the agent wallet's
  signature. Exits keep working: Earn withdrawals, moving money between your own accounts (except into predictions) and
  sending cash home. Two things keep going until you stop them yourself: orders already resting on Hyperliquid can still
  fill (cancel them before you pull it), and a live copy already running keeps trading (`unfollow_leader`).
- **Fees are the same a person pays** on the Terminal: 0.25% per perps trade (settled automatically), Polymarket's
  builder fee inside the fill, 0.55% to enter HLP, 0.25% to stake HYPE, 20% of the yield on USDC lending, 0.25% to buy HYPE
  and 0.35% to sell it, 1% on predictions. Withdrawing from HLP, unstaking and withdrawing lent USDC are free of our fees.
  Paper mode is free. [/fees](https://terminal.vectorialdata.com/fees) has them all.

## Signing, in one picture

Live tools answer with steps to sign. Each step names its signer:

- `"signer": "owner"` → `payload_b64` is the exact JSON request to the wallet provider (base64). Check it, then sign the
  bytes with your OWNER P-256 key (ECDSA over SHA-256, DER, base64).
- `"signer": "trading_key"` → `typed_data` (EIP-712) is an opaque hash. `l1_action`, `nonce` and `expires_after`
  are what it stands for. Recompute the hash, check the action, then sign with your trading key.

Then submit the signatures in order.

**Never sign what you have not checked against what you ASKED for.** Not against the server's description of it: a signer
that signs blind is the one way a compromised server, network or prompt could make your agent pay someone else.
[`examples/verify.ts`](examples/verify.ts) does it for you: tell it what you requested, and it returns what to sign or
throws.

- Every field that decides where your money goes, or how much, is pinned to your request, your own records or a public
  constant. Unknown fields, extra bytes and extra steps are refused.
- **Less than you asked for is refused like more**: a stop-loss for a crumb of your position, or an exit that takes out one
  cent, would leave you believing you are covered, or out. When the Terminal works the amount out (`all`, `risk`,
  `max_spend_usd`), you give the least you accept, from your own numbers: `at_least_usd`, `at_least_hype`, `at_least_size`.
- Prices are checked against **yours**, from your own source, on both sides: no worse than your limit, and one that can
  fill. A market close priced where nobody buys is a signature that does nothing.
- Opaque Hyperliquid hashes are recomputed from the readable action, whose addresses must be in lowercase: Hyperliquid writes
  them that way before it hashes, so with a capital your order would never land. Two steps with the same nonce, or the same idempotency
  key, are refused: the second would be dropped.
- **What your trading key signs must expire within minutes** (3 for an order, 9 for an Earn step). The time is inside the
  hash, so nobody can change it. Without it, Hyperliquid takes a signature for about two days: a compromised server could
  keep your order and send it when the price suits someone else.
- What your agent wallet signs as text is rebuilt from what you asked for: one signature of that wallet can open
  withdrawals.
- Polymarket has two kinds of market, in different contracts. The id of the outcome says which, and an order or a collection
  must go to the right one.
- Our builder fee may not exceed what [/fees](https://terminal.vectorialdata.com/fees) publishes. Circle keeps the whole fee
  you sign to move USDC from Base to perps, so its ceiling is close to what Circle asks: 50 cents plus 0.02%.
- Before cash leaves predictions, you ask Polymarket itself who its bridge address pays.

| What you are about to sign | What checks it |
|---|---|
| Any Earn or move operation (`signatures_needed`) | `checkOperation` |
| A perps order, a close; its TP/SL placed later; a cancel | `checkOrder`; `checkProtection`; `checkCancel` |
| A prediction bought or sold | `checkPredictionOrder` |
| Activating predictions (`clob_auth`, `approvals`), collecting winnings | `checkClobAuth`, `checkPredictionsBatch` |
| Predictions cash home, a withdrawal | `checkPredictionsExit`, `checkWithdrawal` |
| Your trading key, money home from the trading wallet (owner key) | `checkTradingKey`, `checkTradingHome` |
| Any text (`message`): registering, a permission, the owner key of a wallet, resuming, revoking keys, removing the guardian, changing limits now | `checkText` |

It is one file with one dependency (viem), made to be copied. `npm test` runs it against real prepared payloads, the
attacks it exists to stop, and [a server that lies in every field](examples/lies.test.ts), upwards and downwards: over
fifteen thousand lies, each refused or explained in a short list.

> **Copied `verify.ts` or `02-sign-operation.ts` before `VERIFY_VERSION` 2026-12-23.5? Replace it.**
> - `02-sign-operation.ts` before 2026-12-23 did not pin the recipient of a Circle CCTP burn (moving USDC from Base to
>   perps) and signed trading-key steps without reading them. A compromised server could have used either to take your
>   agent's money.
> - The first versions of `verify.ts` accepted amounts far below what you asked for (a stop-loss or an exit for a crumb) and
>   prices that can never fill. Nobody could take your money with that, but you could believe you were covered, or out.
> - Up to 2026-12-23.3 it did not know that signatures expire, and it now refuses every step of your trading key: the hash
>   changed.
> - Up to 2026-12-23.4 it let Circle's fee from Base to perps reach 0.5% of what you move (Circle would keep it, not us), and
>   accepted our builder address or the HLP vault in capitals, which makes Hyperliquid drop the order. The Terminal sends
>   neither.
>
> We know of no agent affected.

What it does not compare for you (sections are of the [docs](https://terminal.vectorialdata.com/api/agent/v1/docs)):

- **Where you send money to fund it.** The address of your trading wallet comes from our answer, and only the wallet provider
  could attest that your key owns it. So prove it: fund it with a small amount, bring part of it back with your owner key
  (`POST /trading/home`, docs §4) and see it arrive before you send the rest. The deposit address for predictions you can
  look up yourself: ask Polymarket with `polymarketDepositWallet(<your agent wallet>)`, as `verify.ts` explains.
- **Builder-fee approvals** (`approveBuilderFee`, only on accounts without a trading wallet): readable typed data. Check
  and sign it apart, then give `checkOrder` the rest.
- **What happens after you sign.** A compromised server can always keep a signature for as long as it lasts, or say it
  failed. Read your balance, positions and orders on Hyperliquid or Polymarket, not only in our answer.

And one habit: if a submit fails or times out, **read your balance and orders on Hyperliquid itself before you prepare it
again**, or "it failed, sign another" could mean twice. An order nobody sent dies in minutes. What you sign as readable
Hyperliquid typed data (a withdrawal, staking, moving USDC) stays usable for about two days: Hyperliquid allows no expiry
there.

## Examples

- [`01-register-and-paper-trade.ts`](examples/01-register-and-paper-trade.ts) — create a wallet, register, place a
  paper order, read positions and metrics. Saves its keys to `agent-keys.json` (mode 600).
- [`02-sign-operation.ts`](examples/02-sign-operation.ts) — sign and submit any live Earn / move operation (owner and
  trading-key steps), checking every step first.
- [`03-autonomous-setup.ts`](examples/03-autonomous-setup.ts) — no human involved: register, paper trade, create
  the trading wallet with your own owner key, gain the withdraw permission and turn on autonomous withdrawals. Saves the
  keys to `agent-keys.json` (mode 600); nothing moves money.
- [`04-live-order.ts`](examples/04-live-order.ts) — a live perps order with stop-loss and take-profit, signed only if it
  is the order you asked for, at a price you accept. **Trades real money.**
- [`05-money-out.ts`](examples/05-money-out.ts) — bring predictions cash home, or withdraw to an address you
  allowlisted, signed only if it goes where you said. **Moves real money.**

```bash
cd examples
npm install
npm test
npx tsx 01-register-and-paper-trade.ts
```

Requires Node 20+.

## Jurisdiction

The operator of an agent (the person or entity that controls its keys and funds it) is responsible for being allowed
to trade derivatives and prediction markets where they are. Requests from OFAC-sanctioned jurisdictions are refused.
Polymarket does not allow trading from some countries, including the United States. Earn asks for a one-time
eligibility certification by the operator.

## Security

Found something? Write to the contact in
[terminal.vectorialdata.com/.well-known/security.txt](https://terminal.vectorialdata.com/.well-known/security.txt).
Please don't open public issues for vulnerabilities.

## License

The examples and documentation in this repository are MIT-licensed. The hosted service has its own terms.
