# PiSkill Syndicate

Proof-of-skill checks, escrowed Pi bounties, SHA-256 work proofs and a signed, tamper-evident trust ledger for Pioneers. The interface runs in English, Arabic and Kurdish Sorani with right-to-left layout.

One Express server serves `index.html` and the JSON API. State persists to a JSON file.

## Files

| File | Purpose |
|---|---|
| `index.html` | Complete single-file frontend |
| `server.js` | Express API, Pi Platform calls, HMAC receipts, ledger verification |
| `legal.js` | Full-page Privacy Policy, Terms and Trademark Notice (`/privacy`, `/terms`, `/trademark`) |
| `vercel.json` | Vercel routes, including `/validation-key.txt` |
| `validation-key.txt` | Pi domain validation key (also served by `server.js`) |
| `package.json` | Dependencies: express, axios, cors, dotenv, helmet, express-rate-limit |
| `.env.example` | Environment variables |
| `logo.svg` | Emblem (no Pi Network symbols) |

## Run locally

```bash
npm install
cp .env.example .env     # fill in PI_API_KEY and HMAC_SECRET
npm start                # http://localhost:3000
```

Generate the secret with `openssl rand -hex 32`. Outside Pi Browser the app runs in Sandbox Demo mode, so it works without a key. Without `PI_API_KEY`, the payment routes return 503. Without `HMAC_SECRET`, receipt and ledger routes return 503.

## Deploy on Render

1. Put the five files above in a GitHub repository, plus a `.gitignore` containing:
   ```
   node_modules/
   .env
   data.json
   data.json.tmp
   ```
2. In Render, create a **Web Service** from the repository. Runtime **Node**, build command `npm install`, start command `npm start`.
3. Under **Environment**, add `PI_API_KEY` and `HMAC_SECRET`. Do not commit either value.
4. Open `https://<your-service>.onrender.com/api/health`. It should report `piKeyConfigured: true` and `hmacConfigured: true`.
5. In the Pi Developer Portal, register your app with the Render URL and use your Pi API key from there.

**Data durability.** Render's default disk is erased on every deploy and restart, so `data.json` would reset. For data that survives, attach a Render persistent disk (paid plans) mounted at `/var/data` and set `DATA_FILE=/var/data/data.json`.

The frontend calls `Pi.init({ version: "2.0", sandbox: false })`. Set `window.PI_SANDBOX = true` before the app script to switch the SDK to its sandbox. Outside Pi Browser the app shows a banner and stays in Sandbox Demo mode.

## API

| Route | Purpose |
|---|---|
| `GET /api/health` | Key and payout status, ledger length |
| `GET /api/state` | Bounties, escrows, credentials, last 200 ledger entries |
| `POST /api/state/push` | Merge the browser's state (validated, see below) |
| `POST /api/bounties` | Validate and store a bounty, returns an HMAC receipt |
| `POST /api/escrow/transition` | Advance an escrow; needs `v`, `key`, `ts`, `nonce` |
| `POST /api/ledger/append`, `/sync` | Append signed ledger entries |
| `POST /api/auth/verify` | Confirms a Pi access token with Pi `/v2/me`, returns a signed 12-hour session token |
| `POST /api/trust/verify` | Single-use nonce required. Server co-signs a credential or proof certificate (SHA-256 + HMAC-SHA256); `mode: "verify"` re-checks one |
| `POST /api/ledger/attest` | Stateless check of ledger entries (hash + ECDSA), returns HMAC receipts |
| `POST /api/receipts/verify` | Constant-time check of one receipt, or up to 100 via `items` |
| `POST /api/payments/approve`, `/complete` | Pi SDK server-side approval and completion |
| `POST /api/payments/incomplete` | Recovery for payments found by `Pi.authenticate` |
| `POST /api/payments/payout` | Server-to-user payout (disabled by default) |
| `POST /api/referral/hit` | Count a referral code |

## Protocol

Escrow states follow one path: `OPEN → PI_LOCKED → PROOF_SUBMITTED → BUYER_REVIEW → VERIFIED_RELEASED`, with `DISPUTE_OPEN → JURY_RESOLVED` as the arbitration branch. `PROOF_SUBMITTED` may also release directly.

- Trust: `T = min(1000, 100 + 120·C + Σ(50 / √n) + A)`. C is unique skill credentials, n counts deals with one counterparty, A is the arbitration adjustment.
- Solvency: `Solvency = (Locked_Pi / Committed_Escrow_Pi) × 100%`.
- Ledger: `H_i = SHA256(H_{i-1} || payload_i || sig_ECDSA)`. The browser hashes `prev|nonce|time|event|state digest` and signs the hash with ECDSA P-256.

### Why wash trading does not pay

Let g(n) = 50/√n be the points for the nth released deal with one counterparty. Because 1/√x is decreasing, Σ g(1..N) ≤ 50 + 50·2(√N − 1) = 100√N − 50. Earning P points from one partner therefore needs at least ((P + 50) / 100)² deals: 13 for 300 points, 31 for 500. Every deal costs at least the 0.1 Pi listing fee plus a 0.5% protocol treasury fee, so the cost of a farmed score grows with the square of the score. Spreading the ring over k partners cuts the deal count by about k, but each partner must be a separate Pi account. PiSkill does not verify identity itself.

## Security model

- **Settlement:** Pi payments are approved and completed server-side through the Pi Platform API using `PI_API_KEY`.
- **Client attestation:** SHA-256 digests of delivered work, and an ECDSA P-256 signature on every ledger entry. `/api/ledger/*` recomputes each hash, checks the chain link and verifies the signature.
- **Server receipts:** HMAC-SHA256 with `HMAC_SECRET`, compared with `crypto.timingSafeEqual`.
- **Replay and ordering:** single-use nonces, idempotency keys, strictly increasing timestamps per escrow, and monotonic ledger times.
- **State guards:** `/api/state/push` rebuilds every record from validated fields. A new escrow may only enter as `PI_LOCKED`, an existing one may only keep its state or take a legal successor, and its amount is fixed after creation.
- **HTTP:** Helmet headers with a strict Content-Security-Policy (allows `https://sdk.minepi.com`, `https://*.minepi.com` and `https://minepi.com`), `frame-ancestors` limited to self and minepi.com, `express-rate-limit` (120 requests per minute per address, 30 on auth, trust and payment routes), input scrubbing, 256 KB body limit, generic JSON errors with no stack traces, atomic fsync'd writes to the state file. On Vercel the state file lives in `/tmp` and resets on cold starts.
- **Secrets:** read only from environment variables. The app never asks for a wallet passphrase.

## Known limitations

- **No user authentication.** The API does not identify callers. `/api/state/push` is validated but open, so any client can add bounties, and the state file is shared by everyone using the deployment. This is demo-grade, not a multi-tenant production design.
- **Payouts do not move Pi yet.** `/api/payments/payout` creates the app-to-user payment record. Pi only moves after the app wallet signs and submits the Stellar transaction and the server completes the payment, which needs a Stellar library and a wallet secret that this project does not include. The route stays disabled unless `ENABLE_PAYOUTS=true`, and even then it enforces a per-payout cap and refuses payouts above the total of completed payments received.
- **Escrow release is simulated** in the browser. Pi is not held by a contract.
- **Ledger anchoring.** The server ledger starts at the first signed entry it receives. If a user resets local data, their new chain no longer links to the stored one and the server rejects those entries with 409. The browser ledger keeps working.
- Verification is tamper-evident, not tamper-proof.
- Pi, Pi Network and the Pi logo belong to their owners. This project is independent and not endorsed by the Pi Core Team.

## License

MIT. © 2026 PiSkill Syndicate Contributors
