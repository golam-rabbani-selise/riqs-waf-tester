# waf-tester: context for agents

Read this first, then `README.md` (how the tool works and its layout) and `TODO.md` (what to pick up next).

## Why this exists

IPEX production (`app.ipex.ch`) sits behind an Azure Application Gateway WAF:
- CRS 3.2, paranoia level 1, anomaly threshold 5;
- 128 KB body inspection;
- the policy is owned by DevSecOps.

Legitimate user input is sometimes blocked, for example `Partner & more details` trips 932100. A blocked request gets a 403 from the gateway before it reaches the backend, so the backend never sees it. This tool replays a request against the real CRS 3.2.3 rules and the real policy export, locally, to tell you which rule fired on which field. You can then either ask DevSecOps for an exclusion or change the input in the frontend.

## How blocked requests reach this tool (ticket IPEXAUDIT-2238)

**Detection in the frontend.** The Angular frontend detects WAF 403s: Azure's HTML 403 page, not an API 403. Repo: `../l3-angular-ipex-business`. Files:
- `src/app/shared/utils/waf-block.util.ts` detects the WAF 403 and marks it.
- `src/app/shared/utils/waf-payload-crypto.util.ts` builds and encrypts the payload.
- `src/app/shared/services/slack-notification.service.ts` sends the alert.

**Encryption.**
- The request (method, URL, body; no headers) is encrypted in the browser: RSA-OAEP-256 wraps an AES-256-GCM key.
- Envelope v2: `{v:2,kid,alg,zip:"gzip",key,iv,ct}`. v1 (no gzip) is still accepted.
- The public key and key ID (`WafAlertPublicKey`, `WafAlertKeyId: 'waf-2026-12'`) are in `environment.prod.az.ts` and `environment.stg.az.ts`.

**Fallbacks when the payload is large.** These are tried in order:
1. Base64 values of 1024 or more characters are replaced with placeholders, e.g. `[base64, N chars]`.
2. The payload is split across up to 5 Slack messages.
3. Only if it still doesn't fit is the body cut. The tester then shows **INCOMPLETE**, because a cut body can hide the trigger.

**Slack alert format.**
- The alert is posted through the frontend's shared Slack webhook (`SlackWebHookUrl`, resolved per domain), so it lands in the busy alerts channel.
- Each message is headed "WAF block" (later parts: "WAF block (continued)").
- The payload sits in code blocks of the form `wafp <6-char alert id> <n>/<total> <data>`.
- Slack sometimes copies consecutive code blocks with **no separator** (`…abcwafp 0k4x0w 2/2 …`). The stitcher in `lib/alert.js` ends a chunk where the next `wafp` tag begins.

**Decryption.**
- Here: `lib/alert.js` with the private key at `../Keys/waf-alert-private.pem` (3072-bit, key ID `waf-2026-12`), or the path in `WAF_ALERT_KEY`.
- In the frontend repo: `scripts/decrypt-waf-payload.mjs` does the same from the command line, but it fails on chunks that Slack copied with no separator; put each code block on its own line first. The fix (FE #2114) was closed unmerged on 2026-12-09, because the tester is the main way to decrypt.

**Shipped in the frontend:** FE #2109 (detection and alert) and FE #2110 (gzip, chunking, field list dropped). Both are merged and deployed to prod.

## Hard rules

- **Customer data stays on this machine.** Decrypted payloads, history and policy exports live in `data/` (gitignored, 0700). Never send them to a third-party service (no CRS Sandbox, no Coraza Playground, no LLM APIs, no agy). Never paste them into the repo, Slack or Jira.
- **The private key** (`../Keys/waf-alert-private.pem`) never goes into a repo, Slack, Jira or a prompt.
- **The tester is local-only.** It listens on `127.0.0.1`, and the Host-header guard in `server.js` must stay (it stops DNS rebinding). The UI must not load external resources (CDN, fonts).
- **No npm dependencies.** Use Node 24 built-ins only (`node:sqlite`, `node:test`, `node:crypto`).
- **Git:** the remote is the private repo https://github.com/selise-saiful-islam/waf-tester, owned by the user's office personal account, not the company org.
  - The user's default `gh` account is the personal one. This folder sets `credential.https://github.com.username selise-saiful-islam`, so git push and pull already use the office account.
  - For `gh` commands, prefix `GH_TOKEN=$(gh auth token --user selise-saiful-islam)`.
  - Commit or push only when the user asks. Never add Claude attribution to commits.
- **Frontend repo rules** (`../l3-angular-ipex-business/AGENTS.md`, `GUARDRAILS.md`):
  - Branch as `sprint-{n}/{TICKET}`; never commit to `main-aks`; never force-push.
  - Jira is write-only: post the PR URL only, never read issues or comments.
  - Write PR numbers as "FE #n", "BE #n" or "ops #n".

## Running and checking

- **Start:** `npm start`. The UI and API run on http://127.0.0.1:7932. Each ticked policy gets its own ModSecurity engine (Docker via Colima), named `waf-tester-<server port>-p<policy id>`, on 127.0.0.1:8933 and up.
  - Policies (since 2026-12-09): prod is OWASP CRS 3.2 (`vendor/crs-3.2.3`, exact); stage is Microsoft DRS 2.2, approximated with `vendor/crs-3.3.10` at PL2 minus 942130/932200 (profile `drs2` in `lib/policy.js`; checked against real stage on 2026-12-09, see README).
  - To run a second copy on another port: `PORT=7933 ENGINE_PORT_BASE=8953 WAF_ALERT_KEY=… node server.js`.
- **Tests:** `node --test` (47 tests at last run). `test/acceptance.test.mjs` needs the server running with prod ticked; its stage cases run when stage is ticked.
- **UI checks:** use the Playwright in `../l3-angular-ipex-business/node_modules/playwright` with a headless Chromium. The redesign was checked this way: paste a real alert, Fill form and test, expect WOULD BLOCK 941110.
- **UI history:** `public/index.html` was redesigned on 2026-12-08 (generated by agy Gemini 4 Hydrogen xhigh and reviewed). The previous page is at `data/index.pre-redesign.html`. The parser functions (`shellWords`, `parseCurl`, `alertBody`, `parseDecrypted`, `closeJsonPrefix`) were kept byte-for-byte; keep it that way unless you're fixing a bug.
