# waf-tester

Local tool that tells you which Azure Application Gateway WAF rules a request would trip in IPEX production, and keeps a searchable history.

It runs the real OWASP CRS 3.2.3 rules (the version prod uses) in ModSecurity 2.9, configured from the actual Azure policy export: disabled rules, field exclusions, paranoia level 1 (plus the PL2 rules Azure is known to run, see below), anomaly threshold 5. Azure custom rules are evaluated in Node.

Everything runs on `127.0.0.1`. Payloads never leave your machine.

## Setup (once)

Requirements: Docker (Colima or Docker Desktop) and Node 24+. There are no npm dependencies.

```bash
git clone https://github.com/selise-saiful-islam/waf-tester.git
cd waf-tester
```

Two things are not in the repo. Ask the repo owner for them:
- **The policy export:** the Azure WAF policy JSON. It holds subscription IDs and IP allow-lists, so it's shared outside git. Import it once the tester is running (see below).
- **The alert private key:** only needed to decrypt Slack WAF alerts. Save it as `../Keys/waf-alert-private.pem` (next to this folder), or start with `WAF_ALERT_KEY=/path/key.pem npm start`. Set `chmod 600` on it, and never commit it or post it anywhere.

```bash
npm start                     # UI + API on http://127.0.0.1:7932; starts the ModSecurity engine (127.0.0.1:8932) if it isn't running
```

Then use **Import policy JSON…** in the UI. Or import from the command line:
`node server.js --import ~/Downloads/Waf-rules/prod_app.ipex.ch_waf_ruleset.json`

## Use

1. Paste the method, the path, and the body (usually JSON), then press **Test**.
   Quicker: **Paste cURL…**. In Chrome DevTools → Network, right-click the blocked request → *Copy as cURL (bash)*. The form fills in the method, URL, headers and body.
2. The result shows:
   - **WOULD BLOCK** or **WOULD PASS**, with the anomaly score against the threshold.
   - Each matched rule: its ID (linked to the rule source), message, field and matched text.
   - Which custom rules matched.
3. Each matched rule shows the field value with the **exact trigger highlighted**. It also shows a **what-if**: whether an exclusion for that field would make the request pass.
4. **Try fixes** tests safe variants of the trigger live: `&` → `and`, line break → space, capitalised words, and so on. It shows which variants clear the rule. Use it to understand the trigger, or to choose between asking for an exclusion and changing the frontend input.
5. **Paste from alert…** takes a frontend WAF block alert from Slack (IPEXAUDIT-2238). Paste the alert's *Encrypted payload* code blocks (copying the whole message works too; a large alert comes as several messages, so copy all of them, in any order) and press **Fill form and test**. The payload is decrypted on this machine with the private key at `../Keys/waf-alert-private.pem`, or the path in `WAF_ALERT_KEY` (`WAF_ALERT_KEY=/path/key.pem npm start`). Without the key, paste the output of the frontend's `scripts/decrypt-waf-payload.mjs` instead. Bodies that were JSON-stringified, and escaped copies (`{\"method\":...}`), are unwrapped. The alert has no headers, so the default browser headers are used.
6. **Copy exclusion ask** puts a ready-made exclusion request for DevSecOps on your clipboard.
7. **Batch test HAR file…** tests every XHR/fetch call in a HAR against the active policy and lists the ones that would be blocked. To record one: Chrome DevTools → Network → *Save all as HAR*. Record a full user flow on staging or locally before a release to catch WAF blocks before clients do. The HAR's Cookie and Authorization values are masked.
8. History can be filtered by rule family (932 command injection, 941 XSS, …), endpoint, verdict, policy version, date and free text. Click a row to load it back into the form.

### When DevSecOps changes the rules
1. Import the new export. Each export is stored as a version (date, etag, hash), and the engine restarts with it.
   **Compare policies…** lists exactly what changed between two exports: rules disabled or enabled, exclusions and custom rules added, removed or changed, and settings.
2. Press **Re-run history against active policy**. You'll see which saved requests are now **newly blocked**, which are **newly passing**, and which matched different rules.
3. Switch back to any earlier version from the Policy dropdown.

### Tests
```bash
npm test     # unit tests for the custom-rule logic + live acceptance cases (needs npm start + engine running)
```
Run them after each import. The acceptance cases use the confirmed production blocks (`Partner & more details` → 932100, among others).

## Data handling

- `data/` holds the policy exports, the history database and the engine logs. It is **gitignored** and readable only by your user (`0700`).
  - Policy exports contain subscription IDs, IP allow-lists and gateway names.
  - History contains whatever text you paste, which may be customer data.
- `Authorization` and `Cookie` header values are masked before testing and saving.
- The engine's audit log leaves out request bodies, and Docker logging is turned off for the container.
- The server only answers requests addressed to `127.0.0.1` or `localhost`, so a web page can't read history or decrypt alerts through DNS rebinding.
- **Purge** deletes old history and runs `VACUUM`, so the deleted text is really gone from disk.
- Don't paste real payloads into public tools such as the CRS Sandbox or the Coraza Playground. Use this tool instead.

## How close is this to Azure?

Most results will match production exactly: the common hits are the standard CRS command-injection, XSS and RFI rules, and exclusions are applied from the real policy. Some cases can still differ:

- **Paranoia level:** Azure runs PL1 plus at least one rule CRS tags PL2: **931130** (RFI: off-domain link), which blocks any field holding a link to another domain. The tester runs PL1 plus the rules in `AZURE_PL2_RULES` (`lib/policy.js`); every other PL2+ rule is off. Found on 2026-12-09: a real block on two link fields passed in the tester until 931130 was added. The evidence is the prod policy's many 931130 exclusions. If prod blocks something the tester passes, check whether another PL2 rule is involved, and add it to the list when the policy has exclusions for it.
- **Engine:** Azure runs CRS 3.2 on Microsoft's own engine, not ModSecurity, so regex and transformation edge cases can differ.
- **Rules not tested:** Microsoft Bot Manager rules, Known-CVE rules (800xxx), rate limits and custom rules based on client IP or geo. The result lists these under "Not evaluated".
- **Exclusion matching:** selectors are assumed to match case-insensitively and regardless of array position. The tool turns `a.b` into a match on ModSecurity's `a.a.b` naming for arrays.
- **Case in custom rules:** string matches are case-sensitive by default. If the other reading would give a different result, the rule shows as **ambiguous**. Example: rule `XSS`, which matches `scRipt`.
- **Large bodies:** Azure only inspects the first 128 KB of a body. Larger bodies get a low-confidence note.
- **Header-dependent rules:** 911 and 920 rules depend on headers. The default headers imitate Chrome, and real traffic may differ.
- **Staging is not supported yet.** Staging uses Microsoft DRS 2.2, which no public CRS version reproduces. It needs a staging JSON export and an approximation profile.

## Layout

```
docker-compose.yml     pinned owasp/modsecurity-crs 3.3 LTS image (ModSecurity 2.9, Apache), CRS 3.2.3 mounted over its rules
engine/setup.conf      loads only the CRS groups Azure runs (request side) + generated policy files
vendor/crs-3.2.3/      OWASP CRS v3.2.3 rules (Apache-2.0)
lib/policy.js          Azure export -> ModSecurity config (disabled rules, exclusions, settings) + import report
lib/custom-rules.js    Azure custom-rule evaluator
lib/alert.js           decrypts pasted Slack WAF alerts (RSA-OAEP + AES-GCM) with the local private key
lib/engine.js          sends requests to the engine, reads the JSON audit log, restarts/validates
server.js              API, SQLite history (node:sqlite), policy versions, re-run + diff
public/index.html      the UI (no build step)
```
