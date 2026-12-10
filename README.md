# waf-tester

Local tool that tells you which Azure Application Gateway WAF rules a request would trip in IPEX production and staging, and keeps a searchable history.

Import several policy exports (prod, stage, older versions) and tick the ones to test against: every test runs against all ticked policies at once and shows, per policy, whether it blocks and which rule fired on which field.

- **Prod** (OWASP CRS 3.2): the real CRS 3.2.3 rules in ModSecurity 2.9, configured from the actual Azure policy export: disabled rules, field exclusions, paranoia level 1 (plus the PL2 rules Azure is known to run, see below), anomaly threshold 5.
- **Stage** (Microsoft DRS 2.2): approximated with CRS 3.3.10 at paranoia level 2, minus the rules the export lists as disabled and two PL2 rules that real stage doesn't block on (942130, 932200). Checked against real stage on 2026-12-09: 26 of 26 probes agree. Results are still marked **approximate**.

Azure custom rules are evaluated in Node.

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
npm start                     # UI + API on http://127.0.0.1:7932; starts one ModSecurity engine per ticked policy (127.0.0.1:8933 and up)
```

Then use **Import policy JSON…** in the UI, once for prod and once for stage. Or import from the command line:
`node server.js --import ~/Downloads/Waf-rules/prod_app.ipex.ch_waf_ruleset.json --name prod`

## Use

1. Paste the method, the path, and the body (usually JSON), then press **Test**.
   Quicker: **Paste cURL…**. In Chrome DevTools → Network, right-click the blocked request → *Copy as cURL (bash)*. The form fills in the method, URL, headers and body.
2. The result shows:
   - Across policies: **BLOCKED BY stage** (or *by all N policies*, or *passes all*), then a table with each policy's verdict, score and the rules that fired, with their fields.
   - Per policy: the anomaly score against the threshold, and each matched rule: its ID (linked to the rule source), message, field and matched text.
   - Which custom rules matched.
3. Each matched rule shows the field value with the **exact trigger highlighted**. It also shows a **what-if**: whether an exclusion for that field would make the request pass.
4. **Try fixes** tests safe variants of the trigger live: `&` → `and`, line break → space, capitalised words, and so on. It shows which variants clear the rule. Use it to understand the trigger, or to choose between asking for an exclusion and changing the frontend input.
5. **Paste from alert…** takes a frontend WAF block alert from Slack (IPEXAUDIT-2238). Paste the alert's *Encrypted payload* code blocks (copying the whole message works too; a large alert comes as several messages, so copy all of them, in any order) and press **Fill form and test**. The payload is decrypted on this machine with the private key at `../Keys/waf-alert-private.pem`, or the path in `WAF_ALERT_KEY` (`WAF_ALERT_KEY=/path/key.pem npm start`). Without the key, paste the output of the frontend's `scripts/decrypt-waf-payload.mjs` instead. Bodies that were JSON-stringified, and escaped copies (`{\"method\":...}`), are unwrapped. The alert has no headers, so the default browser headers are used.
6. **Copy exclusion ask** puts a ready-made exclusion request for DevSecOps on your clipboard.
7. **Batch test HAR file…** tests every XHR/fetch call in a HAR against the ticked policies and lists the ones that would be blocked. To record one: Chrome DevTools → Network → *Save all as HAR*. Record a full user flow on staging or locally before a release to catch WAF blocks before clients do. The HAR's Cookie and Authorization values are masked.
8. History shows each request's verdict under every policy it was tested against. Filter by rule family (932 command injection, 941 XSS, …), endpoint, verdict, the policy the verdict is under, date and free text. Click a row to load it back into the form. The table is paged (25–200 rows).
9. **Export blocked fields…** takes the blocked requests in the current history filter and groups them by policy, rule and field. For each group it shows how many requests, which endpoints, and the exclusion to ask for (for example `Exclude rule 932100 for RequestArgNames Equals "CasePayload.PolicyHolderInfo.InspectorRemarks"`). Download it as CSV or copy it as text for DevSecOps. It holds no payload values, matched text or labels; send examples by DM if they ask.
10. **Replay prod cases…** reads insurance cases last updated in a date range (up to 3 months) from prod with your own login: paste a "Copy as cURL" of any `business-pcx` request, or a bearer token. It uses read-only `PCXQuery/GetInsuranceCase` queries, 20 cases at a time with a pause between pages. It rebuilds the `ProcessCaseInfo` body the case edit screen would send (`lib/replay.js`) and tests it against the ticked policies. Only blocked cases are kept in history, labelled `Replay <from>..<to>: case <report number>`; passing ones are only counted. The login stays in memory; if it expires, paste a fresh one and **Resume**. The rebuilt body keeps nested parts as stored, so it can carry a few fields the form would drop; the free-text fields the WAF reacts to are the same.
11. **Temporary exclusions in the tester.** In the export dialog, **Exclude these temporarily on <policy>** adds the blocked rule/field pairs in the current filter to that policy's engine only. They are not in Azure. A replay then shows only new pairs, instead of the same few on every case. Rules whose field the engine can't name (chained ones like 932200) are excluded as a whole. The pairs stay in the export, marked "excluded in tester", so they remain part of the ask to DevSecOps. See or remove them under **Policies**.
12. **Field scan…** puts 26 ordinary but risky inputs into every user-typed field of **every POST endpoint** and tests them against the ticked policies on the local engines. Examples: rich text with `ü` or `style=`, `|` lists, bracket pairs, `(neu).pdf`, `-->`, `>(…)`, `& more`, links, `5'000`. It shows which rule blocks which field even when no real request has had that text yet.
    - **Where the fields come from:** `lib/endpoints.js` reads the backend source (`../l3-net-ipex-business`, or `IPEX_BACKEND`). It takes each controller's `[HttpPost]` actions and their `[FromBody]` class, and expands the properties (nested classes, lists, base classes, `[JsonProperty]`) into JSON field paths. Types from compiled DLLs (e.g. `InsuranceCase`) can't be expanded, so fields from saved requests are added too (paths only). Ids, dates, enum codes and keys like `*Type` are skipped.
    - **One test per field name:** Azure exclusions match field names on any path, so each name is tested once and mapped back to the endpoints that carry it. Each endpoint also gets one harmless request, to catch paths a custom rule blocks whatever the content.
    - **Output:** a field × input grid (P = prod, S = stage) with a filter by field or endpoint, and a CSV with one row per policy, rule and field, the endpoints, and the exclusion to ask for. The report is saved in `data/fieldscan.json`.
    - **Search boxes:** `FilterString` carries user search text inside Mongo syntax (`{'PolicyHolderInfo.Name': /Müller/i}`). Real query shapes pass, but the search term itself can block (`& more`, `>(…)` on prod and stage; `ü` before `>` and `-->` on stage). Checked against real stage on 2026-12-09.

### Policies
**Test against** (top right) opens the policy list. Tick the policies every test should run against; each ticked policy gets its own local engine (a container, started on tick and stopped on untick). Rename a policy there (prod, stage, prod 18 Nov…), or delete an unticked one with its results.

### When DevSecOps changes the rules
1. Import the new export. Each export is stored as a version (date, etag, hash). The new version is ticked and the older version of the same policy is unticked; it stays in the list.
2. **Compare policies…** lists exactly what changed between two exports: rules disabled or enabled, exclusions and custom rules added, removed or changed, and settings. **Effect on saved requests** runs every saved request against both and lists which are now **newly blocked**, **newly passing**, or matched different rules.
3. **Re-run history against ticked policies** refreshes every saved request's verdicts.

### Tests
```bash
npm test     # unit tests (custom rules, policy generation) + live acceptance cases (needs npm start with prod ticked)
```
Run them after each import. The acceptance cases use the confirmed production blocks (`Partner & more details` → 932100, among others). The stage cases run when a stage policy is ticked.

## Data handling

- `data/` holds the policy exports, the history database and the engine logs. It is **gitignored** and readable only by your user (`0700`).
  - Policy exports contain subscription IDs, IP allow-lists and gateway names.
  - History contains whatever text you paste, which may be customer data.
- `Authorization` and `Cookie` header values are masked before testing and saving.
- The engines' audit logs leave out request bodies, and Docker logging is turned off for their containers.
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
- **Stage is an approximation.** Microsoft DRS 2.x is built on CRS 3.3 but adds and changes rules, and no public ruleset reproduces it. The tester runs CRS 3.3.10 at paranoia level 2 and removes the rules the export lists as disabled. Evidence: with no overrides in the stage policy, Azure still lists 45 of the 49 PL2 rules as disabled (DRS defaults), so the rest run. DRS has no PL3/PL4 rules and no 913 group. Microsoft's own rules (99xxxxx, MS-ThreatIntel) aren't evaluated. Stage results are marked **approximate** and have at most medium confidence. CRS 3.3 is also stricter in places, for example 932110 fires on `& More`.
- **Stage was checked against the real gateway on 2026-12-09.** Probe bodies were POSTed to `ProcessCaseInfo` on `ipex-audit-center.selisestage.com` **without a login**: the WAF judges the request first (403 page = blocked), and anything that passes gets 401 from the backend, so nothing is saved. Findings:
  - The only PL2 rules the export leaves on are 942130 and 932200, and real stage doesn't block on either (`foo = foo`, `<p>Zeile eins</p>`, `Offerte: 5'000 CHF/Monat` all pass). They are listed in `inactiveRules` for the `drs2` profile.
  - PL1 rules block as in CRS (942100, 932100, 941210, 930100, 941100/941160 on `style=` attributes).
  - **941310 is real and matters for German text:** `ü` followed later by `>` (e.g. `<p>Prüfung</p>`) is blocked, because the UTF-8 bytes of `ü` look like an old US-ASCII XSS trick. Stage already excludes it for many fields; any other free-text field with rich text is at risk.
  - 26 of 26 probes give the same verdict in the tester. To re-check after a policy change, rerun the same kind of probes; never send real case data to stage.

## Layout

```
vendor/crs-3.2.3/      OWASP CRS v3.2.3 rules (Apache-2.0), for prod (Azure CRS 3.2)
vendor/crs-3.3.10/     OWASP CRS v3.3.10 rules (Apache-2.0, from the engine image), for stage (Microsoft DRS 2.x)
lib/policy.js          Azure export -> ModSecurity config per policy (profile, CRS groups, paranoia level, disabled rules, exclusions, settings) + import report
lib/custom-rules.js    Azure custom-rule evaluator
lib/alert.js           decrypts pasted Slack WAF alerts (RSA-OAEP + AES-GCM) with the local private key
lib/engine.js          one container per policy (pinned owasp/modsecurity-crs 3.3 LTS image, ModSecurity 2.9 on Apache, the policy's CRS mounted over it); sends requests, reads the JSON audit log, restarts/validates
server.js              API, SQLite history (node:sqlite), policies (tick, rename, delete), multi-policy testing, re-run + diff
data/engine/p<id>/     generated config per policy; data/logs/p<id>/ its audit log
public/index.html      the UI (no build step)
```
