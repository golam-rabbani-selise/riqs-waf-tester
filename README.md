# RiQS WAF tester

Local WAF request testing for the RiQS workspace. Requires Node 24+ and Docker (Colima on this Mac); no npm dependencies.

## Start

Run `npm start` with Node 24+ and Docker running, then open http://127.0.0.1:7932. On the configured Mac, `../open-waf-tester.command` also starts the installed copy.

A fresh clone contains code and vendored CRS rules only. Policy exports, private keys, saved reports and History are intentionally not included. Import the correct Azure policy JSON in the app before using local-engine tests; source scanning also needs the sibling RiQS backend checkout.
The server and engines bind to 127.0.0.1. Payloads and policies remain in the gitignored `data/` directory.

## RiQS profiles

The initial `RiQS prod — global baseline` and `RiQS stage — global baseline` profiles are derived from the **generic_gateway_policy** in the supplied gateway exports, with sites `app.riqs.ch` and `riqs.selisestage.com`. The original policy rules, exclusions, and host match conditions are preserved. These are local baselines, not exports retrieved from RiQS. Their association with the actual RiQS HTTPS listeners is unverified. A listener-specific Azure policy overrides a gateway-wide policy. Import the actual RiQS export when available.

Raw Azure exports default to app.riqs.ch. For another host, wrap the policy as `{ "site": "riqs.selisestage.com", "environment": "stage", "policy": <Azure policy properties> }` before import.

The inherited engine emulates OWASP CRS 3.2 with ModSecurity and approximates Microsoft DRS 2.x with CRS 3.3.10. Its Azure compatibility adjustments were validated upstream for IPEX, not RiQS. Microsoft-specific rules, Bot Manager, IP/geo rules and rate limits are not fully evaluated. A pass is not proof of an Azure pass.

## Test RiQS requests

1. In RiQS, open Chrome DevTools → Network and reproduce the request.
2. Right-click the request → Copy → Copy as cURL (bash).
3. In this tester choose Paste cURL, select the required policies, then Test.
4. Inspect the verdict, matching rule, field and highlighted trigger. History, policy comparison and blocked-field CSV export work locally.
5. To test a complete flow, export a HAR from Network and use Batch test HAR file.

Field scan reads `../l3-netcore-riqs-business` by default; override with `RIQS_BACKEND`. Endpoint paths use `/api/business-praxismonitor/PraxisMonitorWebService`. Source extraction is best effort: it does not resolve all attribute routes or compiled types. The scan tests fields locally on a representative RiQS command path; it also probes each discovered endpoint with a harmless body. Use captured requests/HAR for exact paths and bodies, especially GraphQL and other services.

The IPEX insurance-case replay UI and API are removed in this RiQS adaptation. The upstream replay helper remains unused. Slack alert decryption requires a matching RiQS encryption envelope/private key; no RiQS alert integration or key is configured. Use cURL/HAR without a key.

## Verify

`PATH="/opt/homebrew/bin:$PATH" npm test`

Local integration smoke tests run only when the server and at least one initial global baseline engine are available; otherwise they skip. Historical IPEX acceptance cases are retained in `test/acceptance.ipex.mjs` for upstream reference and are excluded from npm test.

No Azure configuration or RiQS application code is changed by running this tool. Never commit policy exports, keys, customer payloads or history.

## Explicit live STG checks

`Live STG token…` opens an optional password field and a staging-host selector. The token stays in the input in memory and is sent only with an explicit live test; it is not saved in history, files or browser storage. Refreshing clears it. The server permits HTTPS requests only to `praxismonitor.selisestage.com` or `riqs.selisestage.com`, and only the business-praxismonitor / gqlCommand / gqlQuery API prefixes. Redirects are refused. These live tests do send the displayed payload to staging; authenticated writes can create or update staging test data. Local `Test` / `Check full payload` still use the local engines.

An identifiable Azure Application Gateway HTML 403 is labelled a confirmed WAF block. A 401 means login is required, not a successful save or complete application validation. A plain 403 without the gateway signature remains unconfirmed. Live rule IDs require gateway logs. Live responses are saved in the separate Live STG history, with the token excluded.

## Run all endpoints with the global token

History → `Run all endpoints — Live STG` previews the source-discovered POST endpoint plan and uses the token from `Live STG token…` for each request. Quick mode puts each pattern into all discovered text fields together; detailed mode changes one field at a time. Neither mode discovers GraphQL routes. Destructive / external side-effect actions and endpoints without a usable body are skipped, and are listed in the preview. The remaining authenticated create/update calls can still change staging data.

The job runs sequentially with a delay, can be paused/resumed, and pauses on an authenticated 401 or a 429. The token is held only for the running job and cleared when it stops; enter a fresh global token before resuming an expired login. Progress is checkpointed without credentials; after a server restart a matching plan can be resumed explicitly with a fresh token. Each received response is stored in `Live STG history`, including its full sent payload and redacted response, without the token. Row-wise and batch Markdown downloads are available. A network failure pauses the job and can be retried; it does not invent a response row. These live rows are distinct from local-engine History and the older saved 212-request report.

Markdown downloads include the endpoint, fields, exact content supplied and verdict. They omit full payloads, saved headers and response HTML. Full request/response data remains available in the app and JSON evidence. Quick-mode reports state that fields were tested together; they do not claim the gateway isolated one field.
