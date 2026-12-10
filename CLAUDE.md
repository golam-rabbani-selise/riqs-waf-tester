# RiQS WAF Tester: agent context

Read README.md for setup, features and limits, and TODO.md for remaining work.

## Scope

This is a RiQS adaptation of the private upstream waf-tester project. Default backend: ../l3-netcore-riqs-business (override RIQS_BACKEND). Local server: 127.0.0.1:7932. No npm dependencies; use Node 24+ built-ins. The IPEX case-replay UI/API is removed; unused upstream helpers and historical tests remain for reference.

## Data and credentials

- Keep data/, policy exports, keys, payloads, reports and database files local and gitignored.
- Never place a real token, private key or customer payload into code, documentation, tests, issues or chat.
- The global token is used only in memory for explicit live requests/jobs. Never persist it in History, checkpoints, browser storage or logs.
- Maintain localhost binding and the Host-header guard. Do not expose this tool publicly.
- Live tests permit only the two explicit RiQS staging hosts; retain TLS verification and redirect refusal. Do not add production hosts implicitly.
- Authenticated create/update tests can mutate staging data. Preserve plan preview, conservative exclusions, pause/resume and token-expiry handling.

## Results

- Local baseline profiles derived from generic gateway exports are not confirmed RiQS listener exports. DRS emulation is approximate.
- A live 401 means login required, not an application pass. Confirm a WAF 403 only with the gateway HTML signature. Gateway rule IDs require logs.
- Quick batch mode changes fields together and cannot isolate a culprit. Detailed mode changes one field at a time.
- Markdown reports show endpoint, field, exact supplied content and verdict; omit full payloads and response HTML. The app can show full sent data locally.

## Git and verification

- Commit/push only when requested. Follow workspace Git branch preferences where present. Do not add AI attribution.
- Run npm test; local integration smoke cases skip when no matching running baseline engine is configured.
- Do not start an authenticated live batch merely to test a UI change. Preserve existing batch progress before restarting the server.
- Vendored CRS rules and licenses are retained from upstream; avoid unrelated vendor edits.
