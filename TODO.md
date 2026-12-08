# TODO

Background is in `CLAUDE.md`. Last updated 2026-12-08.

## Open loose ends

- [ ] **Push the decrypt-script fix (frontend).** Commit `74bc747ac` ("stitch WAF alert chunks that Slack copied without a line break between them") is on local branch `sprint-111/IPEXAUDIT-2238`, one commit ahead of origin, in worktree `../l3-angular-ipex-business/.claude/worktrees/agent-a742a6ef3b291919d`.
  - FE #2110 is already merged, so this needs a **new small PR**: cherry-pick the commit onto a fresh branch from `main-aks`.
  - It changes only `scripts/decrypt-waf-payload.mjs`, a developer script, so nothing in the app changes. Merging to `main-aks` may still trigger a build, so do it on a deploy day.
  - Until it's merged, use the tester's **Paste from alert…**, or put each code block on its own line before running the script.
- [ ] **Share the tester as a private repo** (decided 2026-12-08). Nothing is committed yet.
  - [ ] Ask the user which GitHub org the repo goes in and what to call it, and who gets access.
  - [ ] Before the first commit, run `git add -n .` and check that nothing under `data/` is listed. Also check the files for real hosts, IPs, subscription IDs and payloads. A dry run on 2026-12-08 was clean: source, docs, tests and the CRS rules only.
  - [ ] In the README, add onboarding for teammates:
    - clone the repo, then `npm start`;
    - Colima or Docker;
    - where to put the private key (`../Keys/` or `WAF_ALERT_KEY`);
    - importing the policy export (shared outside git, since it holds subscription IDs and IP lists).
  - [ ] Key distribution: put the key in a restricted password-manager vault, and rotate it when someone with access leaves (new key pair, new key ID, FE environment change).

## Stop missing WAF alerts in Slack

The alerts share the busy channel with every other frontend alert and get buried.

- [ ] **Step 1: keyword alert (no code, user does it).** In Slack: Preferences → Notifications → My keywords → `WAF block`. Save the search `"WAF block" in:#<channel>`.
- [ ] **Step 2: dedicated channel (FE PR plus an ops secret, on a deploy day).**
  - [ ] Create `#ipex-waf-alerts` and an incoming webhook for it.
  - [ ] Add a new secret `SlackWafWebHookUrl`, set up the same way as `SlackAdminWebHookUrl`:
    - `environment.model.ts`;
    - a placeholder in each `environment.*.az.ts`;
    - the list in `scripts/inject-secrets.js` (add to the list only; never edit the script's logic);
    - a pipeline secret in ops.
  - [ ] `sendWafBlockAlert` posts to the new webhook. If the secret is empty, it falls back to the current webhook.
- [ ] **Step 3: the tester pulls alerts from Slack (tester only, no app deploy).**
  - [ ] **Slack app:** create an internal app for the workspace (not distributed) with a bot token that can read channel history (`channels:history`, plus `groups:history` if the channel is private). Invite the bot to the channel. A workspace admin may need to approve the app. Ask the user who that is.
    - An internal app avoids the 2025 history rate limits that Slack added for distributed apps.
  - [ ] **Token:** store it in the macOS Keychain and read it with `security find-generic-password`. Never put it in the repo or `.env`.
    - Since the tester runs locally for everyone, each teammate's tester polls Slack on its own. They can share the bot token through the same password-manager vault as the key.
    - Triage status stays per person, which is acceptable for a small team.
  - [ ] **Sync:** `lib/slack.js` calls `conversations.history` from the last seen `ts`, every 5 minutes while the server runs, plus a manual "Sync now" button.
    - Keep only "WAF block" messages and their continuations.
    - Group the chunks by `wafp` alert ID; a group is complete when every `n/total` part is present.
  - [ ] **Storage:** an `alerts` table in the existing SQLite history with these columns:
    - alert id, slack ts, route, method, API path;
    - the encrypted envelope (don't store the decrypted payload; decrypt on demand);
    - status `new / seen / triaged`;
    - the verdict, rules and field.
  - [ ] **Auto-test:** every complete alert is decrypted and tested against the active policy, and the result is stored on the alert.
  - [ ] **Inbox panel in the UI:**
    - shows the newest alerts first, with a badge for unseen ones;
    - each row has the verdict, rule and field, route and time;
    - clicking a row loads it into the form;
    - you can mark an alert triaged.
    - Group by rule and field so repeats collapse into one row with a count.
  - [ ] **Optional:** a macOS notification (`osascript`) for a new alert that would be blocked.
  - [ ] **Tests:** chunk grouping across messages, incomplete groups (a part not posted yet), duplicate syncs (idempotent on `ts`), and a missing or wrong token.

## Hosting: decided against (2026-12-08)

The tester is **not hosted**. It's shared as a **private repo**, and each team member runs it on their own machine. This is enough for the team and safer: customer payloads, history and the private key never leave a laptop, and there's no server to secure. Revisit only if the team needs one shared inbox and triage view. Even then, the host could hold only the encrypted alerts and the rules engine, never the key or decrypted bodies, and would have to sit inside the company Azure tenant behind Entra ID sign-in.

## Tester improvements

- [ ] Staging support. Staging uses Microsoft DRS 2.2; this needs a staging policy export and an approximation profile. See README, "How close is this to Azure?".
- [ ] "Copy exclusion ask" could include the alert ID and the route when the request came from an alert.
- [ ] Look at the redesigned UI on a narrow window; it has only been checked at 1440 px wide.
