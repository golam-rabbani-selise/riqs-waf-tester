# TODO

Background is in `CLAUDE.md`. Last updated 2026-12-08.

## Open loose ends

- [x] **Decrypt-script fix (frontend): dropped 2026-12-09.** FE #2114 was closed unmerged. The tester's **Paste from alert…** is the main way to decrypt alerts, and it already handles chunks that Slack copied with no separator. The frontend's `scripts/decrypt-waf-payload.mjs` still doesn't: with that script, put each code block on its own line. The unpushed fix is commit `74bc747ac` on the local branch `sprint-111/IPEXAUDIT-2238` if it's ever wanted.
- [x] **Share the tester as a private repo.** Published 2026-12-09 as https://github.com/selise-saiful-islam/waf-tester (private, under the office personal account, not the company org). The dry run before the first commit was clean: source, docs, tests and the CRS rules only.
- [ ] **Invite colleagues.** Invited so far (2026-12-09, write): `seliseshakilrana`, `srijon202`, `tahmid-selise`. All three invites are still pending until each person accepts. To add more: Settings → Collaborators, or `gh api -X PUT repos/selise-saiful-islam/waf-tester/collaborators/<user>`). On a personal-account repo, every collaborator can push. Ask the user for the usernames.
- [ ] **Key distribution:** put the private key in a restricted password-manager vault, and rotate it when someone with access leaves (new key pair, new key ID, FE environment change).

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
  - **Blocked (2026-12-09).** The workspace restricts app management to admins. A member can create an app, but its install page fails with `restricted_action`, and the user decided not to ask an admin. A test app was created and deleted the same day. Don't use the browser session token or scraping instead. For now, alerts are copied from Slack by hand: paste them into **Paste from alert…**, or give them to Claude to decrypt and sort locally.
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
