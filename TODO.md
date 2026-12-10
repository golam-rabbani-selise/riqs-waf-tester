# TODO

Background is in `CLAUDE.md`. Last updated 2026-12-09.

## State on 2026-12-09

- **Ticked policies:** `prod` (the export DevSecOps (Kawser) shared on 09 Dec, `3769aefb`, replacing the 18 Nov export, which is kept as `prod 18 Nov`) and `stage` (`waf-agw-dev-stg-apps`, 09 Dec). It has 56 field exclusions (was 47), including today's `Contains "Remark"` → 932100/932105 and `Contains ".Link"` → 931130. Today's 7 `ProcessCaseInfo` payloads pass on it, matching prod. The acceptance tests were updated for it.
- **The tester now runs rule 931130** (PL2 in CRS, but Azure runs it): see README, "How close is this to Azure?".
- **Reported and closed today** (`SELISEdigitalplatforms/blocks-issue-tracker`; endpoint and time only, payload by DM):
  - #12481 `ProcessCaseInfo`: 932100 on `InspectorRemarks`. A company name containing "& more" was in a rich-text field, which saves it as `&amp; more`. The 07 Dec exclusions only covered the plain company-name fields. Fixed by `Contains "Remark"`.
  - #12483 `UpsertApprovedAuditScopeCondition`: 931130 on the Confluence links in `GeneralCondition.Link1/2` and `CaseTypeDrivenScope.Link1/2`. Fixed by `Contains ".Link"`.
- **Watch:** other rich-text fields will hit 932100 whenever they contain "& <Unix command word>", because the editor saves `&` as `&amp;`. They need exclusions field by field, unless the frontend stops encoding `&`.

## Open loose ends

- [x] **Decrypt-script fix (frontend): dropped 2026-12-09.** FE #2114 was closed unmerged. The tester's **Paste from alert…** is the main way to decrypt alerts, and it already handles chunks that Slack copied with no separator. The frontend's `scripts/decrypt-waf-payload.mjs` still doesn't: with that script, put each code block on its own line. The unpushed fix is commit `74bc747ac` on the local branch `sprint-111/IPEXAUDIT-2238` if it's ever wanted.
- [x] **Share the tester as a private repo.** Published 2026-12-09 as https://github.com/selise-saiful-islam/waf-tester (private, under the office personal account, not the company org). The dry run before the first commit was clean: source, docs, tests and the CRS rules only.
- [ ] **Invite colleagues.** Invited 2026-12-09 (write): `seliseshakilrana` (accepted), `srijon202` and `tahmid-selise` (pending); `golam-rabbani-selise` invited 2026-12-10 (pending). To add more: Settings → Collaborators, or `gh api -X PUT repos/selise-saiful-islam/waf-tester/collaborators/<user>`). On a personal-account repo, every collaborator can push. Ask the user for the usernames.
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

- [x] **Multi-policy testing and stage support (2026-12-09).** Every test runs against all ticked policies (prod, stage, older versions), each in its own engine, and shows which policy blocked on which rule and field. Stage (`waf-agw-dev-stg-apps`, Microsoft DRS 2.2, 103 exclusions) is approximated with CRS 3.3.10 at PL2; see README, "How close is this to Azure?".
  - Facts from DevSecOps (09 Dec): `ipex-audit-center.selisestage.com` has its own listener policy, shared with dinajpur, dss, freesignature and jashore. The generic `waf-agw-dev-stg` now only applies to port 80.
  - Stage doesn't have today's `Remark` (932100/932105) or `.Link` (931130) exclusions yet; DevSecOps will add them separately. The tester shows it: a rich-text remark with "&amp; more" passes prod and blocks stage. Re-import the stage export once they've added them.
- [x] **Check the stage approximation against real stage blocks (2026-12-09).** Probed real stage without a login: 942130 and 932200 don't block there (now off in the tester), PL1 rules and 941310 do. 26/26 probes agree. See README.
- [ ] "Copy exclusion ask" could include the alert ID and the route when the request came from an alert.
- [ ] Look at the redesigned UI on a narrow window; it has only been checked at 1440 px wide. At 820 px the history filters overflow to the right.
