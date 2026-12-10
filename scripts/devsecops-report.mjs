// Builds a shareable WAF report for DevSecOps from the tester's own results: the field scan (data/fieldscan.json),
// the blocked cases a prod replay kept in history (rule and field names only), and the stage checks.
// The report holds no customer data: no payload text, no matched values, no case numbers, no labels.
// Usage: node scripts/devsecops-report.mjs [--tested 3753 --from 2026-10-07 --to 2026-11-06]
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (name, dflt) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : dflt; };
const REPLAY = { tested: Number(arg('tested', 3753)), from: arg('from', '2026-10-07'), to: arg('to', '2026-11-06') };
const today = new Date().toLocaleDateString('sv-SE');

const db = new DatabaseSync(join(ROOT, 'data', 'waf-tester.db'), { readOnly: true });
const scan = JSON.parse(readFileSync(join(ROOT, 'data', 'fieldscan.json'), 'utf8'));
const policies = db.prepare('SELECT * FROM policies WHERE selected = 1 ORDER BY env').all();
const pol = env => policies.find(p => p.env === env);

// ---- replay: blocked cases per policy, rule and field (names only) ----
const runs = db.prepare(`SELECT q.id, r.policy_id, r.result_json FROM requests q
    JOIN runs r ON r.id = (SELECT MAX(id) FROM runs WHERE request_id = q.id AND policy_id = r.policy_id)
    WHERE q.label LIKE 'Replay %' AND r.verdict = 'block'`).all();
const replay = {};
for (const env of ['prod', 'stage']) {
    const p = pol(env);
    const mine = runs.filter(r => r.policy_id === p.id);
    const byField = new Map();
    const byRule = new Map();
    for (const r of mine) {
        const res = JSON.parse(r.result_json);
        for (const m of res.managed.filter(m => m.score > 0)) {
            const field = (m.selector || (m.variable?.startsWith('ARGS') ? m.variable.slice(5) : '(whole request)')).replace(/^CasePayload\./, '') || '(whole request)';
            (byField.get(field) ?? byField.set(field, { cases: new Set(), rules: new Set() }).get(field)).cases.add(r.id);
            byField.get(field).rules.add(m.id);
            (byRule.get(m.id) ?? byRule.set(m.id, { msg: m.msg, cases: new Set() }).get(m.id)).cases.add(r.id);
        }
    }
    replay[env] = { cases: mine.length, byField, byRule };
}

// ---- field scan ----
const PAT = Object.fromEntries(scan.patterns.map(id => [id, id]));
const patMeta = (await import(join(ROOT, 'lib', 'fieldscan.js'))).PATTERNS;
const label = Object.fromEntries(patMeta.map(p => [p.label, p]));
const totalFields = scan.fields.length;
const userFacing = /Remark|Comment|Description|Text\.|Name$|Title|Subject|FileName|FilterString|Reason|Note|Link|Street|City|Email|Mail|Phone|ClaimNumber|OfferNumber/i;
const byPatEnv = {};
const ruleInfo = {};
for (const r of scan.rows) {
    ruleInfo[r.rule] ??= { msg: r.ruleMessage, envs: new Set(), patterns: new Set(), fields: { prod: new Set(), stage: new Set() } };
    ruleInfo[r.rule].envs.add(r.env);
    ruleInfo[r.rule].fields[r.env]?.add(r.field);
    for (const pl of r.patterns) {
        ruleInfo[r.rule].patterns.add(pl);
        byPatEnv[pl] ??= { prod: new Set(), stage: new Set(), rules: { prod: new Set(), stage: new Set() } };
        byPatEnv[pl][r.env]?.add(r.field);
        byPatEnv[pl].rules[r.env]?.add(r.rule);
    }
}
const endpointName = e => e.replace('/api/business-pcx/PCXWebService/', '');
const epStats = new Map();
for (const r of scan.rows) for (const e of r.endpoints) {
    const s = epStats.get(e) ?? epStats.set(e, { prod: new Set(), stage: new Set() }).get(e);
    s[r.env]?.add(r.field);
}

// ---- what each rule is, why it fires on IPEX text, and what we suggest ----
const ADVICE = {
    '931130': ['Any value that starts with a link to another domain (users paste website links into remarks, scope texts, company data).', 'Exclude on IPEX text fields (the existing <code>Contains ".Link"</code> exclusion covers only link fields), or disable for this app.'],
    '932100': ['Unix command injection: <code>&amp; more</code>, <code>| …</code> in ordinary text.', 'Exclude on IPEX text fields (prod already excludes it on some fields after #12481).'],
    '932110': ['Windows command injection: <code>&amp; More</code>, <code>| Fliesen …</code> in ordinary text.', 'Exclude on IPEX text fields.'],
    '932115': ['Windows command injection: words after <code>|</code> in ordinary text.', 'Exclude on IPEX text fields.'],
    '932130': ['Unix shell expression: <code>&gt;(…)</code>, e.g. “Kosten &gt;(inkl. MwSt)”.', 'Exclude on IPEX text fields.'],
    '933180': ['PHP variable function call: <code>$r (1)</code>.', 'IPEX is .NET, not PHP: disable the PHP group (933) for IPEX, or exclude.'],
    '933210': ['PHP variable function call: two bracket pairs, e.g. “Montage (3) (Material)”.', 'IPEX is .NET, not PHP: disable the PHP group (933) for IPEX, or exclude.'],
    '941100': ['XSS (libinjection) on rich-text HTML with <code>style=</code> attributes from the editor.', 'Exclude on rich-text fields (remarks, comments, scope texts).'],
    '941160': ['HTML injection on rich-text HTML with <code>style=</code> attributes.', 'Exclude on rich-text fields.'],
    '941180': ['Blacklisted text <code>--&gt;</code>, which users type as an arrow.', 'Exclude on IPEX text fields.'],
    '941310': ['“US-ASCII malformed encoding” XSS: the UTF-8 bytes of <b>ü</b> followed later by <code>&gt;</code> (e.g. <code>&lt;p&gt;Prüfung&lt;/p&gt;</code>). Hits most German rich text.', 'Disable for IPEX: it targets an old Internet Explorer charset trick and misfires on UTF-8 German text.'],
    '942100': ['SQL injection (libinjection) on file names like <code>Offerte 2-(neu).pdf</code>.', 'Exclude on file-name fields.'],
    '920270': ['A null character somewhere in the request.', 'Fix in the app (strip control characters); no WAF change needed.'],
    '921110': ['HTTP request smuggling pattern: a line break followed by a word like “post”.', 'Exclude on remark fields if it recurs.']
};

// ---- html helpers ----
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const num = n => Number(n).toLocaleString('en-US');
const pct = (a, b) => { const v = (a / b) * 100; return `${v < 1 ? v.toFixed(2) : v.toFixed(1)}%`; };
const table = (head, rows, cls = '') => `<table class="${cls}"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
const bar = (n, max, kind) => `<span class="bar"><span class="fill ${kind}" style="width:${max ? Math.round((n / max) * 100) : 0}%"></span></span><span class="n">${n || '–'}</span>`;

const stageRuleRows = [...replay.stage.byRule.entries()].sort((a, b) => b[1].cases.size - a[1].cases.size);
const stageFieldRows = [...replay.stage.byField.entries()].sort((a, b) => b[1].cases.size - a[1].cases.size);
const prodRuleRows = [...replay.prod.byRule.entries()];
const prodFieldRows = [...replay.prod.byField.entries()];
const patOrder = Object.entries(byPatEnv).sort((a, b) => (b[1].prod.size + b[1].stage.size) - (a[1].prod.size + a[1].stage.size));
const maxF = totalFields;
const rulesSorted = Object.entries(ruleInfo).sort((a, b) => (b[1].fields.stage.size + b[1].fields.prod.size) - (a[1].fields.stage.size + a[1].fields.prod.size));
const topEndpoints = [...epStats.entries()].map(([e, s]) => [e, s.prod.size, s.stage.size]).sort((a, b) => (b[1] + b[2]) - (a[1] + a[2])).slice(0, 15);

const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>IPEX WAF findings for DevSecOps · ${today}</title>
<style>
  :root { --ink:#14181f; --ink2:#4a5361; --muted:#6b7380; --line:#e3e6eb; --bg:#fff; --soft:#f6f7f9; --prod:#3d5a98; --stage:#b4530f; --bad:#b3261e; --ok:#1f7a45; }
  * { box-sizing: border-box; }
  body { margin:0; font:15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color:var(--ink); background:var(--bg); }
  main { max-width: 1040px; margin: 0 auto; padding: 40px 28px 80px; }
  h1 { font-size: 26px; line-height:1.25; margin: 0 0 6px; letter-spacing:-0.01em; }
  h2 { font-size: 19px; margin: 44px 0 10px; padding-top: 18px; border-top: 1px solid var(--line); }
  h3 { font-size: 15.5px; margin: 26px 0 8px; }
  p, li { color: var(--ink2); }
  .meta { color: var(--muted); font-size: 13.5px; margin-bottom: 26px; }
  .kpis { display:grid; grid-template-columns: repeat(auto-fit, minmax(210px,1fr)); gap: 12px; margin: 18px 0 8px; }
  .kpi { border:1px solid var(--line); border-radius: 10px; padding: 14px 16px; background: var(--soft); }
  .kpi .v { font-size: 26px; font-weight: 700; letter-spacing:-0.01em; font-variant-numeric: tabular-nums; }
  .kpi .l { font-size: 13px; color: var(--ink2); }
  .kpi.prod .v { color: var(--prod); } .kpi.stage .v { color: var(--stage); }
  .callout { border-left: 4px solid var(--stage); background: #fdf6ef; padding: 12px 16px; border-radius: 0 8px 8px 0; margin: 16px 0; }
  .callout.info { border-color: var(--prod); background: #f1f4fa; }
  .callout p { margin: 4px 0; color: var(--ink); }
  table { width:100%; border-collapse: collapse; margin: 10px 0 6px; font-size: 13.5px; }
  th { text-align:left; font-weight:600; color: var(--ink2); border-bottom: 2px solid var(--line); padding: 7px 8px; font-size: 12.5px; }
  td { border-bottom: 1px solid var(--line); padding: 7px 8px; vertical-align: top; }
  td code, li code, p code { font-size: 12.5px; background: var(--soft); padding: 1px 5px; border-radius: 4px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
  .num { text-align:right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .tag { display:inline-block; font-size: 11.5px; font-weight:600; padding: 1px 7px; border-radius: 999px; margin-right: 4px; }
  .tag.prod { background:#e6ebf6; color: var(--prod); } .tag.stage { background:#fbeadb; color: var(--stage); }
  .bar { display:inline-block; width: 120px; height: 8px; background: var(--soft); border-radius: 4px; vertical-align: middle; margin-right: 8px; overflow:hidden; }
  .fill { display:block; height:100%; } .fill.prod { background: var(--prod); } .fill.stage { background: var(--stage); }
  .n { font-variant-numeric: tabular-nums; font-size: 12.5px; color: var(--ink2); }
  .legend { font-size: 12.5px; color: var(--muted); }
  ol li, ul li { margin: 4px 0; }
  .small { font-size: 12.5px; color: var(--muted); }
  @media print { main { padding: 0; } h2 { break-after: avoid; } table { break-inside: auto; } tr { break-inside: avoid; } }
</style></head>
<body><main>
<h1>IPEX on Azure WAF: what the current policies would block</h1>
<div class="meta">Prepared ${today} by the IPEX team with a local replica of the Azure WAF. Policies: <b>${esc(pol('prod').policy_name)}</b> (prod, OWASP CRS 3.2, export of ${esc(pol('prod').read_from_azure)}) and <b>${esc(pol('stage').policy_name)}</b> (stage, Microsoft DRS 2.2, export of ${esc(pol('stage').read_from_azure)}). No customer data is included in this report.</div>

<div class="kpis">
  <div class="kpi prod"><div class="v">${replay.prod.cases} of ${num(REPLAY.tested)}</div><div class="l">real case saves the <b>prod</b> policy would block (${pct(replay.prod.cases, REPLAY.tested)})</div></div>
  <div class="kpi stage"><div class="v">${replay.stage.cases} of ${num(REPLAY.tested)}</div><div class="l">real case saves the <b>stage</b> policy would block (${pct(replay.stage.cases, REPLAY.tested)}), about 3 a day</div></div>
  <div class="kpi"><div class="v">${new Set(scan.rows.map(r => r.field)).size} of ${totalFields}</div><div class="l">text fields across ${scan.endpoints.length} API endpoints that an ordinary input can get blocked, on either policy</div></div>
</div>

<div class="callout"><p><b>Main point.</b> The stage rule set (DRS 2.2), which is planned for prod, blocks ordinary German and French business text that the current prod policy lets through: rich text containing <b>ü</b>, editor formatting (<code>style=</code>), arrows <code>--&gt;</code>, bracket pairs like “Montage (3) (Material)”, and file names like “Offerte 2-(neu).pdf”. Moving it to prod as it is would block roughly 1 in 40 case saves, plus searches and other forms.</p></div>

<h2>1. What we’re asking for</h2>
<ol>
  <li><b>Before stage’s rule set goes to prod:</b> handle the rules in section 4. Several of them don’t apply to IPEX at all (PHP rules on a .NET app, an Internet Explorer charset rule that misfires on UTF-8 “ü”) and could be disabled for this app.</li>
  <li><b>On prod now:</b> three rules (931130 links, 932100 <code>&amp; more</code>, 932130 <code>&gt;(</code>) can block almost every text field, including the case-list search. Prod already excludes them on some fields after #12481 and #12483; the remaining fields are in the attached CSV.</li>
  <li><b>How:</b> with ${totalFields} affected field names, one exclusion per field won’t scale. Broader selectors would cover them, for example <code>RequestArgNames StartsWith "CasePayload."</code>, <code>Contains "Remarks"</code>, <code>Contains "Text."</code>, <code>Contains "FileName"</code>, <code>Equals "FilterString"</code>, or turning the rules in section 4 off for this app. Your call; the CSV lists every rule/field pair as evidence.</li>
</ol>

<h2>2. Real cases: replay of a month of prod data</h2>
<p>We read every insurance case last updated between <b>${REPLAY.from}</b> and <b>${REPLAY.to}</b> from prod (${num(REPLAY.tested)} cases, read-only), rebuilt the request the case edit screen sends when saving (<code>PCXCommand/ProcessCaseInfo</code>), and tested it against both policies locally.</p>
<h3>Prod: ${replay.prod.cases} case</h3>
${table(['Rule', 'What it detected', 'Field'], prodRuleRows.map(([id, r]) => [`<span class="mono">${id}</span>`, esc(r.msg), prodFieldRows.filter(([, f]) => f.rules.has(id)).map(([f]) => `<span class="mono">${esc(f)}</span>`).join('<br>')]))}
<h3>Stage: ${replay.stage.cases} cases</h3>
${table(['Field', 'Cases', 'Rules'], stageFieldRows.map(([f, v]) => [`<span class="mono">${esc(f)}</span>`, `<span class="num">${v.cases.size}</span>`, [...v.rules].sort().map(r => `<span class="mono">${r}</span>`).join(', ')]))}
<p class="small">A case can be blocked on several fields, so the field counts add up to more than ${replay.stage.cases}. The blocks are spread evenly over the month.</p>

<h2>3. Every field: what ordinary inputs get blocked</h2>
<p>The replay only shows the text that happened to be in those cases. Because these are free-text fields, we also put ${patMeta.length} ordinary inputs into each of the ${totalFields} text fields of the ${scan.endpoints.length} POST endpoints in the IPEX business API (field names taken from the backend’s request classes and from real requests) and tested each one alone. Number of fields blocked, out of ${totalFields}:</p>
${table(['Input (example)', '<span class="tag prod">prod</span>fields blocked', '<span class="tag stage">stage</span>fields blocked', 'Rules'],
    patOrder.map(([pl, v]) => [`${esc(pl)}<div class="small mono">${esc(label[pl]?.value ?? '')}</div>`, bar(v.prod.size, maxF, 'prod'), bar(v.stage.size, maxF, 'stage'),
        [...new Set([...v.rules.prod, ...v.rules.stage])].sort().map(r => `<span class="mono">${r}</span>`).join(', ')]))}
<p class="small">Inputs that passed everywhere: plain rich text paragraphs and lists, pipe lists without command words, quotes, amounts like 5'000, line breaks, e-mail addresses, percentages, French accents, SQL-sounding English, Windows paths, “../”.</p>
<h3>Most affected endpoints</h3>
${table(['Endpoint', '<span class="tag prod">prod</span>fields', '<span class="tag stage">stage</span>fields'], topEndpoints.map(([e, p, s]) => [`<span class="mono">${esc(endpointName(e))}</span>`, `<span class="num">${p}</span>`, `<span class="num">${s}</span>`]))}
<p><b>Search boxes too:</b> search text goes into <code>FilterString</code> inside a query, for example <code>{'PolicyHolderInfo.Name': /Partner &amp; more/i}</code>. Searching for “Partner &amp; more” or “Kosten &gt;(…)” is blocked on prod and stage; searching for text with “ü” before a tag or “--&gt;” is blocked on stage.</p>

<h2>4. Rule by rule</h2>
${table(['Rule', 'Why it fires on IPEX text', 'Fields (prod / stage)', 'Suggestion'],
    rulesSorted.filter(([id]) => ADVICE[id] || ruleInfo[id]).map(([id, r]) => [`<span class="mono">${id}</span><div class="small">${esc(r.msg)}</div>`, ADVICE[id]?.[0] ?? esc([...r.patterns].join(', ')),
        `<span class="num">${r.fields.prod.size} / ${r.fields.stage.size}</span>`, ADVICE[id]?.[1] ?? 'Exclude on the listed fields.']))}
${[...replay.stage.byRule.keys(), ...replay.prod.byRule.keys()].filter(id => !ruleInfo[id] && ADVICE[id]).map(id => `<p><span class="mono">${id}</span>: ${ADVICE[id][0]} ${ADVICE[id][1]} (seen in the replay only).</p>`).join('')}

<h2>5. How we checked, and how sure we are</h2>
<ul>
  <li><b>Prod</b> runs the real OWASP CRS 3.2.3 rules in ModSecurity, configured from the prod policy export (disabled rules, all exclusions, paranoia level 1 plus 931130, anomaly threshold 5). It reproduces the prod blocks reported so far.</li>
  <li><b>Stage</b> (Microsoft DRS 2.2) has no public rule files, so it runs CRS 3.3.10 configured from the stage export. To confirm it, we sent harmless synthetic test requests (one per rule and input type above) to <code>ipex-audit-center.selisestage.com</code> <b>without logging in</b> (the WAF decides before the app, and the app rejects unauthenticated requests, so nothing was stored). Every one got the same verdict as our replica. Two PL2 rules that DRS’s defaults leave on, 942130 and 932200, never fired on real stage and are off in our replica.</li>
  <li><b>Replay</b> used read-only queries with a normal user login. Request bodies were rebuilt from the stored cases; rich-text and other free-text fields match what the app sends.</li>
  <li><b>Field scan</b> uses synthetic values only. Some scanned fields are filled by the app rather than typed (e.g. migration payloads); their results are technically right but unlikely to matter. GET endpoints and GraphQL weren’t scanned.</li>
  <li>Not covered: Microsoft’s own DRS rules (99xxxxx, threat-intel groups), bot rules, IP and rate-limit custom rules.</li>
</ul>

<h2>Attached</h2>
<ul>
  <li><b>waf-field-scan-${today}.csv</b>: one row per policy, rule and field (${num(scan.rows.length)} rows): the inputs that trigger it, the endpoints that carry the field, and the exclusion to ask for.</li>
</ul>
<p class="small">Generated by waf-tester (scripts/devsecops-report.mjs) from field scan ${esc(scan.finishedAt.slice(0, 16).replace('T', ' '))} UTC.</p>
</main></body></html>`;

const outDir = join(ROOT, 'data', 'reports');
mkdirSync(outDir, { recursive: true });
const htmlFile = join(outDir, `ipex-waf-report-${today}.html`);
writeFileSync(htmlFile, html);

const csvCell = v => { const s = Array.isArray(v) ? v.join('; ') : String(v ?? ''); return /[",\n;]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : '') + s.replace(/"/g, '""')}"` : s; };
const cols = [['env', 'Env'], ['azurePolicy', 'Azure policy'], ['rule', 'Rule'], ['ruleMessage', 'Rule message'], ['field', 'Field'], ['patterns', 'Inputs that block'], ['endpoints', 'Endpoints'], ['ask', 'Suggested exclusion']];
const csvFile = join(outDir, `waf-field-scan-${today}.csv`);
writeFileSync(csvFile, '﻿' + [cols.map(c => c[1]).join(','), ...scan.rows.map(r => cols.map(([k]) => csvCell(k === 'endpoints' ? r.endpoints.map(endpointName) : r[k])).join(','))].join('\r\n') + '\r\n');
console.log(htmlFile);
console.log(csvFile);
