// Live acceptance cases against the running server + engine with the prod policy active.
// Run after every policy import:  npm start  (in another terminal), then  node --test test/acceptance.test.mjs
// Synthetic payloads only.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const BASE = process.env.WT_URL ?? 'http://127.0.0.1:7932';
// Tests run against every ticked policy; each case checks the result of one environment's policy.
const run = async (body, path = '/api/x', method = 'POST', env = 'prod') => {
    const r = await fetch(`${BASE}/api/test`, { method: 'POST', body: JSON.stringify({ method, path, body: typeof body === 'string' ? body : JSON.stringify(body), label: 'acceptance' }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error);
    const res = d.results.find(x => x.policy.env === env);
    if (!res) throw new Error(`No ticked ${env} policy`);
    return { ...res, ids: res.managed.map(m => m.id) };
};
const CASES = [
    ['"&" + Unix command word blocks (932100)', { Notes: 'Partner & more details' }, 'block', ['932100']],
    ['newline + command word blocks (932100)', { Notes: 'Line one\nmore info' }, 'block', ['932100']],
    ['plain "&" passes', { Notes: 'Haus & Garten' }, 'pass', []],
    ['excluded field: claimDescription', { claimDescription: 'Partner & more details' }, 'pass', []],
    ['excluded field inside arrays', { CasePayload: { CaseServiceList: [{ ServiceItem: { ServiceSubItemList: [{ ServiceSubItemTitle: 'Partner & more details' }] } }] } }, 'pass', []],
    // 09 Dec: Contains "Remark" -> 932100/932105, so rich-text remarks with "&amp; more" pass.
    ['remark fields pass (Contains "Remark")', { CasePayload: { PolicyHolderInfo: { InspectorRemarks: '<p><strong>Partner &amp; more GmbH:</strong></p>' } } }, 'pass', []],
    ['SQLi rules are disabled in prod', { q: "1' or '1'='1' union select password from users--" }, 'pass', []],
    ['script tag blocks (941110)', { Notes: '<script>alert(1)</script>' }, 'block', ['941110']],
    ['capitalised command word passes (932100 is case-sensitive)', { Notes: 'Partner & More details' }, 'pass', []],
    // 931130 is PL2 in CRS but runs on Azure (lib/policy.js AZURE_PL2_RULES).
    ['off-domain link blocks (931130)', { Condition: { Website: 'https://example.atlassian.net/wiki/pages/1/Page' } }, 'block', ['931130']],
    ['link to the own host passes', { Condition: { Website: 'https://app.ipex.ch/cases/1' } }, 'pass', []],
    // 09 Dec: Contains ".Link" -> 931130.
    ['link fields pass (Contains ".Link")', { GeneralCondition: { Link1: 'https://example.atlassian.net/wiki/pages/1/Page' } }, 'pass', []],
    ['excluded URL field passes', { RedirectUrl: 'https://example.com/done' }, 'pass', []],
    ['other PL2 rules stay off (941330)', { Notes: '"x" = "y"' }, 'pass', []]
];
for (const [name, body, verdict, ids] of CASES) {
    test(name, async () => {
        const r = await run(body);
        assert.equal(r.verdict, verdict);
        assert.deepEqual(r.ids, ids);
        assert.ok(!r.notes.some(n => n.startsWith('Engine ran')), 'engine ran a different policy');
    });
}
// Stage (Microsoft DRS 2.2, approximated with CRS 3.3 at PL2). Skipped when no stage policy is ticked.
const STAGE_CASES = [
    ['stage: DRS disables 931130 by default, so off-domain links pass', { Condition: { Website: 'https://example.atlassian.net/wiki/pages/1/Page' } }, 'pass', []],
    ['stage: script tag blocks (941110)', { Notes: '<script>alert(1)</script>' }, 'block', ['941110']],
    // Probed on real stage 2026-12-09: plain paragraphs pass (942130 doesn't fire there); u-umlaut followed by '>' blocks (941310).
    ['stage: plain paragraph passes', { Notes: '<p>Zeile eins</p><p>Zeile zwei</p>' }, 'pass', []],
    ['stage: umlaut before a tag blocks (941310)', { WafProbe: '<p>Prüfung</p>' }, 'block', ['941310']],
    ['stage: capitalised command word blocks (CRS 3.3 932110)', { Notes: 'Partner & More details' }, 'block', ['932110']]
];
const stageTicked = await fetch(`${BASE}/api/policies`).then(r => r.json()).then(ps => ps.some(p => p.selected && p.env === 'stage')).catch(() => false);
for (const [name, body, verdict, ids] of STAGE_CASES) {
    test(name, { skip: !stageTicked && 'no stage policy ticked' }, async () => {
        const r = await run(body, '/api/x', 'POST', 'stage');
        assert.equal(r.verdict, verdict);
        assert.deepEqual(r.ids, ids);
    });
}
test('custom rule blocks /.env', async () => {
    const r = await run('', '/.env', 'GET');
    // GwPathBlock (priority 4, added after 18 Nov) catches it before BlockSecretAndConfigFiles.
    assert.equal(r.customDecision?.action, 'Block');
});
