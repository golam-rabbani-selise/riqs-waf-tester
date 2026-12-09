// Live acceptance cases against the running server + engine with the prod policy active.
// Run after every policy import:  npm start  (in another terminal), then  node --test test/acceptance.test.mjs
// Synthetic payloads only.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const BASE = process.env.WT_URL ?? 'http://127.0.0.1:7932';
const run = async (body, path = '/api/x', method = 'POST') => {
    const r = await fetch(`${BASE}/api/test`, { method: 'POST', body: JSON.stringify({ method, path, body: typeof body === 'string' ? body : JSON.stringify(body), label: 'acceptance' }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error);
    return { ...d, ids: d.managed.map(m => m.id) };
};
const CASES = [
    ['"&" + Unix command word blocks (932100)', { Remarks: 'Partner & more details' }, 'block', ['932100']],
    ['newline + command word blocks (932100)', { Remarks: 'Line one\nmore info' }, 'block', ['932100']],
    ['plain "&" passes', { Remarks: 'Haus & Garten' }, 'pass', []],
    ['excluded field: claimDescription', { claimDescription: 'Partner & more details' }, 'pass', []],
    ['excluded field inside arrays', { CasePayload: { CaseServiceList: [{ ServiceItem: { ServiceSubItemList: [{ ServiceSubItemTitle: 'Partner & more details' }] } }] } }, 'pass', []],
    ['exclusion for other rules does not cover 932100', { CasePayload: { PolicyHolderInfo: { InspectorRemarks: 'Partner & more details' } } }, 'block', ['932100']],
    ['SQLi rules are disabled in prod', { q: "1' or '1'='1' union select password from users--" }, 'pass', []],
    ['script tag blocks (941110)', { Remarks: '<script>alert(1)</script>' }, 'block', ['941110']],
    ['capitalised command word passes (932100 is case-sensitive)', { Remarks: 'Partner & More details' }, 'pass', []],
    // 931130 is PL2 in CRS but runs on Azure (lib/policy.js AZURE_PL2_RULES).
    ['off-domain link blocks (931130)', { Condition: { Link1: 'https://example.atlassian.net/wiki/pages/1/Page' } }, 'block', ['931130']],
    ['link to the own host passes', { Condition: { Link1: 'https://app.ipex.ch/cases/1' } }, 'pass', []],
    ['excluded URL field passes', { RedirectUrl: 'https://example.com/done' }, 'pass', []],
    ['other PL2 rules stay off (941330)', { Remarks: '"x" = "y"' }, 'pass', []]
];
for (const [name, body, verdict, ids] of CASES) {
    test(name, async () => {
        const r = await run(body);
        assert.equal(r.verdict, verdict);
        assert.deepEqual(r.ids, ids);
        assert.ok(!r.notes.some(n => n.startsWith('Engine ran')), 'engine ran a different policy');
    });
}
test('custom rule blocks /.env', async () => {
    const r = await run('', '/.env', 'GET');
    assert.equal(r.customDecision?.rule, 'BlockSecretAndConfigFiles');
});
