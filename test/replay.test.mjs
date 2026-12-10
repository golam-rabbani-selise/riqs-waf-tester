// Unit tests for the prod case replay, with a mocked GetInsuranceCase API and synthetic cases (no real data, no network).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Replay, saveBody, parseLogin } from '../lib/replay.js';

test('saveBody: edit-screen shape, trimmed, deleted services and sub-items dropped, unknown top-level fields left out', () => {
    const body = JSON.parse(saveBody({
        ItemId: 'c1', CaseReportNumber: ' R-1 ', InternalOnly: 'x', IsQualityCheckDone: true,
        PolicyHolderInfo: { Remarks: '  <p>Partner &amp; more</p>  ', InspectorRemarks: '<html><body> </body></html>' },
        CaseServiceList: [
            { IsServiceDeleted: true, Remarks: 'gone' },
            { ServiceItem: { ServiceSubItemList: [{ IsSubItemDeleted: true }, { ServiceSubItemTitle: 'kept' }] } }
        ]
    }));
    assert.equal(body.ProcessType, 'updatecase');
    assert.match(body.NotificationSubscriptionId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(saveBody({ ItemId: 'c1', LastUpdateDate: 'x' }), saveBody({ ItemId: 'c1', LastUpdateDate: 'x' }), 'same case version, same body');
    assert.equal(body.CaseFoldedState.CaseId, 'c1');
    const p = body.CasePayload;
    assert.equal(p.CaseReportNumber, 'R-1');
    assert.equal(p.InternalOnly, undefined);
    assert.equal(p.IsQualityCheckDone, false);
    assert.deepEqual(p.CaseStatus, { Key: 'AUDIT_PHASE', Value: 'audit-phase' });
    assert.equal(p.PolicyHolderInfo.Remarks, '<p>Partner &amp; more</p>');
    assert.equal(p.PolicyHolderInfo.InspectorRemarks, '');
    assert.equal(p.CaseServiceList.length, 1);
    assert.deepEqual(p.CaseServiceList[0].ServiceItem.ServiceSubItemList, [{ ServiceSubItemTitle: 'kept' }]);
});

test('parseLogin: token, cURL, and refuses other hosts', () => {
    assert.deepEqual(parseLogin('Bearer abc.def'), { apiBase: 'https://app.ipex.ch', headers: { authorization: 'bearer abc.def' } });
    const l = parseLogin(`curl 'https://app.ipex.ch/api/business-pcx/PCXWebService/PCXQuery/GetX' -H 'accept: */*' -H 'authorization: bearer T1' -b 'a=1; b=2' --data-raw '{}'`);
    assert.equal(l.apiBase, 'https://app.ipex.ch');
    assert.deepEqual(l.headers, { authorization: 'bearer T1', cookie: 'a=1; b=2' });
    assert.throws(() => parseLogin(`curl 'https://evil.example.com/x' -H 'authorization: bearer T'`), /Only app\.ipex\.ch/);
});

function mockApi(cases, { expireAfter = Infinity } = {}) {
    const calls = [];
    globalThis.fetch = async (url, opts) => {
        const q = JSON.parse(opts.body);
        calls.push({ ...q, url: String(url), method: opts.method });
        if (calls.length > expireAfter) return new Response('', { status: 401 });
        const [, from, to] = q.FilterString.match(/ISODate\('([^']+)'\).*ISODate\('([^']+)'\)/);
        const hits = cases.filter(c => c.LastUpdateDate >= from && c.LastUpdateDate < to).sort((a, b) => (a.LastUpdateDate < b.LastUpdateDate ? -1 : 1));
        return Response.json({ Results: hits.slice(0, q.PageSize), TotalCount: hits.length });
    };
    return calls;
}

const iso = i => new Date(Date.UTC(2026, 10, 1) + Math.floor(i / 3) * 3600_000).toISOString(); // 3 cases per timestamp
const synthetic = n => Array.from({ length: n }, (_, i) => ({ ItemId: `id${i}`, CaseReportNumber: `R-${i}`, LastUpdateDate: iso(i), PolicyHolderInfo: { Remarks: i % 4 === 0 ? '<script>x</script>' : 'ok' } }));
const fakeTest = async req => {
    const block = req.body.includes('<script>');
    const results = [{ policy: { name: 'prod' }, verdict: block ? 'block' : 'pass', managed: block ? [{ id: '941110', score: 5 }] : [], customDecision: null }];
    return { results, summary: { verdict: block ? 'block' : 'pass' } };
};
const until = async (r, status) => { for (let i = 0; i < 200 && r.status().status === 'running'; i++) await new Promise(x => setTimeout(x, 10)); assert.equal(r.status().status, status); };

test('Replay: pages through every case once (ties on LastUpdateDate), keeps only blocked ones', async () => {
    const cases = synthetic(23);
    const calls = mockApi(cases);
    const kept = [];
    const r = new Replay({ test: fakeTest, keep: (req, results) => (kept.push(req), kept.length) });
    r.start({ login: { apiBase: 'https://app.ipex.ch', headers: {} }, from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', pageSize: 5, delayMs: 0 });
    r.state.delayMs = 0;
    await until(r, 'done');
    const s = r.status();
    assert.equal(s.tested, 23);
    assert.equal(s.blocked, 6);
    assert.equal(s.passed, 17);
    assert.equal(kept.length, 6);
    assert.match(kept[0].label, /^Replay 2026-11-01\.\.2026-12-01: case R-0$/);
    assert.deepEqual(s.blockedCases[0].blockedBy, [{ policy: 'prod', rules: ['941110'] }]);
    assert.equal(s.login, undefined, 'status never exposes the login');
    assert.ok(calls.every(c => c.IsProjectionEnable === false));
    assert.ok(calls.every(c => c.url === 'https://app.ipex.ch/api/business-pcx/PCXWebService/PCXQuery/GetInsuranceCase' && c.method === 'POST'),
        'the only prod call is GetInsuranceCase; ProcessCaseInfo is tested locally only');
});

test('Replay: an expired login stops the job; resume with a new login continues without repeats', async () => {
    const cases = synthetic(12);
    mockApi(cases, { expireAfter: 1 });
    const r = new Replay({ test: fakeTest, keep: () => 1 });
    r.start({ login: { apiBase: 'https://app.ipex.ch', headers: {} }, from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', pageSize: 5 });
    r.state.delayMs = 0;
    await until(r, 'error');
    assert.match(r.status().error, /expired/);
    assert.equal(r.status().tested, 5);
    assert.throws(() => r.resume(null), /login again/);
    mockApi(cases);
    r.resume({ apiBase: 'https://app.ipex.ch', headers: {} });
    await until(r, 'done');
    assert.equal(r.status().tested, 12);
});

test('Replay: refuses any prod call other than GetInsuranceCase', async () => {
    const calls = mockApi(synthetic(3));
    const r = new Replay({ test: fakeTest, keep: () => 1 });
    r.start({ login: { apiBase: 'https://evil.example.com', headers: {} }, from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z' });
    await until(r, 'error');
    assert.match(r.status().error, /only reads cases with GetInsuranceCase/);
    assert.equal(calls.length, 0);
});
