// Live smoke checks against the installed RiQS global baseline engines; synthetic data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
const BASE = process.env.WT_URL ?? 'http://127.0.0.1:7932';
const status = await fetch(`${BASE}/api/status`, { signal: AbortSignal.timeout(2000) }).then(r => r.json()).catch(() => null);
const baselineReady = status?.engines?.length > 0 && status.engines.every(e => /global baseline/.test(e.name));
test('RiQS global baseline engines are healthy and inspect synthetic requests', { skip: baselineReady ? false : 'No running initial baseline engine configured' }, async () => {
    assert.ok(status.engines.length >= 1);
    assert.ok(status.engines.every(e => e.ok));
    const response = await fetch(`${BASE}/api/test`, { method: 'POST', body: JSON.stringify({
        method: 'POST', path: '/api/business-praxismonitor/PraxisMonitorWebService/PraxisMonitorCommand/UpdatePraxisTaskStatus',
        headers: { 'content-type': 'application/json' }, body: JSON.stringify({ Notes: '<script>alert(1)</script>' }), label: 'RiQS synthetic acceptance'
    }) });
    const result = await response.json();
    assert.equal(response.status, 200, result.error);
    assert.equal(result.results.length, status.engines.length);
    for (const policy of result.results) {
        assert.equal(policy.verdict, 'block', `${policy.policy.name}: synthetic XSS should block under the initial baselines`);
        assert.ok(policy.managed.some(rule => rule.id.startsWith('941')));
    }
});
test('IPEX production replay is unavailable in the RiQS server', { skip: !status }, async () => {
    assert.equal((await fetch(`${BASE}/api/replay`)).status, 404);
});
