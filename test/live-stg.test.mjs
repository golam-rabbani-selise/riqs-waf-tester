import { test } from 'node:test';
import assert from 'node:assert/strict';
import { testLiveStg } from '../lib/live-stg.js';
const path = '/api/business-praxismonitor/PraxisMonitorWebService/PraxisMonitorCommand/CreateShift';
test('live STG rejects other hosts, URL credentials and unrelated APIs before any network request', async () => {
    const send = () => { throw new Error('must not send'); };
    for (const input of [{ host: 'app.riqs.ch', path }, { path: 'https://attacker.example/api/gqlCommand/v7/graphql' }, { path: 'https://x:y@praxismonitor.selisestage.com' + path }, { path: '/login' }]) {
        await assert.rejects(testLiveStg(input, send), /Only the listed|Choose a RiQS/);
    }
});
test('live STG uses token for one call, refuses redirects and redacts an echoed token', async () => {
    const result = await testLiveStg({ path, token: 'Bearer synthetic-secret', body: '{}' }, async (url, options) => {
        assert.equal(options.headers.authorization, 'Bearer synthetic-secret');
        assert.equal(options.redirect, 'error');
        assert.equal(url, 'https://praxismonitor.selisestage.com' + path);
        return new Response('synthetic-secret', { status: 401 });
    });
    assert.equal(result.verdict, 'login-required');
    assert.ok(!JSON.stringify(result).includes('synthetic-secret'));
});
test('only identifiable Azure HTML 403 responses count as confirmed WAF blocks', async () => {
    const waf = await testLiveStg({ path }, async () => new Response('<h1>403 Forbidden</h1>Microsoft-Azure-Application-Gateway/v2', { status: 403, headers: { 'content-type': 'text/html' } }));
    assert.equal(waf.verdict, 'waf-block');
    const api = await testLiveStg({ path }, async () => new Response('{}', { status: 403, headers: { 'content-type': 'application/json' } }));
    assert.equal(api.verdict, 'forbidden-unconfirmed');
});
