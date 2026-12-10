import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildLivePlan, liveHistoryMarkdown } from '../lib/live-batch.js';
const endpoint = { path: '/api/business-praxismonitor/PraxisMonitorWebService/Controller/CreateTest', body: { ItemId: 'sample', Nested: [{ Title: 'sample text', Count: 0 }] }, unknownTypes: [] };
test('batch plans exclude destructive and external side-effect actions', () => {
    const plan = buildLivePlan([endpoint, ...['DeleteData', 'ResetAll', 'SendNotifications', 'ProcessPayment'].map(action => ({ ...endpoint, path: endpoint.path.replace('CreateTest', action) }))]);
    assert.equal(plan.included.length, 1);
    assert.equal(plan.skipped.length, 4);
    assert.equal(plan.tasks.length, 4);
});
test('individual field tests retain the rest of the payload and array shape', () => {
    const plan = buildLivePlan([endpoint], 'field');
    const raw = plan.tasks.find(task => task.pattern === 'raw-html');
    const body = JSON.parse(raw.body);
    assert.equal(body.ItemId, 'sample');
    assert.equal(body.Nested[0].Count, 0);
    assert.match(body.Nested[0].Title, /<html>/);
    assert.deepEqual(raw.fields, ['Nested.Title']);
});
test('live Markdown shows exact field content but excludes unrelated payload and response HTML', () => {
    const md = liveHistoryMarkdown([{ id: 1, method: 'POST', url: 'https://riqs.selisestage.com/api/test', label: 'test', created_at: '2026-12-10', fields: ['Items.Notes'], body: '{"PrivateSibling":"do-not-export","Items":[{"Notes":"<p>&lt;html&gt;</p>"}]}', result: { status: 401, verdict: 'login-required', responseExcerpt: 'do-not-export-response' } }]);
    assert.match(md, /not a successful save/);
    assert.match(md, /Items\[0\].Notes/);
    assert.match(md, /<p>&lt;html&gt;<\/p>/);
    assert.ok(!md.includes('do-not-export'));
    assert.ok(!md.includes('Full payload sent'));
});
