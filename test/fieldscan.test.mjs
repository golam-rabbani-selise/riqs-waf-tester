// Field scan helpers, with synthetic bodies (no engine needed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { textFields, bodyWith, scan, summarize } from '../lib/fieldscan.js';

test('textFields: keeps typed text, skips ids, dates, enum codes, objects that were null, and non-text nulls', () => {
    const body = {
        CasePayload: {
            ItemId: '9cc197ec-233c-486b-852e-ea920b625bd5', OrderDate: '2026-12-07T09:50:17.000Z', InvoiceType: 'Collective',
            CaseStatus: { Key: 'AUDIT_PHASE', Value: 'audit-phase' }, Remarks: 'Spiegel gerissen', ClaimDescription: null, Quantity: null,
            CaseServiceList: [{ Remarks: '<p>x</p>', ServiceItem: { ServiceSubItemList: [{ ServiceSubItemTitle: 'Pauschale' }] } }],
            QualityCheckInfo: null
        }
    };
    const other = { CasePayload: { QualityCheckInfo: { InspectorQualityCheckInfo: { Remarks: 'ok text' } } } };
    const paths = textFields([JSON.stringify(body), JSON.stringify(other)]).map(f => f.path);
    assert.deepEqual(paths, [
        'CasePayload.CaseServiceList[].Remarks',
        'CasePayload.CaseServiceList[].ServiceItem.ServiceSubItemList[].ServiceSubItemTitle',
        'CasePayload.ClaimDescription',
        'CasePayload.QualityCheckInfo.InspectorQualityCheckInfo.Remarks',
        'CasePayload.Remarks'
    ]);
});

test('bodyWith: rebuilds nested arrays and objects for each field', () => {
    const fields = [{ path: 'CasePayload.CaseServiceList[].ServiceItem.ServiceSubItemList[].ServiceSubItemTitle' }, { path: 'CasePayload.CaseServiceList[].Remarks' }];
    assert.deepEqual(JSON.parse(bodyWith(fields, 'v')), { CasePayload: { CaseServiceList: [{ ServiceItem: { ServiceSubItemList: [{ ServiceSubItemTitle: 'v' }] }, Remarks: 'v' }] } });
});

test('scan: confirms batched candidates one field at a time and groups by policy, rule and field', async () => {
    const fields = [{ path: 'A', selector: 'A' }, { path: 'B', selector: 'B' }];
    const policy = { id: 1, name: 'stage', env: 'stage', policyName: 'p' };
    // Fake engine: "bad" in field A scores 5 (blocks); in field B only 3 (does not block alone).
    const run = async req => {
        const b = JSON.parse(req.body);
        const managed = Object.entries(b).filter(([, v]) => v === 'bad').map(([k]) => ({ id: '941310', msg: 'XSS', score: k === 'A' ? 5 : 3, selector: k }));
        const score = managed.reduce((s, m) => s + m.score, 0);
        return [{ policy, verdict: score >= 5 ? 'block' : 'pass', score, managed }];
    };
    const patterns = [{ id: 'x', label: 'Bad', value: 'bad' }, { id: 'y', label: 'Good', value: 'good' }];
    const rows = summarize(await scan({ fields, path: '/x', run, patterns }), patterns);
    assert.deepEqual(rows.map(r => [r.policy, r.rule, r.field, r.patterns]), [['stage', '941310', 'A', ['Bad']]]);
    assert.equal(rows[0].ask, 'Exclude rule 941310 for RequestArgNames Equals "A"');
});
