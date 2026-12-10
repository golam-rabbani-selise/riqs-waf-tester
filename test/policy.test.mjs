// Policy generation for both profiles, with synthetic exports (no engine needed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generate, profileOf, buildCrsIndex } from '../lib/policy.js';

const exportOf = (managedRuleSets, exclusions = []) => ({
    site: 'example.test', environment: 'stage',
    listener_policy: { policy: { name: 'test-policy', etag: 'W/"abc"', managedRules: { managedRuleSets, exclusions }, customRules: [], policySettings: {} } }
});
const removedBy = out => out.files['policy-after.conf'].match(/SecRuleRemoveById (.*)/)?.[1].split(' ') ?? [];

test('picks the profile from the managed rule set', () => {
    assert.equal(profileOf(exportOf([{ ruleSetType: 'OWASP', ruleSetVersion: '3.2' }]).listener_policy.policy).profile, 'crs32');
    assert.equal(profileOf(exportOf([{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.2' }]).listener_policy.policy).profile, 'drs2');
    assert.throws(() => profileOf(exportOf([{ ruleSetType: 'Microsoft_BotManagerRuleSet', ruleSetVersion: '1.1' }]).listener_policy.policy), /No supported managed rule set/);
});

test('CRS 3.2: PL1 plus 931130; other PL2+ rules removed', () => {
    const out = generate(exportOf([{ ruleSetType: 'OWASP', ruleSetVersion: '3.2' }]), 't');
    const removed = removedBy(out);
    assert.ok(!removed.includes('931130'));
    assert.ok(!removed.includes('932100'));
    assert.ok(removed.includes('942430')); // PL2
    assert.ok(removed.includes('920273')); // PL4
    assert.match(out.files['setup.conf'], /REQUEST-913-SCANNER-DETECTION/);
    assert.equal(out.runtime.crsVersion, '3.2.3');
});

test('DRS 2.x: CRS 3.3 at PL2, PL3+ and 913 removed, disabled rules honoured', () => {
    const out = generate(exportOf([{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.2', computedDisabledRules: [{ ruleGroupName: 'RFI', rules: [931130] }] }]), 't');
    const removed = removedBy(out);
    const idx = buildCrsIndex('drs2');
    assert.ok(removed.includes('931130')); // disabled by the policy
    assert.ok(!removed.includes('942200')); // PL2 runs unless the export disables it
    assert.ok(removed.includes('942130') && removed.includes('932200')); // don't block on real stage (probed 2026-12-09)
    assert.ok(removed.includes('942420')); // PL3
    assert.ok(Object.values(idx).every(r => r.groupNo !== '913'));
    assert.doesNotMatch(out.files['setup.conf'], /REQUEST-913/);
    assert.match(out.files['setup.conf'], /REQUEST-934-APPLICATION-ATTACK-NODEJS/);
    assert.equal(out.runtime.crsVersion, '3.3.10');
    assert.equal(out.report.exact, false);
});

test('DRS group names in exclusions map to CRS groups', () => {
    const out = generate(exportOf([{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.2' }], [{
        matchVariable: 'RequestArgNames', selectorMatchOperator: 'Equals', selector: 'Remarks',
        exclusionManagedRuleSets: [{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.2', ruleGroups: [{ ruleGroupName: 'RCE', rules: [] }] }]
    }]), 't');
    const ex = out.report.exclusions[0];
    assert.ok(Array.isArray(ex.rules) && ex.rules.includes('932100') && ex.rules.every(id => id.startsWith('932')));
});

test('temporary local exclusions: field pairs and whole rules, marked as not in Azure, skipped when the rule is off', () => {
    const sets = [{ ruleSetType: 'Microsoft_DefaultRuleSet', ruleSetVersion: '2.2', computedDisabledRules: [{ ruleGroupName: 'RFI', rules: [931130] }] }];
    const out = generate(exportOf(sets), 't', [
        { rule: '941310', variable: 'RequestArgNames', selector: 'CasePayload.Remarks' },
        { rule: '932100', variable: '', selector: '' },
        { rule: '931130', variable: 'RequestArgNames', selector: 'X' } // disabled anyway
    ]);
    const conf = out.files['policy-after.conf'];
    assert.match(conf, /NOT part of the Azure policy/);
    assert.match(conf, /SecRuleUpdateTargetById 941310 "!ARGS:\/\(\?i\)\^\(\?:array\\x2e\)\*CasePayload/);
    assert.match(conf, /^SecRuleRemoveById 932100$/m);
    assert.doesNotMatch(conf, /SecRuleUpdateTargetById 931130/);
    assert.equal(out.report.assumed, 2);
    assert.doesNotMatch(generate(exportOf(sets), 't').files['policy-after.conf'], /NOT part of the Azure policy/);
});
