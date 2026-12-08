// Unit tests for the custom-rule evaluator (no engine needed). Uses synthetic rules shaped like the Azure export.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyCustomRules, evaluateCustomRules } from '../lib/custom-rules.js';

const cond = (variableName, operator, matchValues, extra = {}) => ({ matchVariables: [{ variableName, ...(extra.selector ? { selector: extra.selector } : {}) }], operator, matchValues, negationConditon: !!extra.negate, transforms: extra.transforms ?? [] });
const rule = (name, priority, action, conditions, extra = {}) => ({ name, priority, action, ruleType: 'MatchRule', state: 'Enabled', matchConditions: conditions, ...extra });

const RULES = [
    rule('BlockSts', 40, 'Block', [cond('RequestUri', 'Contains', ['/api/sts/'])]),
    rule('BlockSecretFiles', 41, 'Block', [cond('RequestUri', 'Regex', ['(^|/)\\.(env|git)(/|$|\\.|\\?)'], { transforms: ['Lowercase', 'UrlDecode'] })]),
    rule('OtherHostAllow', 56, 'Allow', [cond('RequestHeaders', 'Contains', ['example.org'], { selector: 'Host' })]),
    rule('MytimeAllow', 78, 'Allow', [cond('RequestUri', 'Contains', ['mytime.selise.biz'])]),
    rule('XSS', 90, 'Block', [{ ...cond('RequestBody', 'Contains', ['scRipt']), matchVariables: [{ variableName: 'RequestBody' }, { variableName: 'RequestUri' }], transforms: ['Uppercase', 'Lowercase', 'UrlEncode'] }]),
    rule('IpBlockList', 99, 'Block', [cond('RemoteAddr', 'IPMatch', ['10.0.0.1'])]),
    rule('Rate', 47, 'Block', [cond('RequestUri', 'Contains', ['/token'])], { ruleType: 'RateLimitRule' }),
    rule('Off', 2, 'Block', [cond('RequestUri', 'Contains', ['/'])], { state: 'Disabled' })
];
const { rules, summary } = classifyCustomRules(RULES, 'app.ipex.ch');
const req = (path, body = '', headers = {}) => ({ method: 'POST', path, body, headers: { host: 'app.ipex.ch', ...headers } });
const status = (res, name) => res.results.find(r => r.name === name).status;

test('classifies rules once per policy', () => {
    assert.deepEqual(summary, { disabled: 1, evaluate: 4, rateLimit: 1, otherHost: 1, clientDependent: 1 });
});
test('block on path regex with transforms', () => {
    assert.equal(evaluateCustomRules(rules, req('/%2Eenv')).decision.rule, 'BlockSecretFiles');
});
test('lowest priority decides first', () => {
    assert.equal(evaluateCustomRules(rules, req('/api/sts/.env')).decision.rule, 'BlockSts');
});
test('allow rule wins and later rules are skipped', () => {
    const res = evaluateCustomRules(rules, req('/api/x?redirect_uri=https://mytime.selise.biz/'));
    assert.deepEqual(res.decision, { action: 'Allow', rule: 'MytimeAllow', priority: 78 });
    assert.equal(status(res, 'XSS'), 'skipped');
});
test('mixed-case match value is ambiguous, not a block', () => {
    const res = evaluateCustomRules(rules, req('/api/x', '{"claimDescription":"x"}'));
    assert.equal(status(res, 'XSS'), 'ambiguous');
    assert.equal(res.decision, null);
});
test('client IP, rate limit, other-host and disabled rules are not evaluated', () => {
    const res = evaluateCustomRules(rules, req('/api/x'));
    assert.equal(status(res, 'IpBlockList'), 'clientDependent');
    assert.equal(status(res, 'Rate'), 'rateLimit');
    assert.equal(status(res, 'OtherHostAllow'), 'otherHost');
    assert.equal(status(res, 'Off'), 'disabled');
    assert.equal(res.uncertain, false);
});
