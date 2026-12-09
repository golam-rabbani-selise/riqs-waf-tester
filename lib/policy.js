// Azure WAF policy export -> ModSecurity v2 config for CRS 3.2.3, plus custom-rule preparation.
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { classifyCustomRules } from './custom-rules.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CRS_DIR = join(ROOT, 'vendor/crs-3.2.3');
export const CRS_VERSION = '3.2.3';
// Azure CRS 3.2 runs at paranoia level 1 and blocks at an inbound anomaly score of 5. Not in the export.
export const PARANOIA_LEVEL = 1;
// ...but Azure also runs some rules that CRS 3.2.3 tags paranoia level 2. Evidence: the prod policy has many field
// exclusions for them (931130: 48, 920271: 11), and a real prod block on 2026-12-09 (931130 on two link fields)
// only reproduced with 931130 running. The engine therefore executes PL2 with every other PL2+ rule removed.
export const AZURE_PL2_RULES = ['931130', '920271'];
const EXECUTING_PARANOIA_LEVEL = 2;
export const ANOMALY_THRESHOLD = 5;
// Assumption: Azure matches exclusion selectors case-insensitively.
const EXCLUSION_CASE_INSENSITIVE = true;
// Groups loaded by engine/setup.conf (Azure has no 903/905/910/912/922/934 and no response rules).
const LOADED_GROUPS = ['901', '911', '913', '920', '921', '930', '931', '932', '933', '941', '942', '943', '944', '949'];
const EXCLUDABLE_GROUPS = ['911', '913', '920', '921', '930', '931', '932', '933', '941', '942', '943', '944'];
// Detection rules only (skip CRS's paranoia-level skip markers like 932011, which carry no severity).
const isDetection = r => r && r.severity && EXCLUDABLE_GROUPS.includes(r.groupNo);

/** Index every rule id in the loaded CRS files: { id: { file, line, group, msg, severity, pl } } */
export function buildCrsIndex() {
    const index = {};
    for (const file of readdirSync(join(CRS_DIR, 'rules')).filter(f => /^REQUEST-9\d\d-.*\.conf$/.test(f))) {
        const groupNo = file.slice(8, 11);
        if (!LOADED_GROUPS.includes(groupNo)) continue;
        const lines = readFileSync(join(CRS_DIR, 'rules', file), 'utf8').split('\n');
        let start = -1;
        let block = '';
        const flush = () => {
            const id = block.match(/\bid:'?(\d+)/)?.[1];
            if (id && !index[id]) {
                index[id] = {
                    file,
                    line: start + 1,
                    group: file.replace(/\.conf$/, ''),
                    groupNo,
                    msg: block.match(/msg:'([^']*)'/)?.[1] ?? '',
                    severity: block.match(/severity:'?(\w+)/)?.[1] ?? '',
                    pl: Number(block.match(/paranoia-level\/(\d)/)?.[1] ?? 0)
                };
            }
        };
        lines.forEach((l, i) => {
            if (/^\s*Sec(Rule|Action)\b/.test(l)) {
                flush();
                start = i;
                block = '';
            }
            if (!l.trim().startsWith('#')) block += l + '\n';
        });
        flush();
    }
    return index;
}

/** Accepts the DevSecOps export wrapper, a raw `az` policy, or an ARM resource. */
export function normalizeExport(json) {
    const policy = json.listener_policy?.policy ?? json.properties ?? json.policy ?? json;
    if (!policy.managedRules) throw new Error('Not an Azure WAF policy export: no managedRules found.');
    return {
        policy,
        site: json.site ?? null,
        env: json.environment === 'production' || /prod/i.test(json.environment ?? '') ? 'prod' : (json.environment ?? 'prod'),
        readFromAzure: json.read_from_azure ?? null,
        policyName: policy.name ?? json.listener_policy?.name ?? 'unknown',
        etag: (policy.etag ?? '').replace(/^W\/"|"$/g, '')
    };
}

export function sha256(text) {
    return createHash('sha256').update(text).digest('hex');
}

const hexEscape = s => s.replace(/[^A-Za-z0-9_]/g, c => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'));

/**
 * Azure dotted selector -> regex over ModSecurity v2 JSON arg names, which join nesting with "."
 * and repeat the parent key for array items (a:[{b}] -> a.a.b; top-level array -> array.array.b).
 */
export function selectorRegex(selector, op) {
    const core = selector
        .split('.')
        .map(seg => (seg === '' ? '' : `${hexEscape(seg)}(?:\\x2e${hexEscape(seg)})*`))
        .join('\\x2e');
    const flags = EXCLUSION_CASE_INSENSITIVE ? '(?i)' : '';
    switch (op) {
        case 'Equals':
            return `${flags}^(?:array\\x2e)*${core}$`;
        case 'StartsWith':
            return `${flags}^(?:array\\x2e)*${core}`;
        case 'EndsWith':
            return `${flags}${core}$`;
        case 'Contains':
            return `${flags}${core}`;
        case 'EqualsAny':
            return '.';
        default:
            throw new Error(`Unsupported selectorMatchOperator ${op}`);
    }
}

const TARGETS_BY_VARIABLE = {
    RequestArgNames: ['ARGS', 'ARGS_NAMES'],
    RequestArgKeys: ['ARGS_NAMES'],
    RequestArgValues: ['ARGS'],
    RequestHeaderNames: ['REQUEST_HEADERS'],
    RequestHeaderKeys: ['REQUEST_HEADERS_NAMES'],
    RequestHeaderValues: ['REQUEST_HEADERS'],
    RequestCookieNames: ['REQUEST_COOKIES', 'REQUEST_COOKIES_NAMES'],
    RequestCookieKeys: ['REQUEST_COOKIES_NAMES'],
    RequestCookieValues: ['REQUEST_COOKIES']
};

/** Builds all generated config files and an import report. */
export function generate(exportJson, policyId, crsIndex = buildCrsIndex()) {
    const { policy, site, policyName, etag } = normalizeExport(exportJson);
    const report = { policyName, etag, site, notes: [], azureOnlyRules: [], unsupportedRuleSets: [], exclusions: [] };
    const sets = policy.managedRules.managedRuleSets ?? [];
    const owasp = sets.find(s => s.ruleSetType === 'OWASP');
    for (const s of sets.filter(s => s !== owasp)) report.unsupportedRuleSets.push(`${s.ruleSetType} ${s.ruleSetVersion}`);
    if (!owasp) throw new Error(`No OWASP rule set in this policy (found: ${report.unsupportedRuleSets.join(', ')}). Only OWASP CRS 3.2 is supported.`);
    if (!String(owasp.ruleSetVersion).startsWith('3.2'))
        report.notes.push(`Policy uses OWASP ${owasp.ruleSetVersion}; this tool runs CRS ${CRS_VERSION}.`);

    // Disabled rules
    const disabled = new Set();
    const ruleOverrides = {};
    for (const g of owasp.computedDisabledRules ?? []) for (const r of g.rules ?? []) disabled.add(String(r));
    for (const g of owasp.ruleGroupOverrides ?? []) {
        for (const r of g.rules ?? []) {
            if (r.state === 'Disabled') disabled.add(String(r.ruleId));
            else if (r.action && r.action !== 'AnomalyScoring') ruleOverrides[r.ruleId] = r.action;
        }
    }
    report.azureOnlyRules = [...disabled].filter(id => !crsIndex[id]).sort();
    report.disabledCount = [...disabled].filter(id => crsIndex[id]).length;
    // Rules above paranoia level 1 that Azure doesn't run: removed like disabled rules, but not counted as disabled.
    for (const [id, r] of Object.entries(crsIndex)) if (isDetection(r) && r.pl > PARANOIA_LEVEL && !AZURE_PL2_RULES.includes(id)) disabled.add(id);
    const removed = [...disabled].filter(id => crsIndex[id]).sort();

    // Exclusions
    const after = [`# Generated for policy ${policyId} (${policyName}, etag ${etag}). Do not edit.`];
    if (removed.length) after.push(`SecRuleRemoveById ${removed.join(' ')}`);
    const live = id => crsIndex[id] && !disabled.has(id);
    const idsInGroup = groupName => Object.keys(crsIndex).filter(id => crsIndex[id].group === groupName && isDetection(crsIndex[id]));
    for (const ex of policy.managedRules.exclusions ?? []) {
        const targets = TARGETS_BY_VARIABLE[ex.matchVariable];
        if (!targets) {
            report.notes.push(`Exclusion on ${ex.matchVariable} '${ex.selector}' not supported; ignored.`);
            continue;
        }
        let ids = [];
        const sets = ex.exclusionManagedRuleSets ?? [];
        if (!sets.length) ids = Object.keys(crsIndex).filter(id => isDetection(crsIndex[id]));
        for (const s of sets.filter(s => s.ruleSetType === 'OWASP')) {
            if (!s.ruleGroups?.length) ids.push(...Object.keys(crsIndex).filter(id => isDetection(crsIndex[id])));
            for (const g of s.ruleGroups ?? []) ids.push(...(g.rules?.length ? g.rules.map(r => String(r.ruleId)) : idsInGroup(g.ruleGroupName)));
        }
        ids = [...new Set(ids)].filter(live).sort();
        const re = selectorRegex(ex.selector ?? '', ex.selectorMatchOperator);
        for (const id of ids) for (const t of targets) after.push(`SecRuleUpdateTargetById ${id} "!${t}:/${re}/"`);
        report.exclusions.push({ variable: ex.matchVariable, op: ex.selectorMatchOperator, selector: ex.selector, rules: ids.length ? ids : 'none active' });
    }

    // Settings
    const ps = policy.policySettings ?? {};
    const inspectKb = ps.requestBodyInspectLimitInKB ?? 128;
    const engineConf = [
        `SecRequestBodyAccess ${ps.requestBodyCheck === false ? 'Off' : 'On'}`,
        `SecRequestBodyNoFilesLimit ${inspectKb * 1024}`,
        `SecRequestBodyLimit ${(ps.fileUploadLimitInMb ?? 100) * 1024 * 1024}`,
        `SecRequestBodyLimitAction ${ps.requestBodyEnforcement ? 'Reject' : 'ProcessPartial'}`,
        'SecResponseBodyAccess Off',
        ''
    ].join('\n');
    if (ps.mode && ps.mode !== 'Prevention') report.notes.push(`Policy mode is ${ps.mode}: Azure only logs, it does not block.`);
    if (ps.state === 'Disabled') report.notes.push('Policy state is Disabled: Azure does not inspect traffic.');

    const crsSetup =
        readFileSync(join(CRS_DIR, 'crs-setup.conf.example'), 'utf8') +
        `\n# --- waf-tester: Azure CRS 3.2 fixed values ---\n` +
        `SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=${EXECUTING_PARANOIA_LEVEL}"\n` +
        `SecAction "id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=${ANOMALY_THRESHOLD},setvar:tx.outbound_anomaly_score_threshold=4"\n`;

    const before = `SecRule REQUEST_HEADERS:X-Wt-Id "@rx ." "id:9999001,phase:1,pass,log,msg:'wt-policy ${policyId}'"\n`;

    const custom = classifyCustomRules(policy.customRules ?? [], site ?? 'app.ipex.ch');
    report.customRules = custom.summary;

    return {
        files: { 'engine.conf': engineConf, 'crs-setup.conf': crsSetup, 'policy-before.conf': before, 'policy-after.conf': after.join('\n') + '\n' },
        runtime: {
            site: site ?? 'app.ipex.ch',
            threshold: ANOMALY_THRESHOLD,
            inspectLimitBytes: inspectKb * 1024,
            ruleOverrides,
            customRules: custom.rules,
            notEvaluated: [
                ...report.unsupportedRuleSets.map(s => `${s} (managed rule set not available locally)`),
                ...report.azureOnlyRules.map(id => `Rule ${id} (Azure-only, not in CRS ${CRS_VERSION}; disabled in this policy anyway)`)
            ]
        },
        report
    };
}

// CLI: node lib/policy.js --generate <export.json>
if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const file = process.argv[process.argv.indexOf('--generate') + 1];
    const out = generate(JSON.parse(readFileSync(file, 'utf8')), 'cli');
    console.log(JSON.stringify(out.report, null, 2));
    console.log(`policy-after.conf: ${out.files['policy-after.conf'].split('\n').length} lines`);
}

/** What changed between two exports: disabled rules, exclusions, custom rules, settings. a = older, b = newer. */
export function diffPolicies(jsonA, jsonB) {
    const view = json => {
        const { policy } = normalizeExport(json);
        const owasp = (policy.managedRules.managedRuleSets ?? []).find(s => s.ruleSetType === 'OWASP') ?? {};
        const disabled = new Set();
        for (const g of owasp.computedDisabledRules ?? []) for (const r of g.rules ?? []) disabled.add(String(r));
        for (const g of owasp.ruleGroupOverrides ?? []) for (const r of g.rules ?? []) if (r.state === 'Disabled') disabled.add(String(r.ruleId));
        const exclusions = new Map();
        for (const e of policy.managedRules.exclusions ?? []) {
            const rules = (e.exclusionManagedRuleSets ?? []).flatMap(s => (s.ruleGroups ?? []).flatMap(g => (g.rules?.length ? g.rules.map(r => String(r.ruleId)) : [g.ruleGroupName])));
            exclusions.set(`${e.matchVariable} ${e.selectorMatchOperator} "${e.selector}"`, rules.length ? rules.sort().join(', ') : 'all rules');
        }
        const custom = new Map((policy.customRules ?? []).map(r => [r.name, r]));
        return { disabled, exclusions, custom, settings: policy.policySettings ?? {}, sets: (policy.managedRules.managedRuleSets ?? []).map(s => `${s.ruleSetType} ${s.ruleSetVersion}`).sort().join(', ') };
    };
    const a = view(jsonA);
    const b = view(jsonB);
    const out = {
        rulesDisabled: [...b.disabled].filter(x => !a.disabled.has(x)).sort(),
        rulesEnabled: [...a.disabled].filter(x => !b.disabled.has(x)).sort(),
        exclusionsAdded: [], exclusionsRemoved: [], exclusionsChanged: [],
        customAdded: [], customRemoved: [], customChanged: [], settingsChanged: []
    };
    for (const [k, v] of b.exclusions) if (!a.exclusions.has(k)) out.exclusionsAdded.push(`${k} → ${v}`); else if (a.exclusions.get(k) !== v) out.exclusionsChanged.push(`${k}: ${a.exclusions.get(k)} → ${v}`);
    for (const [k, v] of a.exclusions) if (!b.exclusions.has(k)) out.exclusionsRemoved.push(`${k} → ${v}`);
    const brief = r => `${r.priority} ${r.name} (${r.ruleType === 'RateLimitRule' ? 'rate limit, ' : ''}${r.action}, ${r.state})`;
    for (const [k, r] of b.custom) {
        const old = a.custom.get(k);
        if (!old) out.customAdded.push(brief(r));
        else {
            const what = ['state', 'action', 'priority', 'matchConditions', 'rateLimitThreshold'].filter(f => JSON.stringify(old[f]) !== JSON.stringify(r[f]));
            if (what.length) out.customChanged.push(`${brief(r)}: ${what.map(f => (f === 'matchConditions' ? 'conditions' : `${f} ${JSON.stringify(old[f])} → ${JSON.stringify(r[f])}`)).join('; ')}`);
        }
    }
    for (const [k, r] of a.custom) if (!b.custom.has(k)) out.customRemoved.push(brief(r));
    for (const k of new Set([...Object.keys(a.settings), ...Object.keys(b.settings)]))
        if (JSON.stringify(a.settings[k]) !== JSON.stringify(b.settings[k])) out.settingsChanged.push(`${k}: ${JSON.stringify(a.settings[k])} → ${JSON.stringify(b.settings[k])}`);
    if (a.sets !== b.sets) out.settingsChanged.push(`managed rule sets: ${a.sets} → ${b.sets}`);
    return out;
}
