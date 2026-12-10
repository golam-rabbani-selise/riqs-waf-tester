// Azure WAF policy export -> ModSecurity v2 config (one engine per policy), plus custom-rule preparation.
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { classifyCustomRules } from './custom-rules.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
// Azure blocks at an inbound anomaly score of 5 (not in the export).
export const ANOMALY_THRESHOLD = 5;
// Assumption: Azure matches exclusion selectors case-insensitively.
const EXCLUSION_CASE_INSENSITIVE = true;

/**
 * Which CRS each Azure managed rule set runs as, and at which paranoia level.
 * Both engines execute PL2; rules above `maxPl` are removed unless listed in `extraRules`.
 *
 * crs32 (prod): Azure CRS 3.2 runs PL1 plus some PL2 rules. Evidence: the prod policy has many field exclusions for
 *   931130 (48) and 920271 (11), and a real prod block on 2026-12-09 (931130 on two link fields) only reproduced with
 *   931130 running. Every rule the prod export disables comes from the policy's own overrides, so it says nothing more.
 * drs2 (stage): Microsoft DRS 2.x is built on CRS 3.3 and runs PL1 + PL2. Evidence: with no overrides at all, the stage
 *   export's computedDisabledRules lists 45 of the 49 PL2 rules (DRS's defaults), which only makes sense if the rest run.
 *   DRS has no PL3/PL4 rules and no 913 (scanner) group. Microsoft's own rules (99xxxxx) can't be reproduced.
 *   That leaves two PL2 rules running, 932200 and 942130, but real stage doesn't block on them: probes sent to
 *   ipex-audit-center.selisestage.com on 2026-12-09 (no login, so nothing reached the backend) passed with
 *   `foo = foo`, `Wert > Grenze`, `<p>Zeile eins</p>` (942130) and `Offerte: 5'000 CHF/Monat` (932200), while PL1
 *   probes (942100, 932100, 941210, 930100, 941310 on `<p>Prüfung</p>`) were blocked. Microsoft's versions of these two
 *   rules evidently differ, so they're treated as not running (`inactiveRules`).
 */
export const AZURE_PL2_RULES = ['931130', '920271'];
export const PROFILES = {
    crs32: {
        name: 'OWASP CRS 3.2', crsVersion: '3.2.3', maxPl: 1, extraRules: AZURE_PL2_RULES, exact: true,
        groups: ['901', '911', '913', '920', '921', '930', '931', '932', '933', '941', '942', '943', '944', '949']
    },
    drs2: {
        name: 'Microsoft DRS 2.x (approximated with CRS 3.3)', crsVersion: '3.3.10', maxPl: 2, extraRules: [], exact: false,
        inactiveRules: ['932200', '942130'],
        groups: ['901', '911', '920', '921', '930', '931', '932', '933', '934', '941', '942', '943', '944', '949']
    }
};
const EXECUTING_PARANOIA_LEVEL = 2;
export const crsDir = profile => join(ROOT, 'vendor', `crs-${PROFILES[profile].crsVersion}`);

// DRS names its rule groups without the CRS file prefix.
const DRS_GROUPS = {
    'METHOD-ENFORCEMENT': '911', 'PROTOCOL-ENFORCEMENT': '920', 'PROTOCOL-ATTACK': '921', LFI: '930', RFI: '931', RCE: '932',
    PHP: '933', NODEJS: '934', XSS: '941', SQLI: '942', FIX: '943', JAVA: '944'
};
const groupNumber = name => String(name).match(/^REQUEST-(\d{3})-/)?.[1] ?? DRS_GROUPS[String(name).toUpperCase()] ?? null;

/** The profile for a policy's managed rule set: OWASP 3.2 -> crs32, Microsoft_DefaultRuleSet 2.x -> drs2. */
export function profileOf(policy) {
    const sets = policy.managedRules?.managedRuleSets ?? [];
    const owasp = sets.find(s => s.ruleSetType === 'OWASP');
    if (owasp) return { profile: 'crs32', set: owasp };
    const drs = sets.find(s => s.ruleSetType === 'Microsoft_DefaultRuleSet' && String(s.ruleSetVersion).startsWith('2.'));
    if (drs) return { profile: 'drs2', set: drs };
    throw new Error(`No supported managed rule set in this policy (found: ${sets.map(s => `${s.ruleSetType} ${s.ruleSetVersion}`).join(', ') || 'none'}). Supported: OWASP 3.2, Microsoft_DefaultRuleSet 2.x.`);
}

const indexCache = {};
/** Index every rule id in a profile's loaded CRS files: { id: { file, line, group, groupNo, msg, severity, pl } } */
export function buildCrsIndex(profile = 'crs32') {
    if (indexCache[profile]) return indexCache[profile];
    const dir = join(crsDir(profile), 'rules');
    const index = {};
    for (const file of readdirSync(dir).filter(f => /^REQUEST-9\d\d-.*\.conf$/.test(f))) {
        const groupNo = file.slice(8, 11);
        if (!PROFILES[profile].groups.includes(groupNo)) continue;
        const lines = readFileSync(join(dir, file), 'utf8').split('\n');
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
    return (indexCache[profile] = index);
}

// Detection rules only (skip CRS's paranoia-level skip markers like 932011, which carry no severity; 901/949 are plumbing).
const isDetection = r => r && r.severity && !['901', '949'].includes(r.groupNo);

/** Accepts the DevSecOps export wrapper, a raw `az` policy, or an ARM resource. */
export function normalizeExport(json) {
    const policy = json.listener_policy?.policy ?? json.properties ?? json.policy ?? json;
    if (!policy.managedRules) throw new Error('Not an Azure WAF policy export: no managedRules found.');
    const envText = String(json.environment ?? '');
    return {
        policy,
        site: json.site ?? null,
        env: /prod/i.test(envText) ? 'prod' : /stag|stg/i.test(envText) ? 'stage' : (envText || 'prod'),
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

/** The engine's setup.conf: the image's base config, the generated files, then the profile's CRS groups (request side only). */
function setupConf(profile) {
    const files = readdirSync(join(crsDir(profile), 'rules')).filter(f => /^REQUEST-9\d\d-.*\.conf$/.test(f) && PROFILES[profile].groups.includes(f.slice(8, 11))).sort();
    return [
        `# Generated by waf-tester for ${PROFILES[profile].name}. Do not edit.`,
        'Include /etc/modsecurity.d/modsecurity.conf',
        'Include /etc/modsecurity.d/modsecurity-override.conf',
        'Include /etc/modsecurity.d/active/engine.conf',
        'Include /etc/modsecurity.d/active/crs-setup.conf',
        'Include /etc/modsecurity.d/active/policy-before.conf',
        ...files.map(f => `Include /opt/owasp-crs/rules/${f}`),
        'Include /etc/modsecurity.d/active/policy-after.conf',
        ''
    ].join('\n');
}

/**
 * Builds all generated config files and an import report.
 * `assumed` are temporary local exclusions ({rule, variable, selector}; variable '' = the whole rule) that are not in the
 * Azure policy: used while replaying cases so rule/field pairs already found don't hide new ones.
 */
export function generate(exportJson, policyId, assumed = []) {
    const { policy, site, policyName, etag } = normalizeExport(exportJson);
    const { profile, set } = profileOf(policy);
    const P = PROFILES[profile];
    const crsIndex = buildCrsIndex(profile);
    const report = { policyName, etag, site, profile, profileName: P.name, crsVersion: P.crsVersion, exact: P.exact, notes: [], azureOnlyRules: [], unsupportedRuleSets: [], exclusions: [] };
    const sets = policy.managedRules.managedRuleSets ?? [];
    for (const s of sets.filter(s => s !== set)) report.unsupportedRuleSets.push(`${s.ruleSetType} ${s.ruleSetVersion}`);
    if (profile === 'crs32' && !String(set.ruleSetVersion).startsWith('3.2'))
        report.notes.push(`Policy uses OWASP ${set.ruleSetVersion}; this tool runs CRS ${P.crsVersion}.`);
    if (profile === 'drs2')
        report.notes.push(`Microsoft DRS ${set.ruleSetVersion} is approximated with CRS ${P.crsVersion} at paranoia level 2; Microsoft-only rules (99xxxxx) are not evaluated.`);

    // Disabled rules
    const disabled = new Set();
    const ruleOverrides = {};
    for (const g of set.computedDisabledRules ?? []) for (const r of g.rules ?? []) disabled.add(String(r));
    for (const g of set.ruleGroupOverrides ?? []) {
        for (const r of g.rules ?? []) {
            if (r.state === 'Disabled') disabled.add(String(r.ruleId));
            else if (r.action && r.action !== 'AnomalyScoring') ruleOverrides[r.ruleId] = r.action;
        }
    }
    report.azureOnlyRules = [...disabled].filter(id => !crsIndex[id]).sort();
    report.disabledCount = [...disabled].filter(id => crsIndex[id]).length;
    // Rules above the profile's paranoia level that Azure doesn't run: removed like disabled rules, but not counted as disabled.
    for (const [id, r] of Object.entries(crsIndex)) if (isDetection(r) && r.pl > P.maxPl && !P.extraRules.includes(id)) disabled.add(id);
    // CRS rules Azure's rule set has but that don't fire the way CRS's do (see PROFILES).
    for (const id of P.inactiveRules ?? []) disabled.add(id);
    const removed = [...disabled].filter(id => crsIndex[id]).sort();

    // Exclusions
    const after = [`# Generated for policy ${policyId} (${policyName}, etag ${etag}). Do not edit.`];
    if (removed.length) after.push(`SecRuleRemoveById ${removed.join(' ')}`);
    const live = id => crsIndex[id] && !disabled.has(id);
    const allDetection = () => Object.keys(crsIndex).filter(id => isDetection(crsIndex[id]));
    const idsInGroup = groupName => {
        const no = groupNumber(groupName);
        return no ? allDetection().filter(id => crsIndex[id].groupNo === no) : [];
    };
    for (const ex of policy.managedRules.exclusions ?? []) {
        const targets = TARGETS_BY_VARIABLE[ex.matchVariable];
        if (!targets) {
            report.notes.push(`Exclusion on ${ex.matchVariable} '${ex.selector}' not supported; ignored.`);
            continue;
        }
        let ids = [];
        const exSets = ex.exclusionManagedRuleSets ?? [];
        if (!exSets.length) ids = allDetection();
        for (const s of exSets.filter(s => s.ruleSetType === set.ruleSetType)) {
            if (!s.ruleGroups?.length) ids.push(...allDetection());
            for (const g of s.ruleGroups ?? []) ids.push(...(g.rules?.length ? g.rules.map(r => String(r.ruleId)) : idsInGroup(g.ruleGroupName)));
        }
        ids = [...new Set(ids)].filter(live).sort();
        const re = selectorRegex(ex.selector ?? '', ex.selectorMatchOperator);
        for (const id of ids) for (const t of targets) after.push(`SecRuleUpdateTargetById ${id} "!${t}:/${re}/"`);
        report.exclusions.push({ variable: ex.matchVariable, op: ex.selectorMatchOperator, selector: ex.selector, rules: ids.length ? ids : 'none active' });
    }

    // Temporary local exclusions (not in Azure)
    report.assumed = 0;
    if (assumed.length) {
        after.push('# Temporary local exclusions added in waf-tester. NOT part of the Azure policy.');
        for (const a of assumed) {
            const id = String(a.rule);
            if (!live(id)) continue;
            if (!a.variable) after.push(`SecRuleRemoveById ${id}`);
            else {
                const targets = TARGETS_BY_VARIABLE[a.variable];
                if (!targets) continue;
                const re = selectorRegex(a.selector ?? '', 'Equals');
                for (const t of targets) after.push(`SecRuleUpdateTargetById ${id} "!${t}:/${re}/"`);
            }
            report.assumed++;
        }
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
        readFileSync(join(crsDir(profile), 'crs-setup.conf.example'), 'utf8') +
        `\n# --- waf-tester: Azure fixed values (${P.name}) ---\n` +
        `SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=${EXECUTING_PARANOIA_LEVEL}"\n` +
        `SecAction "id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=${ANOMALY_THRESHOLD},setvar:tx.outbound_anomaly_score_threshold=4"\n`;

    const before = `SecRule REQUEST_HEADERS:X-Wt-Id "@rx ." "id:9999001,phase:1,pass,log,msg:'wt-policy ${policyId}'"\n`;

    const custom = classifyCustomRules(policy.customRules ?? [], site ?? 'app.riqs.ch');
    report.customRules = custom.summary;

    return {
        files: { 'setup.conf': setupConf(profile), 'engine.conf': engineConf, 'crs-setup.conf': crsSetup, 'policy-before.conf': before, 'policy-after.conf': after.join('\n') + '\n' },
        runtime: {
            site: site ?? 'app.riqs.ch',
            profile,
            crsVersion: P.crsVersion,
            exact: P.exact,
            threshold: ANOMALY_THRESHOLD,
            inspectLimitBytes: inspectKb * 1024,
            ruleOverrides,
            customRules: custom.rules,
            notEvaluated: [
                ...report.unsupportedRuleSets.map(s => `${s} (managed rule set not available locally)`),
                ...(profile === 'drs2'
                    ? ['Microsoft-only DRS rules (99xxxxx, MS-ThreatIntel groups): not available locally']
                    : report.azureOnlyRules.map(id => `Rule ${id} (Azure-only, not in CRS ${P.crsVersion}; disabled in this policy anyway)`))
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
        const owasp = (policy.managedRules.managedRuleSets ?? []).find(s => ['OWASP', 'Microsoft_DefaultRuleSet'].includes(s.ruleSetType)) ?? {};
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
