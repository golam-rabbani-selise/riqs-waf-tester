// Evaluates Azure WAF custom rules against a request, the way Application Gateway does:
// lowest priority first; Allow skips everything after it (managed rules too); Block stops; Log continues.
// Each condition resolves to true / false / null (unknown: client IP, geo, unsupported operator).
// String comparisons run twice (case-sensitive and case-insensitive); if the outcome differs the rule is "ambiguous".

const UNKNOWN_VARIABLES = new Set(['RemoteAddr', 'SocketAddr']);
const UNKNOWN_OPERATORS = new Set(['IPMatch', 'GeoMatch', 'LessThan', 'GreaterThan', 'LessThanOrEqual', 'GreaterThanOrEqual']);

const ENTITIES = { '&lt;': '<', '&gt;': '>', '&amp;': '&', '&quot;': '"', '&#39;': "'", '&apos;': "'", '&nbsp;': ' ' };
const TRANSFORMS = {
    Lowercase: s => s.toLowerCase(),
    Uppercase: s => s.toUpperCase(),
    Trim: s => s.trim(),
    RemoveNulls: s => s.replaceAll('\0', ''),
    UrlDecode: s => s.replace(/\+/g, ' ').replace(/(%[0-9a-f]{2})+/gi, m => {
        try { return decodeURIComponent(m); } catch { return m; }
    }),
    UrlEncode: s => encodeURIComponent(s),
    HtmlEntityDecode: s =>
        s.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
            .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
            .replace(/&[a-z]+;|&#39;/gi, e => ENTITIES[e.toLowerCase()] ?? e)
};

const hostCondition = c =>
    !c.negationConditon && c.matchVariables?.some(v => v.variableName === 'RequestHeaders' && /^host$/i.test(v.selector ?? ''));

/** Pre-classifies rules once per policy so the UI can collapse rules for other hosts. */
export function classifyCustomRules(rules, site) {
    const out = [...rules]
        .sort((a, b) => a.priority - b.priority)
        .map(r => {
            let kind = 'evaluate';
            if (r.state === 'Disabled') kind = 'disabled';
            else if (r.ruleType === 'RateLimitRule') kind = 'rateLimit';
            else if (r.matchConditions.some(c => hostCondition(c) && evalCondition(c, { headers: { host: site } }, false) === false)) kind = 'otherHost';
            else if (r.matchConditions.some(c => c.matchVariables.some(v => UNKNOWN_VARIABLES.has(v.variableName)) || UNKNOWN_OPERATORS.has(c.operator)))
                kind = 'clientDependent';
            return { ...r, kind };
        });
    const summary = {};
    for (const r of out) summary[r.kind] = (summary[r.kind] ?? 0) + 1;
    return { rules: out, summary };
}

/** Values of one Azure match variable for this request (array of strings), or null if unknown. */
function variableValues(v, req) {
    const sel = (v.selector ?? '').toLowerCase();
    switch (v.variableName) {
        case 'RequestUri':
            return [req.path ?? ''];
        case 'QueryString':
            return [(req.path ?? '').split('?')[1] ?? ''];
        case 'RequestMethod':
            return [req.method ?? 'GET'];
        case 'RequestBody':
            return [req.body ?? ''];
        case 'RequestHeaders':
            return Object.entries(req.headers ?? {}).filter(([k]) => !sel || k.toLowerCase() === sel).map(([, val]) => String(val));
        case 'RequestCookies': {
            const cookies = String(req.headers?.cookie ?? '').split(/;\s*/).filter(Boolean).map(c => c.split('='));
            return cookies.filter(([k]) => !sel || k.toLowerCase() === sel).map(([, ...val]) => val.join('='));
        }
        case 'PostArgs': {
            if (!/application\/x-www-form-urlencoded/i.test(req.headers?.['content-type'] ?? '')) return [];
            return [...new URLSearchParams(req.body ?? '')].filter(([k]) => !sel || k.toLowerCase() === sel).map(([, val]) => val);
        }
        default:
            return null;
    }
}

function matchOne(op, value, mv, ci) {
    const a = ci ? value.toLowerCase() : value;
    const b = ci ? mv.toLowerCase() : mv;
    switch (op) {
        case 'Any': return true;
        case 'Equal': return a === b;
        case 'Contains': return a.includes(b);
        case 'BeginsWith': return a.startsWith(b);
        case 'EndsWith': return a.endsWith(b);
        case 'Regex': return new RegExp(mv, ci ? 'i' : '').test(value);
        default: return null;
    }
}

/** true / false / null for one condition; ci = case-insensitive comparison. */
function evalCondition(c, req, ci) {
    if (UNKNOWN_OPERATORS.has(c.operator)) return null;
    let unknown = false;
    let hit = false;
    for (const v of c.matchVariables ?? []) {
        if (UNKNOWN_VARIABLES.has(v.variableName)) { unknown = true; continue; }
        const values = variableValues(v, req);
        if (values === null) { unknown = true; continue; }
        for (let val of values) {
            for (const t of c.transforms ?? []) val = TRANSFORMS[t] ? TRANSFORMS[t](val) : val;
            const r = c.operator === 'Any' ? true : (c.matchValues ?? []).some(mv => matchOne(c.operator, val, mv, ci));
            if (r === null) unknown = true;
            if (r) hit = true;
        }
    }
    const res = hit ? true : unknown ? null : false;
    return res === null ? null : c.negationConditon ? !res : res;
}

function evalRule(rule, req, ci) {
    let result = true;
    for (const c of rule.matchConditions) {
        const r = evalCondition(c, req, ci);
        if (r === false) return false;
        if (r === null) result = null;
    }
    return result;
}

/**
 * Returns { results: [...], decision: { action, rule } | null, uncertain: bool }.
 * results[].status: matched | notMatched | unknown | ambiguous | rateLimit | otherHost | clientDependent | disabled | skipped | regexError
 * clientDependent rules (client IP / geo) are listed, not evaluated: they don't make every verdict uncertain.
 */
export function evaluateCustomRules(rules, req) {
    const results = [];
    let decision = null;
    let uncertain = false;
    for (const rule of rules) {
        const base = { name: rule.name, priority: rule.priority, action: rule.action };
        if (['disabled', 'otherHost', 'rateLimit', 'clientDependent'].includes(rule.kind)) {
            results.push({ ...base, status: rule.kind });
            continue;
        }
        if (decision) {
            results.push({ ...base, status: 'skipped' });
            continue;
        }
        let cs, ci;
        try {
            cs = evalRule(rule, req, false);
            ci = evalRule(rule, req, true);
        } catch (e) {
            results.push({ ...base, status: 'regexError', detail: e.message });
            continue;
        }
        let status;
        if (cs === null || ci === null) status = cs === true || ci === true ? 'ambiguous' : 'unknown';
        else if (cs !== ci) status = 'ambiguous';
        else status = cs ? 'matched' : 'notMatched';
        const r = { ...base, status };
        if (status === 'ambiguous') r.detail = `case-sensitive: ${fmt(cs)}, case-insensitive: ${fmt(ci)}. Default assumes case-sensitive.`;
        if (status === 'unknown') r.detail = 'Depends on client IP / geo or an unsupported operator.';
        results.push(r);
        // Default reading: case-sensitive outcome decides.
        if (status === 'matched' || (status === 'ambiguous' && cs === true)) {
            if (rule.action === 'Allow' || rule.action === 'Block') decision = { action: rule.action, rule: rule.name, priority: rule.priority };
        } else if (status === 'unknown' && rule.action !== 'Log') {
            uncertain = true;
        }
    }
    return { results, decision, uncertain };
}

const fmt = v => (v === null ? 'unknown' : v ? 'match' : 'no match');
