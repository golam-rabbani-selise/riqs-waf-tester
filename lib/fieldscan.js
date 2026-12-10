// Field scan: puts ordinary-but-risky user inputs into every user-typed field of a request shape and records which
// policy blocks which field on which rule. Shows what the WAF would do to fields that happened to hold plain text in
// the cases seen so far. Runs on the local engines only, with synthetic values.

/** Legitimate inputs users type that WAF rules are known (or likely) to mistake for attacks. */
export const PATTERNS = [
    { id: 'p-plain', label: 'Rich text paragraph', value: '<p>Text eins</p><p>Text zwei</p>' },
    { id: 'p-umlaut', label: 'Rich text with ü', value: '<p>Prüfung der Türe</p>' },
    { id: 'p-style', label: 'Rich text with style', value: '<p><span style="color:rgb(0,10,27);"><strong>Wichtig</strong></span></p>' },
    { id: 'p-link', label: 'Rich text link', value: '<p><a href="https://www.example.ch/info">Info</a></p>' },
    { id: 'p-list', label: 'Rich text list', value: '<ul><li>Material</li><li>Montage</li></ul>' },
    { id: 'pipe', label: 'Pipe list', value: 'Auftragspauschale | Material, Montage' },
    { id: 'parens', label: 'Bracket pairs', value: 'Montage (3) (Material)' },
    { id: 'file', label: 'File name with (n)', value: 'Offerte 2-(neu).pdf' },
    { id: 'arrow', label: 'Arrow -->', value: 'Wasser --> Ablauf prüfen' },
    { id: 'gt-paren', label: '>(…) note', value: 'Kosten >(inkl. MwSt)' },
    { id: 'and-more', label: '& more', value: 'Partner & more details' },
    { id: 'semicolons', label: 'Semicolon list', value: 'Kabel; Stecker; Dose' },
    { id: 'apostrophe', label: "Amount 5'000", value: "CHF 5'000.– pro Monat" },
    { id: 'quotes', label: 'Quotes', value: '«Spezial» "Test" \'Muster\'' },
    { id: 'newlines', label: 'Line breaks', value: 'Zeile 1\nZeile 2\r\nZeile 3' },
    { id: 'dollar', label: '$ with brackets', value: 'Preis $r (1)' },
    { id: 'url', label: 'Plain link', value: 'https://www.example.ch/info?id=1' },
    { id: 'email', label: 'E-mail', value: 'name.vorname@example.ch' },
    { id: 'percent', label: 'Percent and fractions', value: '50% Rabatt, 3/4 Zoll, 1/2 Tag' },
    { id: 'hash-at', label: '# and @', value: 'Pos. #12 @Montag' },
    { id: 'french', label: 'French accents', value: 'matériaux à 2.5 m² – déjà réglé' },
    { id: 'sql-words', label: 'SQL-sounding words', value: 'Please select the best option or update the order later' },
    { id: 'win-path', label: 'Windows path', value: 'C:\\Users\\Dokumente\\Offerte.pdf' },
    { id: 'dotdot', label: '../ reference', value: 'siehe ../Anhang/Foto' },
    { id: 'umlaut-gt', label: 'ü then >', value: 'Prüfung > 5 mm' },
    { id: 'math', label: 'Comparison', value: 'Breite = Breite, Höhe > 2 m' }
];

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T[\d:.]+Z?)?$/;
const CODE = /^([A-Z0-9_]+|[a-z]+(-[a-z]+)*)$/; // enum keys (AUDIT_PHASE) and slugs (audit-phase)
const NOT_TEXT_KEY = /(Id|Ids|Date|Time|At|Guid|Hash|Confidence|Count|By|Language|Status|Type|Category|UUID)$|^(Roles|Ids)Allowed|^(Tags|Stats)$/;
// A field that was null in every sample counts as text only if its name says so (else it's likely a number or an object).
const TEXT_KEY = /(Remark|Comment|Description|Name|Title|Reason|Text|Note|Subject|Message|Street|City|Number|Mail|Phone)/i;

/**
 * User-typed string fields of a request body, from sample bodies (paths only; values are only classified, never kept).
 * Returns [{ path, selector }], where `path` marks arrays with [] (CasePayload.CaseServiceList[].Remarks).
 */
export function textFields(bodies) {
    const seen = new Map(); // path -> { text: bool, sawString: bool, key }
    const walk = (v, path, key) => {
        if (Array.isArray(v)) return v.forEach(x => walk(x, path + '[]', key));
        if (v && typeof v === 'object') return Object.entries(v).forEach(([k, x]) => walk(x, path ? `${path}.${k}` : k, k));
        if (typeof v !== 'string' && v !== null) return;
        const s = seen.get(path) ?? seen.set(path, { text: false, sawString: false, key }).get(path);
        if (typeof v === 'string' && v.trim()) {
            s.sawString = true;
            if (!GUID.test(v) && !ISO_DATE.test(v) && !CODE.test(v)) s.text = true;
        }
    };
    for (const b of bodies) {
        try { walk(typeof b === 'string' ? JSON.parse(b) : b, '', ''); } catch { /* not JSON */ }
    }
    const objectPaths = new Set([...seen.keys()].flatMap(p => p.split('.').slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join('.'))));
    return [...seen.entries()]
        .filter(([path, s]) => !NOT_TEXT_KEY.test(s.key) && !objectPaths.has(path) && (s.text || (!s.sawString && TEXT_KEY.test(s.key))) && !/^(ActionName|Context|ProcessType)$/.test(path))
        .map(([path]) => ({ path, selector: path.replace(/\[\]/g, '') }))
        .sort((a, b) => a.path.localeCompare(b.path));
}

/** Sets a value at an array-marked path inside `obj` (arrays get a single element). */
function setPath(obj, path, value) {
    const parts = path.split('.');
    let cur = obj;
    parts.forEach((p, i) => {
        const isArr = p.endsWith('[]');
        const k = isArr ? p.slice(0, -2) : p;
        const last = i === parts.length - 1;
        if (isArr) {
            cur[k] ??= [last ? value : {}];
            if (last) cur[k][0] = value;
            else { if (typeof cur[k][0] !== 'object' || cur[k][0] === null) cur[k][0] = {}; cur = cur[k][0]; }
        } else if (last) cur[k] = value;
        else { if (typeof cur[k] !== 'object' || cur[k] === null) cur[k] = {}; cur = cur[k]; }
    });
    return obj;
}

export const bodyWith = (fields, value) => JSON.stringify(fields.reduce((o, f) => setPath(o, f.path, value), {}));

const hitsOn = (result, selector) => result.managed.filter(m => m.score > 0 && (m.selector ?? '').toLowerCase() === selector.toLowerCase());

/**
 * Puts several fields into one body; a field whose path clashes with one already placed (same key used as text in one
 * endpoint and as an object or array in another) goes to the next body.
 */
export function packBodies(fields, value) {
    const bodies = [];
    for (const f of fields) {
        let placed = false;
        for (const b of bodies) {
            try {
                const before = JSON.stringify(b.obj);
                setPath(b.obj, f.path, value);
                if (getPath(b.obj, f.path) !== value) { b.obj = JSON.parse(before); continue; }
                b.fields.push(f);
                placed = true;
                break;
            } catch { /* clash */ }
        }
        if (!placed) bodies.push({ obj: setPath({}, f.path, value), fields: [f] });
    }
    return bodies.map(b => ({ body: JSON.stringify(b.obj), fields: b.fields }));
}

function getPath(obj, path) {
    let cur = obj;
    for (const p of path.split('.')) {
        const k = p.endsWith('[]') ? p.slice(0, -2) : p;
        cur = cur?.[k];
        if (p.endsWith('[]')) cur = cur?.[0];
    }
    return cur;
}

/**
 * Runs the scan. `run(req)` tests a request against the policies and returns their results.
 * Per input, every field goes into one batched body. A field whose own hits reach the policy's threshold blocks on its
 * own (anomaly scores add up per field); one below the threshold is re-tested alone to be sure.
 */
export async function scan({ fields, path, run, patterns = PATTERNS, onProgress = () => {} }) {
    const req = body => ({ method: 'POST', path, headers: { 'content-type': 'application/json' }, body, label: 'field scan (synthetic)', notes: [] });
    const cells = []; // { pattern, field, policy, rules, msgs, score }
    const push = (pat, f, r, hits) => cells.push({
        pattern: pat.id, field: f.selector, policy: r.policy, rules: [...new Set(hits.map(m => m.id))],
        msgs: Object.fromEntries(hits.map(m => [m.id, m.msg])), score: hits.reduce((s, m) => s + m.score, 0)
    });
    let done = 0;
    for (const pat of patterns) {
        for (const batch of packBodies(fields, pat.value)) {
            const results = await run(req(batch.body));
            const confirm = new Set();
            for (const r of results) for (const f of batch.fields) {
                const hits = hitsOn(r, f.selector);
                const score = hits.reduce((s, m) => s + m.score, 0);
                if (score >= (r.threshold ?? 5)) push(pat, f, r, hits);
                else if (score > 0) confirm.add(f);
            }
            for (const f of confirm) {
                for (const r of await run(req(bodyWith([f], pat.value)))) {
                    if (r.verdict === 'block') push(pat, f, r, r.managed.filter(m => m.score > 0));
                }
            }
        }
        onProgress(++done, patterns.length);
    }
    return cells;
}

/** Groups cells by policy -> rule -> field, with the patterns that trigger each. */
export function summarize(cells, patterns = PATTERNS) {
    const label = Object.fromEntries(patterns.map(p => [p.id, p.label]));
    const groups = new Map();
    for (const c of cells) for (const rule of c.rules) {
        const key = [c.policy.id, rule, c.field].join('|');
        const g = groups.get(key) ?? groups.set(key, { policy: c.policy.name, policyId: c.policy.id, env: c.policy.env, azurePolicy: c.policy.policyName, rule, ruleMessage: c.msgs?.[rule] ?? '', field: c.field, patterns: new Set() }).get(key);
        g.patterns.add(label[c.pattern] ?? c.pattern);
    }
    return [...groups.values()]
        .map(g => ({ ...g, patterns: [...g.patterns], ask: `Exclude rule ${g.rule} for RequestArgNames Equals "${g.field}"` }))
        .sort((a, b) => a.env.localeCompare(b.env) || a.policy.localeCompare(b.policy) || a.rule.localeCompare(b.rule) || a.field.localeCompare(b.field));
}
