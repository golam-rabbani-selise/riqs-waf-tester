// Endpoint shapes from the RiQS .NET backend source (../l3-netcore-riqs-business): every POST action with a [FromBody]
// command/query class, expanded into the JSON field paths the frontend can send. Only source code is read.
// Types that live in compiled DLLs (e.g. InsuranceCase) can't be expanded; they're listed in `unknownTypes`.
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const BASE_PATH = '/api/business-praxismonitor/PraxisMonitorWebService';
const PRIMITIVE = new Set(['int', 'long', 'short', 'byte', 'sbyte', 'uint', 'ulong', 'ushort', 'double', 'float', 'decimal', 'bool',
    'DateTime', 'DateTimeOffset', 'Guid', 'TimeSpan', 'char', 'Int32', 'Int64', 'Double', 'Decimal', 'Boolean', 'DateOnly', 'TimeOnly', 'IFormFile', 'Stream', 'byte[]']);
const FREE = new Set(['object', 'dynamic', 'JObject', 'JToken', 'JArray', 'BsonDocument', 'ExpandoObject', 'JsonElement']);
const LIST = /^(?:List|IList|IEnumerable|ICollection|IReadOnlyList|IReadOnlyCollection|HashSet|ISet|Collection)<(.+)>$/;
const DICT = /^(?:Dictionary|IDictionary|IReadOnlyDictionary|SortedDictionary)<\s*[\w.]+\s*,\s*(.+)>$/;

function csFiles(dir, out = []) {
    for (const name of readdirSync(dir)) {
        if (/^(bin|obj|node_modules|\.git|TestResults)$/i.test(name) || /test/i.test(name) && dir.endsWith('src')) continue;
        const p = join(dir, name);
        const st = statSync(p);
        if (st.isDirectory()) csFiles(p, out);
        else if (name.endsWith('.cs')) out.push(p);
    }
    return out;
}

/** Text between the brace at `open` and its match. */
function block(src, open) {
    let depth = 0;
    for (let i = open; i < src.length; i++) {
        if (src[i] === '{') depth++;
        else if (src[i] === '}' && --depth === 0) return src.slice(open + 1, i);
    }
    return src.slice(open + 1);
}

const stripComments = s => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"])\/\/.*$/gm, '$1');

/** Classes (name -> { props: [{type, name, json}], bases }) and enum names from the backend source. */
export function indexTypes(root) {
    const classes = new Map();
    const enums = new Set();
    for (const f of csFiles(root)) {
        const src = stripComments(readFileSync(f, 'utf8'));
        for (const m of src.matchAll(/\benum\s+(\w+)/g)) enums.add(m[1]);
        for (const m of src.matchAll(/\b(?:class|record)\s+(\w+)(?:<[^>{]+>)?(?:\s*\([^)]*\))?\s*(?::\s*([^{]+?))?\s*(?:where\s[^{]+)?\{/g)) {
            const body = block(src, m.index + m[0].length - 1);
            // Drop nested type bodies so their properties don't leak into the outer class.
            let flat = body;
            for (const n of body.matchAll(/\b(?:class|record|struct|enum)\s+\w+[^{]*\{/g)) flat = flat.replace(block(body, n.index + n[0].length - 1), '');
            const props = [];
            for (const p of flat.matchAll(/((?:\[[^\]]*\]\s*)*)public\s+(?:virtual\s+|override\s+|new\s+|required\s+)*([\w.<>\[\],?\s]+?)\s+(\w+)\s*\{\s*(?:get|init|set)/g)) {
                if (/\[(?:JsonIgnore|BsonIgnore)\b/.test(p[1])) continue;
                const json = p[1].match(/\[(?:JsonProperty|JsonPropertyName)\(\s*"([^"]+)"/)?.[1];
                props.push({ type: p[2].replace(/\s+/g, ''), name: p[3], json });
            }
            const bases = (m[2] ?? '').split(',').map(b => b.trim().replace(/<.*$/, '')).filter(b => b && !/^I[A-Z]/.test(b));
            const prev = classes.get(m[1]);
            if (!prev || props.length > prev.props.length) classes.set(m[1], { props, bases, file: f });
        }
    }
    return { classes, enums };
}

/**
 * A synthetic body for a type: every string (or free-form) leaf holds 'sample text', arrays hold one element.
 * Returns { body, unknown } where `unknown` lists types that couldn't be expanded.
 */
export function sampleBody(typeName, idx, unknown = new Set(), stack = [], includeScalars = false) {
    const t = typeName.replace(/\?$/, '').replace(/^(?:System\.)?/, '').replace(/^.*\./, m => (typeName.includes('<') ? m : ''));
    if (t === 'string' || t === 'String') return 'sample text';
    if (FREE.has(t)) return 'sample text';
    if (PRIMITIVE.has(t) || idx.enums.has(t)) {
        if (!includeScalars) return undefined;
        if (/^(bool|Boolean)$/.test(t)) return false;
        if (/^(DateTime|DateTimeOffset|DateOnly)$/.test(t)) return '2026-01-01T00:00:00Z';
        if (t === 'Guid') return '00000000-0000-0000-0000-000000000000';
        if (/^(char|TimeSpan|TimeOnly)$/.test(t)) return 'sample';
        if (/^(IFormFile|Stream|byte\[\])$/.test(t)) return null;
        return 0;
    }
    const arr = t.match(LIST) ?? t.match(/^(.+)\[\]$/);
    if (arr) { const v = sampleBody(arr[1], idx, unknown, stack, includeScalars); return v === undefined ? undefined : [v]; }
    const dict = t.match(DICT);
    if (dict) { const v = sampleBody(dict[1], idx, unknown, stack, includeScalars); return v === undefined ? undefined : { Key: v }; }
    const name = t.replace(/<.*$/, '');
    const cls = idx.classes.get(name);
    if (!cls) { unknown.add(name); return includeScalars ? null : undefined; }
    if (stack.includes(name) || stack.length > 8) { if (includeScalars) unknown.add(name + ' (recursive/depth limit)'); return includeScalars ? null : undefined; }
    const out = {};
    const props = [];
    const seenClasses = new Set();
    const collect = n => {
        const c = idx.classes.get(n);
        if (!c || seenClasses.has(n)) return;
        seenClasses.add(n);
        c.bases.forEach(collect);
        props.push(...c.props);
    };
    collect(name);
    for (const p of props) {
        const v = sampleBody(p.type, idx, unknown, [...stack, name], includeScalars);
        if (v !== undefined) out[p.json ?? p.name] = v;
    }
    return Object.keys(out).length || includeScalars ? out : undefined;
}

/** Every POST action with a [FromBody] parameter: { controller, action, path, type, body, unknownTypes }. */
export function extractEndpoints(root, { includeScalars = false } = {}) {
    const src = join(root, 'src');
    if (!existsSync(src)) throw new Error(`Backend source not found at ${root}`);
    const idx = indexTypes(src);
    const out = [];
    for (const f of csFiles(join(src, 'WebService'))) {
        const code = stripComments(readFileSync(f, 'utf8'));
        const controller = code.match(/class\s+(\w+)Controller\b/)?.[1];
        if (!controller) continue;
        for (const m of code.matchAll(/\[HttpPost(?:\("([^"]*)"\))?\][\s\S]*?public\s+(?:async\s+)?[\w<>,\s]+?\s+(\w+)\s*\(([^)]*)\)/g)) {
            const action = m[2];
            const bodyParam = m[3].match(/\[FromBody\]\s*([\w.<>\[\],?]+)\s+\w+/);
            const unknown = new Set();
            const body = bodyParam ? sampleBody(bodyParam[1], idx, unknown, [], includeScalars) : undefined;
            out.push({ controller, action, path: `${BASE_PATH}/${controller}/${m[1] || action}`, type: bodyParam?.[1] ?? null, body: body ?? null, unknownTypes: [...unknown].sort() });
        }
    }
    return out.sort((a, b) => a.path.localeCompare(b.path));
}

// CLI: node lib/endpoints.js [backend root]  -> summary
if (process.argv[1]?.endsWith('endpoints.js')) {
    const root = process.argv[2] ?? join(import.meta.dirname, '..', '..', 'l3-netcore-riqs-business');
    const eps = extractEndpoints(root);
    const strings = b => JSON.stringify(b ?? {}).split('"sample text"').length - 1;
    for (const e of eps) console.log(e.path.padEnd(90), (e.type ?? '-').padEnd(48), String(strings(e.body)).padStart(4), e.unknownTypes.join(','));
    console.log(eps.length, 'POST endpoints;', eps.filter(e => e.body).length, 'with expandable bodies');
}
