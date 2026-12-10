// Read exact field values from the sent JSON, preserving nested array positions.
export function reportFieldValues(body, selector) {
    try { if (typeof body === 'string') body = JSON.parse(body); } catch { return []; }
    const parts = selector.replace(/\[\]/g, '').split('.');
    const found = [];
    const walk = (value, index, path) => {
        if (Array.isArray(value)) return value.forEach((item, i) => walk(item, index, `${path}[${i}]`));
        if (index === parts.length) { found.push({ field: path || selector, value }); return; }
        const key = parts[index];
        if (value && typeof value === 'object' && Object.hasOwn(value, key)) walk(value[key], index + 1, path ? `${path}.${key}` : key);
    };
    walk(body, 0, '');
    return found;
}
export const reportCode = value => {
    const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    const fence = '`'.repeat(Math.max(3, ...[...String(text ?? '').matchAll(/`+/g)].map(m => m[0].length + 1)));
    return `${fence}\n${text ?? ''}\n${fence}`;
};
