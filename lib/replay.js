// Replays real IPEX insurance cases through the WAF engines, to find saves the WAF would block.
// Cases are read from prod with the user's own login (PCXQuery/GetInsuranceCase, read-only), turned into the body the
// case edit screen sends to PCXCommand/ProcessCaseInfo, and tested locally. Nothing is sent to prod except the read queries.
// The token is kept in memory for the job only; it is never written to disk or the log.
import { createHash } from 'node:crypto';

const ALLOWED_API_HOSTS = /^(app\.ipex\.ch|[a-z0-9-]+\.selisestage\.com)$/;
const SAVE_PATH = '/api/business-pcx/PCXWebService/PCXCommand/ProcessCaseInfo'; // only tested locally, never sent
// The only prod call the replay makes: the read query the app uses to open a case.
const PROD_QUERY_PATH = '/api/business-pcx/PCXWebService/PCXQuery/GetInsuranceCase';

/** Every prod call goes through here, so nothing but GetInsuranceCase can ever reach prod. */
function prodRead(login, body) {
    const url = new URL(PROD_QUERY_PATH, login.apiBase);
    if (url.protocol !== 'https:' || !ALLOWED_API_HOSTS.test(url.hostname) || url.pathname !== PROD_QUERY_PATH || url.search) {
        throw new Error(`Refusing to call ${url.href}: the replay only reads cases with GetInsuranceCase.`);
    }
    return fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json', ...login.headers },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(60_000)
    });
}

/** Top-level case fields the edit form sends (case-form.service.ts createCaseForm) plus what retainCaseDataOnEdit copies back. */
const FORM_FIELDS = [
    'CaseReferenceInfo', 'InsuranceClaimNumber', 'InsuranceOfficerName', 'InsuranceOfficerEmail', 'OrderDate', 'ZipCodeOfIssuer',
    'BackofficeUserId', 'BackOfficeUserName', 'BackOfficeProfileImageId', 'InspectorUserId', 'InspectorUserName', 'InspectorProfileImageId',
    'InvoiceType', 'CaseStatus', 'EmailConversationId', 'PrimaryEmailConversation', 'EmailConversationInfos', 'CaseServiceList',
    'PolicyHolderInfo', 'InspectorAnswerList', 'IsVotingDone', 'CaseReportNumber', 'IsSelectedForQualityCheck', 'IsQualityCheckDone',
    'LiabilityAssesmentAdditinalComment', 'EmailRecivedDate', 'DocumentProcessingStatus', 'SLAType', 'ObjectStreet', 'ObjectStreetNumber',
    'ObjectCity', 'IsNegativeTotalSavedCost', 'RegulationInfo', 'Language', 'SiteId', 'HasUnsuccessfulConsultation', 'HasCallBackRequest',
    'CaseCreationStatus', 'UploadIpexAdditionalInfo', 'AutoCheckStatus', 'InsuranceOfficerPhoneNumber', 'IsFlag', 'QualityCheckInfo',
    'ServiceRejectionInfo', 'AutoClearing',
    // retainCaseDataOnEdit + ReadOnlyProperties
    'ItemId', 'CaseDocumentList', 'IsActive', 'CaseInvoice', 'CaseReportList', 'ConnectedCases', 'CaseType', 'SLATypeDetails',
    'IsFromJarowa', 'JarowaWorkorderInfo', 'JarowaDescription', 'ReadOnlyProperties'
];

/** whiteSpaceTrimmer: trims every string; an HTML document with no visible text becomes ''. */
function trim(v) {
    if (typeof v === 'string') {
        if (v.includes('</html>')) {
            const text = v.replace(/(\r\n\t|\n|\r|\t)/gm, '').replace(/<(script|style|head)[\s\S]*?<\/\1>/gi, '').replace(/<[^>]*>/g, '').replace(/&nbsp;/g, ' ').trim();
            if (!text) return '';
        }
        return v.trim();
    }
    if (Array.isArray(v)) return v.map(trim);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, trim(x)]));
    return v;
}

/**
 * The ProcessCaseInfo body the case edit screen would send for this stored case. Nested parts are kept as stored, so it can
 * include a few fields the form would drop; free-text and HTML fields, which are what the WAF reacts to, are the same.
 */
export function saveBody(c) {
    const data = {};
    for (const k of FORM_FIELDS) if (k in c) data[k] = c[k];
    if (!data.CaseStatus) data.CaseStatus = { Key: 'AUDIT_PHASE', Value: 'audit-phase' };
    data.IsSelectedForQualityCheck = false;
    data.IsQualityCheckDone = false;
    const payload = trim(data);
    payload.CaseServiceList = (payload.CaseServiceList ?? []).filter(s => !s?.IsServiceDeleted).map(s => s?.ServiceItem
        ? { ...s, ServiceItem: { ...s.ServiceItem, ServiceSubItemList: (s.ServiceItem.ServiceSubItemList ?? []).filter(x => !x?.IsSubItemDeleted) } }
        : s);
    return JSON.stringify({
        CasePayload: payload,
        // The app sends a fresh GUID; derive one from the case version instead, so replaying the same case again
        // gives the same body and history keeps one entry for it.
        NotificationSubscriptionId: stableGuid(`${c.ItemId}|${JSON.stringify(c.LastUpdateDate ?? '')}`),
        ActionName: 'process-case',
        Context: 'process-case',
        ProcessType: 'updatecase',
        EnableAutoCheck: false,
        ConsultationCallBackRequests: [],
        CaseFoldedState: { CaseId: c.ItemId ?? null, IpexSusi: false, CaseReference: false, InsuranceOfficer: false, PolicyHolderInfo: false, ServiceAddress: false },
        IsSendRejectionMail: false,
        CaseStatusDurationLog: null,
        InsuranceConnectedCase: null
    });
}

function stableGuid(seed) {
    const h = createHash('sha256').update(seed).digest('hex');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const dateOf = v => (v && typeof v === 'object' ? v.$date ?? v.Date : v);
const caseRef = c => c.CaseReportNumber || c.InsuranceClaimNumber || c.ItemId;

/**
 * Login and API base from a "Copy as cURL" of any request the IPEX app sends, or from a bare token.
 * Returns { apiBase, headers } where headers carry only what authenticates the read query.
 */
export function parseLogin(input) {
    const text = String(input ?? '').trim();
    if (!text) throw new Error('Paste a "Copy as cURL" of any IPEX API request, or the bearer token.');
    if (!/^curl\s/.test(text)) {
        const token = text.replace(/^authorization:\s*/i, '').replace(/^bearer\s+/i, '');
        if (/\s/.test(token)) throw new Error('That is not a token or a cURL command.');
        return { apiBase: 'https://app.ipex.ch', headers: { authorization: `bearer ${token}` } };
    }
    const url = text.match(/curl\s+(?:--url\s+)?['"]?(https:\/\/[^'"\s]+)/)?.[1];
    if (!url) throw new Error('No https URL found in the cURL command.');
    const u = new URL(url);
    if (!ALLOWED_API_HOSTS.test(u.hostname)) throw new Error(`Only app.ipex.ch or *.selisestage.com APIs are allowed, not ${u.hostname}.`);
    const headers = {};
    for (const m of text.matchAll(/(?:-H|--header)\s+(?:\$?'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")/g)) {
        const h = (m[1] ?? m[2]).match(/^\s*([^:]+):\s*(.*)$/);
        if (h && /^(authorization|cookie|origin|referer)$/i.test(h[1])) headers[h[1].toLowerCase()] = h[2];
    }
    const cookie = text.match(/(?:-b|--cookie)\s+(?:\$?'([^']*)'|"([^"]*)")/);
    if (cookie) headers.cookie = cookie[1] ?? cookie[2];
    if (!headers.authorization && !headers.cookie) throw new Error('The cURL command has no Authorization header or cookies.');
    return { apiBase: u.origin, headers };
}

/** One page of cases updated in [from, to), oldest first. */
async function fetchCases(login, from, to, pageSize) {
    const res = await prodRead(login, {
            SortBy: '{LastUpdateDate: 1, _id: 1}',
            FilterString: `{LastUpdateDate: {'$gte': ISODate('${from}'), '$lt': ISODate('${to}')}}`,
            PageNumber: 0,
            PageSize: pageSize,
            IsProjectionEnable: false
    });
    if (res.status === 401 || res.status === 403) {
        const err = new Error(res.status === 401 ? 'The login has expired. Paste a fresh cURL or token and resume.' : 'Prod refused the query (403). Check the login.');
        err.auth = true;
        throw err;
    }
    if (!res.ok) throw new Error(`GetInsuranceCase returned HTTP ${res.status}.`);
    const d = await res.json();
    if (d.ErrorMessage) throw new Error(`GetInsuranceCase: ${d.ErrorMessage}`);
    return { cases: d.Results ?? [], total: d.TotalCount ?? null };
}

/**
 * A replay job. `test(req)` runs the request against the ticked policies and returns { results, summary };
 * `keep(req, results)` stores a blocked one in history and returns its request id.
 */
export class Replay {
    constructor({ test, keep, log = () => {} }) {
        Object.assign(this, { test, keep, log });
        this.state = { status: 'idle' };
    }

    status() {
        const { login, seen, ...s } = this.state;
        return s;
    }

    start({ login, from, to, pageSize = 20, delayMs = 800 }) {
        if (this.state.status === 'running') throw new Error('A replay is already running.');
        const f = new Date(from), t = new Date(to);
        if (isNaN(f) || isNaN(t) || f >= t) throw new Error('Pick a valid date range (from before to).');
        if (t - f > 93 * 86400_000) throw new Error('Keep the range to 3 months or less.');
        this.state = {
            status: 'running', from: f.toISOString(), to: t.toISOString(), cursor: f.toISOString(), seen: new Set(), login,
            pageSize: Math.min(Math.max(pageSize, 1), 50), delayMs: Math.max(delayMs, 300),
            total: null, fetched: 0, tested: 0, passed: 0, blocked: 0, errors: 0, blockedCases: [], byPolicy: {}, startedAt: new Date().toISOString(),
            label: `Replay ${f.toISOString().slice(0, 10)}..${t.toISOString().slice(0, 10)}`
        };
        this.#run();
        return this.status();
    }

    /** Continues a job that stopped (expired login, error, stop), from where it was, optionally with a new login. */
    resume(login) {
        const s = this.state;
        if (s.status === 'running') throw new Error('The replay is already running.');
        if (!s.cursor) throw new Error('Nothing to resume.');
        if (login) s.login = login;
        if (!s.login) throw new Error('Paste the login again to resume.');
        s.status = 'running';
        s.error = null;
        this.#run();
        return this.status();
    }

    stop() {
        if (this.state.status === 'running') this.state.stopping = true;
        return this.status();
    }

    async #run() {
        const s = this.state;
        try {
            while (!s.stopping) {
                const { cases, total } = await fetchCases(s.login, s.cursor, s.to, s.pageSize);
                if (s.total === null && total !== null) s.total = total;
                const fresh = cases.filter(c => !s.seen.has(c.ItemId));
                for (const c of fresh) {
                    s.seen.add(c.ItemId);
                    s.fetched++;
                    const req = { method: 'POST', path: SAVE_PATH, headers: { 'content-type': 'application/json' }, body: saveBody(c), label: `${s.label}: case ${caseRef(c)}`, notes: [] };
                    try {
                        const { results, summary } = await this.test(req);
                        s.tested++;
                        for (const r of results) {
                            const p = (s.byPolicy[r.policy.name] ??= { block: 0, pass: 0 });
                            p[r.verdict === 'block' ? 'block' : 'pass']++;
                        }
                        if (summary.verdict === 'block') {
                            s.blocked++;
                            const requestId = this.keep(req, results);
                            s.blockedCases.push({ requestId, case: caseRef(c), itemId: c.ItemId, lastUpdate: dateOf(c.LastUpdateDate), blockedBy: results.filter(r => r.verdict === 'block').map(r => ({
                                policy: r.policy.name,
                                rules: [...r.managed.filter(m => m.score > 0).map(m => m.id), ...(r.customDecision?.action === 'Block' ? [r.customDecision.rule] : [])]
                            })) });
                        } else s.passed++;
                    } catch (e) {
                        s.errors++;
                        this.log(`replay: case ${c.ItemId} not tested: ${e.message}`);
                    }
                }
                // Keyset paging on LastUpdateDate: robust if cases move out of the window while the job runs.
                const last = dateOf(cases.at(-1)?.LastUpdateDate);
                if (cases.length < s.pageSize || !last) { s.cursor = null; break; }
                if (!fresh.length) {
                    // A whole page shares one timestamp we've already seen: step past it.
                    s.cursor = new Date(new Date(last).getTime() + 1).toISOString();
                } else s.cursor = new Date(last).toISOString();
                await new Promise(r => setTimeout(r, s.delayMs));
            }
            s.status = s.stopping ? 'stopped' : 'done';
        } catch (e) {
            s.status = 'error';
            s.error = e.message;
            if (e.auth) s.login = null;
        } finally {
            s.stopping = false;
            s.finishedAt = new Date().toISOString();
            if (s.status === 'done') s.login = null;
        }
    }
}
