// Endpoint extraction from C# source, with a tiny synthetic backend.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { extractEndpoints } from '../lib/endpoints.js';

test('extractEndpoints: POST actions, [FromBody] classes, nesting, lists, base classes, enums, ignored and DLL types', () => {
    const root = mkdtempSync(join(tmpdir(), 'wt-backend-'));
    try {
        mkdirSync(join(root, 'src', 'WebService'), { recursive: true });
        mkdirSync(join(root, 'src', 'Commands'), { recursive: true });
        writeFileSync(join(root, 'src', 'WebService', 'PCXCommandController.cs'), `
            public class PCXCommandController : ControllerBase {
                [HttpPost]
                [Authorize]
                public async Task<CommandResponse> UpsertScope([FromBody] UpsertScopeCommand command) { return null; }
                [HttpGet]
                public string Ping() => "x";
                [HttpPost]
                public Task<bool> ProcessCase([FromBody] ProcessCaseCommand command) => null;
            }`);
        writeFileSync(join(root, 'src', 'Commands', 'Commands.cs'), `
            public enum ScopeType { General, Regulation }
            public class BaseCommand { public string CorrelationId { get; set; } public string Note { get; set; } }
            public class UpsertScopeCommand : BaseCommand, ICommand {
                public ScopeType ScopeType { get; set; }
                public Condition GeneralCondition { get; set; }
                public List<Condition> Others { get; set; }
                public int Count { get; set; }
                [JsonIgnore] public string Hidden { get; set; }
                [JsonProperty("custom_name")] public string Renamed { get; set; }
            }
            public class Condition { public Texts Text { get; set; } public string Link1 { get; set; } public Guid Id { get; set; } }
            public class Texts { public string De { get; set; } public string En { get; set; } }
            public class ProcessCaseCommand { public InsuranceCase CasePayload { get; set; } public string ProcessType { get; set; } }`);
        const eps = extractEndpoints(root);
        assert.deepEqual(eps.map(e => e.path), ['/api/business-praxismonitor/PraxisMonitorWebService/PCXCommand/ProcessCase', '/api/business-praxismonitor/PraxisMonitorWebService/PCXCommand/UpsertScope']);
        const up = eps.find(e => e.action === 'UpsertScope');
        assert.deepEqual(up.body, {
            CorrelationId: 'sample text', Note: 'sample text',
            GeneralCondition: { Text: { De: 'sample text', En: 'sample text' }, Link1: 'sample text' },
            Others: [{ Text: { De: 'sample text', En: 'sample text' }, Link1: 'sample text' }],
            custom_name: 'sample text'
        });
        const pc = eps.find(e => e.action === 'ProcessCase');
        assert.deepEqual(pc.unknownTypes, ['InsuranceCase']);
        assert.deepEqual(pc.body, { ProcessType: 'sample text' });
        const full = extractEndpoints(root, { includeScalars: true });
        const fullScope = full.find(e => e.action === 'UpsertScope');
        assert.equal(fullScope.body.Count, 0);
        assert.equal(fullScope.body.ScopeType, 0);
        assert.equal(fullScope.body.Others[0].Id, '00000000-0000-0000-0000-000000000000');
        assert.equal(fullScope.body.custom_name, 'sample text');
        const fullCase = full.find(e => e.action === 'ProcessCase');
        assert.equal(fullCase.body.CasePayload, null);
        assert.deepEqual(fullCase.unknownTypes, ['InsuranceCase']);
    } finally { rmSync(root, { recursive: true, force: true }); }
});
