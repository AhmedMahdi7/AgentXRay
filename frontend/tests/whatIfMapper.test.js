import test from 'node:test'
import assert from 'node:assert/strict'

import {
    buildWhatIfOptions,
    buildWhatIfChange,
    calculateFindingChange,
    mapWhatIfResult,
    mapWhatIfError,
} from '../src/services/whatIfMapper.js'

// --------------------------------------------------
// Test fixtures
// --------------------------------------------------

function makeGraph() {
    return {
        nodes: [
            {
                id: 'source-1',
                name: 'HTTP POST /chat',
                type: 'UNTRUSTED_SOURCE',
            },
            {
                id: 'llm-1',
                name: 'openai:gpt-4o',
                type: 'LLM',
            },
            {
                id: 'tool-1',
                name: 'run_sql',
                type: 'PRIVILEGED_TOOL',
            },
            {
                id: 'tool-2',
                name: 'send_email',
                type: 'PRIVILEGED_TOOL',
            },
            {
                id: 'resource-1',
                name: 'customers.db',
                type: 'SENSITIVE_RESOURCE',
            },
        ],

        relationships: [
            {
                source: 'source-1',
                target: 'llm-1',
                type: 'DATA_FLOW',
            },
            {
                source: 'llm-1',
                target: 'tool-1',
                type: 'TOOL_INVOCATION',
            },
            {
                source: 'llm-1',
                target: 'tool-2',
                type: 'TOOL_INVOCATION',
            },
            {
                source: 'tool-1',
                target: 'resource-1',
                type: 'RESOURCE_ACCESS',
            },
        ],
    }
}

function makeFinding(
    id,
    type = 'PROMPT_INJECTION',
    path = [
        'source-1',
        'llm-1',
        'tool-1',
    ],
    overrides = {}
) {
    return {
        finding_id: id,

        type,

        classification:
            'INSUFFICIENT_EVIDENCE',

        severity: null,

        risk_score: null,

        risk_assessment_status:
            'INSUFFICIENT_DATA',

        reason:
            'Potential security condition.',

        attack_path: [...path],

        evidence_mapping: {},

        evidence_inventory: {},

        mitre_mapping: {},

        ...overrides,
    }
}

function makeReport(findings) {
    return {
        report_version: '1.2',

        analysis_complete: false,

        coverage_status: 'NOT_MEASURED',

        findings_count: findings.length,

        findings,
    }
}

function summarizeTypes(findings) {
    const result = {}

    for (const finding of findings) {
        result[finding.type] =
            (result[finding.type] || 0) + 1
    }

    return result
}

function makeResponse({
    before = [
        makeFinding('BEFORE-001'),

        makeFinding(
            'BEFORE-002',
            'EXCESSIVE_AGENCY',
            ['llm-1', 'tool-2']
        ),
    ],

    after = [
        makeFinding(
            'AFTER-001',
            'EXCESSIVE_AGENCY',
            ['llm-1', 'tool-2']
        ),
    ],

    removed = 1,

    added = 0,

    retained = 1,
} = {}) {
    return {
        change_id: 'what-if-test',

        description:
            'Hypothetical node removal',

        assessment_type:
            'HYPOTHETICAL_STATIC_ANALYSIS',

        before: makeReport(before),

        after: makeReport(after),

        comparison: {
            before_findings: before.length,

            after_findings: after.length,

            removed_paths: removed,

            added_paths: added,

            retained_paths: retained,

            before_by_type:
                summarizeTypes(before),

            after_by_type:
                summarizeTypes(after),
        },

        limitations: [
            'Results describe hypothetical graph changes.',

            'Removed paths do not prove vulnerabilities are fixed.',

            'Dynamic validation was not rerun.',

            'Detection coverage has not been measured.',
        ],
    }
}

// --------------------------------------------------
// Graph options
// --------------------------------------------------

test('valid graph is available for simulation', () => {
    const result = buildWhatIfOptions(makeGraph())

    assert.equal(result.available, true)
    assert.equal(result.nodes.length, 5)
    assert.equal(result.relationships.length, 4)
})

test('node options use actual names', () => {
    const result = buildWhatIfOptions(makeGraph())

    const node = result.nodes.find(
        item => item.id === 'tool-1'
    )

    assert.equal(node.name, 'run_sql')
    assert.equal(node.value, 'tool-1')
    assert.equal(node.nameAvailable, true)
    assert.match(node.label, /run_sql/)
})

test('node options include component categories', () => {
    const result = buildWhatIfOptions(makeGraph())

    const node = result.nodes.find(
        item => item.id === 'tool-1'
    )

    assert.equal(node.category, 'Privileged tool')
    assert.equal(node.type, 'PRIVILEGED_TOOL')
})

test('relationship options use source and target names', () => {
    const result = buildWhatIfOptions(makeGraph())

    const edge = result.relationships[1]

    assert.equal(edge.sourceName, 'openai:gpt-4o')
    assert.equal(edge.targetName, 'run_sql')
    assert.equal(edge.type, 'TOOL_INVOCATION')

    assert.match(
        edge.label,
        /openai:gpt-4o -> run_sql/
    )
})

test('relationship options preserve original endpoint IDs', () => {
    const result = buildWhatIfOptions(makeGraph())

    const edge = result.relationships[1]

    assert.equal(edge.source, 'llm-1')
    assert.equal(edge.target, 'tool-1')
    assert.equal(edge.value, '1')
})

test('missing graph is unavailable', () => {
    assert.deepEqual(
        buildWhatIfOptions(null),
        {
            available: false,
            nodes: [],
            relationships: [],
        }
    )
})

test('malformed graph is unavailable', () => {
    const result = buildWhatIfOptions({
        nodes: [],
    })

    assert.equal(result.available, false)
})

test('empty valid graph remains available', () => {
    const result = buildWhatIfOptions({
        nodes: [],
        relationships: [],
    })

    assert.equal(result.available, true)
    assert.equal(result.nodes.length, 0)
    assert.equal(result.relationships.length, 0)
})

test('unnamed node falls back to its identifier', () => {
    const graph = makeGraph()

    delete graph.nodes[0].name

    const result = buildWhatIfOptions(graph)

    assert.equal(result.nodes[0].name, 'source-1')
    assert.equal(result.nodes[0].nameAvailable, false)
})

test('unknown node type uses fallback category', () => {
    const graph = makeGraph()

    graph.nodes[0].type = 'CUSTOM_TYPE'

    const result = buildWhatIfOptions(graph)

    assert.equal(
        result.nodes[0].category,
        'Unknown component'
    )
})

test('duplicate node identifiers are not repeated', () => {
    const graph = makeGraph()

    graph.nodes.push({
        ...graph.nodes[0],
    })

    const result = buildWhatIfOptions(graph)

    assert.equal(result.nodes.length, 5)
})

test('malformed nodes are ignored', () => {
    const graph = makeGraph()

    graph.nodes.push(
        null,
        {},
        { id: '' }
    )

    const result = buildWhatIfOptions(graph)

    assert.equal(result.nodes.length, 5)
})

test('duplicate relationships are not repeated', () => {
    const graph = makeGraph()

    graph.relationships.push({
        ...graph.relationships[0],
    })

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships.length, 4)
})

test('relationships with unknown endpoints are ignored', () => {
    const graph = makeGraph()

    graph.relationships.push({
        source: 'missing-node',
        target: 'llm-1',
        type: 'DATA_FLOW',
    })

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships.length, 4)
})

test('malformed relationships are ignored', () => {
    const graph = makeGraph()

    graph.relationships.push(
        null,
        {},
        { source: 'llm-1' }
    )

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships.length, 4)
})

test('different relationship types remain distinct', () => {
    const graph = makeGraph()

    graph.relationships.push({
        source: 'llm-1',
        target: 'tool-1',
        type: 'DATA_FLOW',
    })

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships.length, 5)
})

test('reverse relationship direction remains distinct', () => {
    const graph = makeGraph()

    graph.relationships.push({
        source: 'tool-1',
        target: 'llm-1',
        type: 'TOOL_INVOCATION',
    })

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships.length, 5)
})

test('missing relationship type is represented as null', () => {
    const graph = makeGraph()

    delete graph.relationships[0].type

    const result = buildWhatIfOptions(graph)

    assert.equal(result.relationships[0].type, null)
    assert.match(
        result.relationships[0].label,
        /Relationship/
    )
})

test('building options does not mutate the graph', () => {
    const graph = makeGraph()
    const original = structuredClone(graph)

    buildWhatIfOptions(graph)

    assert.deepEqual(graph, original)
})

// --------------------------------------------------
// Simulation request construction
// --------------------------------------------------

test('node removal builds a valid request', () => {
    const result = buildWhatIfChange(
        makeGraph(),
        'node',
        'tool-1',
        'change-001'
    )

    assert.equal(result.change_id, 'change-001')

    assert.deepEqual(
        result.removed_nodes,
        ['tool-1']
    )

    assert.equal(
        'removed_relationships' in result,
        false
    )
})

test('relationship removal builds a valid request', () => {
    const result = buildWhatIfChange(
        makeGraph(),
        'edge',
        '1',
        'change-002'
    )

    assert.deepEqual(
        result.removed_relationships,
        [
            {
                source: 'llm-1',
                target: 'tool-1',
                type: 'TOOL_INVOCATION',
            },
        ]
    )

    assert.equal('removed_nodes' in result, false)
})

test('relationship index zero is a valid selection', () => {
    const result = buildWhatIfChange(
        makeGraph(),
        'edge',
        '0',
        'change-003'
    )

    assert.equal(
        result.removed_relationships[0].source,
        'source-1'
    )
})

test('missing relationship type is omitted from request', () => {
    const graph = makeGraph()

    delete graph.relationships[0].type

    const result = buildWhatIfChange(
        graph,
        'edge',
        '0',
        'change-004'
    )

    assert.equal(
        'type' in result.removed_relationships[0],
        false
    )
})

test('invalid node selection is rejected', () => {
    assert.throws(
        () => buildWhatIfChange(
            makeGraph(),
            'node',
            'missing-node',
            'change-005'
        ),
        /selected node is unavailable/
    )
})

test('invalid relationship selection is rejected', () => {
    assert.throws(
        () => buildWhatIfChange(
            makeGraph(),
            'edge',
            '999',
            'change-006'
        ),
        /selected relationship is unavailable/
    )
})

test('empty selection is rejected', () => {
    assert.throws(
        () => buildWhatIfChange(
            makeGraph(),
            'node',
            '',
            'change-007'
        ),
        /Select a component/
    )
})

test('unsupported change mode is rejected', () => {
    assert.throws(
        () => buildWhatIfChange(
            makeGraph(),
            'unsupported',
            'tool-1',
            'change-008'
        ),
        /Unsupported simulation change type/
    )
})

test('missing change identifier is rejected', () => {
    assert.throws(
        () => buildWhatIfChange(
            makeGraph(),
            'node',
            'tool-1',
            ''
        ),
        /valid change identifier/
    )
})

test('request cannot be built without the original graph', () => {
    assert.throws(
        () => buildWhatIfChange(
            null,
            'node',
            'tool-1',
            'change-009'
        ),
        /original security graph is unavailable/
    )
})

test('request construction does not mutate graph', () => {
    const graph = makeGraph()
    const original = structuredClone(graph)

    buildWhatIfChange(
        graph,
        'node',
        'tool-1',
        'change-010'
    )

    assert.deepEqual(graph, original)
})

// --------------------------------------------------
// Finding count changes
// --------------------------------------------------

test('finding reduction calculates negative percentage', () => {
    assert.deepEqual(
        calculateFindingChange(10, 6),
        {
            difference: -4,
            percentage: -40,
            direction: 'decreased',
        }
    )
})

test('finding increase calculates positive percentage', () => {
    assert.deepEqual(
        calculateFindingChange(10, 15),
        {
            difference: 5,
            percentage: 50,
            direction: 'increased',
        }
    )
})

test('unchanged findings calculate zero percentage', () => {
    assert.deepEqual(
        calculateFindingChange(10, 10),
        {
            difference: 0,
            percentage: 0,
            direction: 'unchanged',
        }
    )
})

test('removing all findings calculates minus 100 percent', () => {
    const result = calculateFindingChange(5, 0)

    assert.equal(result.percentage, -100)
    assert.equal(result.difference, -5)
})

test('zero baseline does not produce a percentage', () => {
    assert.deepEqual(
        calculateFindingChange(0, 3),
        {
            difference: 3,
            percentage: null,
            direction: 'increased',
        }
    )
})

test('zero before and after does not divide by zero', () => {
    assert.deepEqual(
        calculateFindingChange(0, 0),
        {
            difference: 0,
            percentage: null,
            direction: 'unchanged',
        }
    )
})

test('percentage is rounded to one decimal place', () => {
    const result = calculateFindingChange(3, 2)

    assert.equal(result.percentage, -33.3)
})

for (const value of [
    null,
    undefined,
    -1,
    1.5,
    '10',
    NaN,
    Infinity,
]) {
    test(
        `invalid count ${String(value)} is not coerced`,
        () => {
            assert.deepEqual(
                calculateFindingChange(value, 2),
                {
                    difference: null,
                    percentage: null,
                    direction: 'unknown',
                }
            )
        }
    )
}

// --------------------------------------------------
// Valid simulation responses
// --------------------------------------------------

test('valid response maps comparison counts', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(result.comparison.beforeFindings, 2)
    assert.equal(result.comparison.afterFindings, 1)
    assert.equal(result.comparison.removedPaths, 1)
    assert.equal(result.comparison.addedPaths, 0)
    assert.equal(result.comparison.retainedPaths, 1)
    assert.equal(result.comparison.percentage, -50)
})

test('matching requested change identifier is accepted', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph(),
        'what-if-test'
    )

    assert.equal(result.changeId, 'what-if-test')
})

test('assessment type is preserved', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(
        result.assessmentType,
        'HYPOTHETICAL_STATIC_ANALYSIS'
    )
})

test('before and after findings are both preserved', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(result.before.findings.length, 2)
    assert.equal(result.after.findings.length, 1)
})

test('removed findings are identified', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(result.removedFindings.length, 1)

    assert.equal(
        result.removedFindings[0].id,
        'BEFORE-001'
    )

    assert.equal(
        result.removedFindings[0].pathStatus,
        'removed'
    )
})

test('retained findings match paths instead of finding IDs', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(result.retainedFindings.length, 1)

    assert.equal(
        result.retainedFindings[0].id,
        'AFTER-001'
    )

    assert.equal(
        result.retainedFindings[0].pathStatus,
        'retained'
    )
})

test('finding paths resolve original graph names', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    const labels = result.removedFindings[0]
        .path
        .map(node => node.label)

    assert.deepEqual(labels, [
        'HTTP POST /chat',
        'openai:gpt-4o',
        'run_sql',
    ])
})

test('finding path positions preserve sequence', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.deepEqual(
        result.removedFindings[0]
            .path
            .map(node => node.position),
        [1, 2, 3]
    )
})

test('missing names use IDs and expose a warning flag', () => {
    const graph = makeGraph()

    delete graph.nodes[0].name

    const result = mapWhatIfResult(
        makeResponse(),
        graph
    )

    assert.equal(result.hasUnresolvedNames, true)

    assert.equal(
        result.removedFindings[0].path[0].label,
        'source-1'
    )
})

test('missing graph does not invent component names', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        null
    )

    assert.equal(result.graphAvailable, false)
    assert.equal(result.hasUnresolvedNames, true)

    assert.equal(
        result.removedFindings[0].path[0].label,
        'source-1'
    )
})

test('unassessed findings preserve Unknown severity', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    const finding = result.before.findings[0]

    assert.equal(finding.severity, 'Unknown')
    assert.equal(finding.riskScore, null)
    assert.equal(finding.isRiskAssessed, false)
})

test('type comparison includes before and after counts', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    const row = result.typeComparison.find(
        item => item.type === 'PROMPT_INJECTION'
    )

    assert.equal(row.before, 1)
    assert.equal(row.after, 0)
    assert.equal(row.difference, -1)
})

test('analysis completeness is preserved independently', () => {
    const response = makeResponse()

    response.before.analysis_complete = true
    response.after.analysis_complete = false

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.before.analysisComplete, true)
    assert.equal(result.after.analysisComplete, false)
})

test('coverage status is preserved', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(
        result.before.coverageStatus,
        'NOT_MEASURED'
    )

    assert.equal(
        result.after.coverageStatus,
        'NOT_MEASURED'
    )
})

test('missing completeness and coverage remain null', () => {
    const response = makeResponse()

    delete response.before.analysis_complete
    delete response.before.coverage_status

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.before.analysisComplete, null)
    assert.equal(result.before.coverageStatus, null)
})

test('backend limitations are preserved', () => {
    const response = makeResponse()

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.deepEqual(
        result.limitations,
        response.limitations
    )
})

test('invalid and duplicate limitations are filtered', () => {
    const response = makeResponse()

    response.limitations = [
        'Static analysis only.',
        'Static analysis only.',
        '',
        null,
        123,
    ]

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.deepEqual(
        result.limitations,
        ['Static analysis only.']
    )
})

test('missing limitations are handled without crashing', () => {
    const response = makeResponse()

    delete response.limitations

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.deepEqual(result.limitations, [])
})

// --------------------------------------------------
// Added, removed and retained paths
// --------------------------------------------------

test('new paths are classified as added', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [
            makeFinding('A-001'),

            makeFinding(
                'A-002',
                'EXCESSIVE_AGENCY',
                ['llm-1', 'tool-2']
            ),
        ],

        removed: 0,
        added: 1,
        retained: 1,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.addedFindings.length, 1)
    assert.equal(result.addedFindings[0].id, 'A-002')
    assert.equal(result.comparison.percentage, 100)
})

test('same path with different finding type is not retained', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [
            makeFinding(
                'A-001',
                'EXCESSIVE_AGENCY'
            ),
        ],

        removed: 1,
        added: 1,
        retained: 0,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.removedFindings.length, 1)
    assert.equal(result.addedFindings.length, 1)
    assert.equal(result.retainedFindings.length, 0)
})

test('reversed path sequence is not retained', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [
            makeFinding(
                'A-001',
                'PROMPT_INJECTION',
                ['tool-1', 'llm-1', 'source-1']
            ),
        ],

        removed: 1,
        added: 1,
        retained: 0,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.retainedFindings.length, 0)
    assert.equal(result.removedFindings.length, 1)
    assert.equal(result.addedFindings.length, 1)
})

test('duplicate path occurrences use multiset matching', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
            makeFinding('B-002'),
            makeFinding('B-003'),
        ],

        after: [
            makeFinding('A-001'),
            makeFinding('A-002'),
        ],

        removed: 1,
        added: 0,
        retained: 2,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.removedFindings.length, 1)
    assert.equal(result.retainedFindings.length, 2)
})

test('additional duplicate path occurrences are added', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [
            makeFinding('A-001'),
            makeFinding('A-002'),
        ],

        removed: 0,
        added: 1,
        retained: 1,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.addedFindings.length, 1)
    assert.equal(result.retainedFindings.length, 1)
})

test('same path may be retained with different risk assessment', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [
            makeFinding(
                'A-001',
                'PROMPT_INJECTION',
                ['source-1', 'llm-1', 'tool-1'],
                {
                    severity: 'HIGH',
                    risk_score: 60,
                    risk_assessment_status: 'COMPLETE',
                }
            ),
        ],

        removed: 0,
        added: 0,
        retained: 1,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.retainedFindings.length, 1)
    assert.equal(result.before.findings[0].riskScore, null)
    assert.equal(result.after.findings[0].riskScore, 60)
})

test('empty before and after reports are valid', () => {
    const response = makeResponse({
        before: [],
        after: [],
        removed: 0,
        added: 0,
        retained: 0,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.comparison.beforeFindings, 0)
    assert.equal(result.comparison.afterFindings, 0)
    assert.equal(result.comparison.percentage, null)
    assert.deepEqual(result.typeComparison, [])
})

test('all findings can be removed hypothetically', () => {
    const response = makeResponse({
        before: [
            makeFinding('B-001'),
        ],

        after: [],

        removed: 1,
        added: 0,
        retained: 0,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.removedFindings.length, 1)
    assert.equal(result.after.findings.length, 0)
    assert.equal(result.comparison.percentage, -100)
})

test('new findings with zero baseline have no percentage', () => {
    const response = makeResponse({
        before: [],

        after: [
            makeFinding('A-001'),
        ],

        removed: 0,
        added: 1,
        retained: 0,
    })

    const result = mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.equal(result.addedFindings.length, 1)
    assert.equal(result.comparison.percentage, null)
    assert.equal(result.comparison.difference, 1)
})

// --------------------------------------------------
// Invalid simulation responses
// --------------------------------------------------

test('null response is rejected', () => {
    assert.throws(
        () => mapWhatIfResult(null, makeGraph()),
        /Invalid simulation response/
    )
})

test('unsupported assessment type is rejected', () => {
    const response = makeResponse()

    response.assessment_type = 'DYNAMIC_ANALYSIS'

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Unsupported simulation assessment type/
    )
})

test('missing response change identifier is rejected', () => {
    const response = makeResponse()

    delete response.change_id

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /change identifier is unavailable/
    )
})

test('mismatched change identifier is rejected', () => {
    assert.throws(
        () => mapWhatIfResult(
            makeResponse(),
            makeGraph(),
            'different-change'
        ),
        /does not match the requested change/
    )
})

test('missing before report is rejected', () => {
    const response = makeResponse()

    delete response.before

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before report is unavailable/
    )
})

test('missing after report is rejected', () => {
    const response = makeResponse()

    delete response.after

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /After report is unavailable/
    )
})

test('missing findings collection is rejected', () => {
    const response = makeResponse()

    delete response.before.findings

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before findings are unavailable/
    )
})

test('invalid report finding count is rejected', () => {
    const response = makeResponse()

    response.before.findings_count = '2'

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before finding count is invalid/
    )
})

test('report finding count mismatch is rejected', () => {
    const response = makeResponse()

    response.before.findings_count = 99

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /does not match its findings/
    )
})

test('invalid finding object is rejected', () => {
    const response = makeResponse()

    response.before.findings[0] = null

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /contains an invalid finding/
    )
})

test('missing finding identifier is rejected', () => {
    const response = makeResponse()

    delete response.before.findings[0].finding_id

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /without an identifier/
    )
})

test('duplicate finding identifiers are rejected', () => {
    const response = makeResponse()

    response.before.findings[1].finding_id =
        response.before.findings[0].finding_id

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /duplicate finding identifiers/
    )
})

test('missing finding type is rejected', () => {
    const response = makeResponse()

    delete response.before.findings[0].type

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /without a valid type/
    )
})

test('invalid attack path collection is rejected', () => {
    const response = makeResponse()

    response.before.findings[0].attack_path =
        'source-1 -> llm-1'

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /invalid attack path/
    )
})

test('invalid attack path identifier is rejected', () => {
    const response = makeResponse()

    response.before.findings[0].attack_path = [
        'source-1',
        null,
    ]

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /invalid attack path/
    )
})

test('missing comparison is rejected', () => {
    const response = makeResponse()

    delete response.comparison

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /comparison is unavailable/
    )
})

for (const field of [
    'before_findings',
    'after_findings',
    'removed_paths',
    'added_paths',
    'retained_paths',
]) {
    test(`missing ${field} is rejected`, () => {
        const response = makeResponse()

        delete response.comparison[field]

        assert.throws(
            () => mapWhatIfResult(
                response,
                makeGraph()
            ),
            /Invalid simulation comparison count/
        )
    })
}

test('negative comparison count is rejected', () => {
    const response = makeResponse()

    response.comparison.removed_paths = -1

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Invalid simulation comparison count/
    )
})

test('fractional comparison count is rejected', () => {
    const response = makeResponse()

    response.comparison.retained_paths = 0.5

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Invalid simulation comparison count/
    )
})

test('string comparison count is rejected', () => {
    const response = makeResponse()

    response.comparison.added_paths = '0'

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Invalid simulation comparison count/
    )
})

test('before comparison count mismatch is rejected', () => {
    const response = makeResponse()

    response.comparison.before_findings = 10

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before comparison count is inconsistent/
    )
})

test('after comparison count mismatch is rejected', () => {
    const response = makeResponse()

    response.comparison.after_findings = 10

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /After comparison count is inconsistent/
    )
})

test('invalid before path equation is rejected', () => {
    const response = makeResponse()

    response.comparison.removed_paths = 0

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before path comparison is inconsistent/
    )
})

test('invalid after path equation is rejected', () => {
    const response = makeResponse()

    response.comparison.added_paths = 1

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /After path comparison is inconsistent/
    )
})

test('consistent totals with incorrect path identities are rejected', () => {
    const response = makeResponse()

    response.comparison.removed_paths = 2
    response.comparison.added_paths = 1
    response.comparison.retained_paths = 0

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /do not match the finding paths/
    )
})

test('missing before type summary is rejected', () => {
    const response = makeResponse()

    delete response.comparison.before_by_type

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /Before finding type summary is unavailable/
    )
})

test('missing after type summary is rejected', () => {
    const response = makeResponse()

    delete response.comparison.after_by_type

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /After finding type summary is unavailable/
    )
})

test('invalid type summary count is rejected', () => {
    const response = makeResponse()

    response.comparison.before_by_type
        .PROMPT_INJECTION = '1'

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /invalid type count/
    )
})

test('inconsistent type summary count is rejected', () => {
    const response = makeResponse()

    response.comparison.before_by_type
        .PROMPT_INJECTION = 99

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /finding type counts are inconsistent/
    )
})

test('missing nonzero finding type is rejected', () => {
    const response = makeResponse()

    delete response.comparison.before_by_type
        .PROMPT_INJECTION

    assert.throws(
        () => mapWhatIfResult(response, makeGraph()),
        /finding type counts are inconsistent/
    )
})

// --------------------------------------------------
// Error handling
// --------------------------------------------------

function makeHttpError(
    status,
    detail = null,
    headers = {}
) {
    return {
        response: {
            status,
            data: {
                detail,
            },
            headers,
        },
    }
}

for (const [status, kind] of [
    [404, 'not_found'],
    [409, 'conflict'],
    [400, 'validation'],
    [422, 'validation'],
    [429, 'rate_limit'],
    [503, 'unavailable'],
    [500, 'server'],
    [502, 'server'],
    [403, 'http'],
]) {
    test(`HTTP ${status} maps to ${kind}`, () => {
        const result = mapWhatIfError(
            makeHttpError(status)
        )

        assert.equal(result.status, status)
        assert.equal(result.kind, kind)
        assert.equal(result.retryAutomatically, false)

        assert.ok(result.title)
        assert.ok(result.message)
    })
}

test('backend string error detail is preserved', () => {
    const result = mapWhatIfError(
        makeHttpError(
            409,
            'Original analysis is unavailable.'
        )
    )

    assert.equal(
        result.detail,
        'Original analysis is unavailable.'
    )
})

test('structured validation errors are formatted', () => {
    const result = mapWhatIfError(
        makeHttpError(
            422,
            [
                {
                    loc: ['body', 'removed_nodes'],
                    msg: 'Invalid node identifier',
                },
                {
                    loc: ['body', 'change_id'],
                    msg: 'Field required',
                },
            ]
        )
    )

    assert.match(
        result.detail,
        /body.removed_nodes: Invalid node identifier/
    )

    assert.match(
        result.detail,
        /body.change_id: Field required/
    )
})

test('invalid validation details are ignored', () => {
    const result = mapWhatIfError(
        makeHttpError(
            422,
            [null, {}, 123]
        )
    )

    assert.equal(result.detail, null)
})

test('rate limit Retry-After header is preserved', () => {
    const result = mapWhatIfError(
        makeHttpError(
            429,
            null,
            {
                'retry-after': '5',
            }
        )
    )

    assert.equal(result.retryAfterSeconds, 5)
    assert.match(result.message, /5 seconds/)
    assert.equal(result.retryAutomatically, false)
})

test('service busy Retry-After header is preserved', () => {
    const result = mapWhatIfError(
        makeHttpError(
            503,
            null,
            {
                'retry-after': '10',
            }
        )
    )

    assert.equal(result.retryAfterSeconds, 10)
    assert.match(result.message, /10 seconds/)
})

test('Axios-style header getter is supported', () => {
    const result = mapWhatIfError(
        makeHttpError(
            429,
            null,
            {
                get(name) {
                    return name === 'retry-after'
                        ? '7'
                        : null
                },
            }
        )
    )

    assert.equal(result.retryAfterSeconds, 7)
})

test('invalid Retry-After header is not coerced', () => {
    const result = mapWhatIfError(
        makeHttpError(
            429,
            null,
            {
                'retry-after': 'invalid',
            }
        )
    )

    assert.equal(result.retryAfterSeconds, null)
})

test('negative Retry-After header is rejected', () => {
    const result = mapWhatIfError(
        makeHttpError(
            429,
            null,
            {
                'retry-after': '-5',
            }
        )
    )

    assert.equal(result.retryAfterSeconds, null)
})

test('missing Retry-After header remains null', () => {
    const result = mapWhatIfError(
        makeHttpError(429)
    )

    assert.equal(result.retryAfterSeconds, null)
})

test('request timeout does not claim backend processing stopped', () => {
    const result = mapWhatIfError({
        code: 'ECONNABORTED',
    })

    assert.equal(result.kind, 'timeout')

    assert.match(
        result.message,
        /may still be running/
    )

    assert.equal(result.retryAutomatically, false)
})

test('ETIMEDOUT is recognized as a timeout', () => {
    const result = mapWhatIfError({
        code: 'ETIMEDOUT',
    })

    assert.equal(result.kind, 'timeout')
})

test('network failure is recognized', () => {
    const result = mapWhatIfError({
        code: 'ERR_NETWORK',
    })

    assert.equal(result.kind, 'network')
    assert.equal(result.retryAutomatically, false)
})

test('request without response is recognized as network failure', () => {
    const result = mapWhatIfError({
        request: {},
    })

    assert.equal(result.kind, 'network')
})

test('client response validation errors remain visible', () => {
    const result = mapWhatIfError(
        new Error('Invalid simulation response.')
    )

    assert.equal(result.kind, 'client')

    assert.equal(
        result.message,
        'Invalid simulation response.'
    )
})

test('unknown error uses a safe fallback message', () => {
    const result = mapWhatIfError(null)

    assert.equal(result.kind, 'client')
    assert.ok(result.message)
    assert.equal(result.retryAutomatically, false)
})

// --------------------------------------------------
// Data integrity and determinism
// --------------------------------------------------

test('mapping simulation does not mutate backend response', () => {
    const response = makeResponse()
    const original = structuredClone(response)

    mapWhatIfResult(
        response,
        makeGraph()
    )

    assert.deepEqual(response, original)
})

test('mapping simulation does not mutate original graph', () => {
    const graph = makeGraph()
    const original = structuredClone(graph)

    mapWhatIfResult(
        makeResponse(),
        graph
    )

    assert.deepEqual(graph, original)
})

test('mapping the same response is deterministic', () => {
    const response = makeResponse()
    const graph = makeGraph()

    assert.deepEqual(
        mapWhatIfResult(response, graph),
        mapWhatIfResult(response, graph)
    )
})

test('finding count change is not presented as risk reduction', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(result.comparison.percentage, -50)

    assert.equal(
        'riskReduction' in result.comparison,
        false
    )

    assert.equal(
        'riskReductionPercentage' in result.comparison,
        false
    )
})

test('simulation does not invent an aggregate risk score', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(
        'riskScore' in result.comparison,
        false
    )
})

test('simulation does not invent dynamic validation results', () => {
    const result = mapWhatIfResult(
        makeResponse(),
        makeGraph()
    )

    assert.equal(
        'dynamicValidation' in result,
        false
    )

    assert.equal(
        'attackSuccessRate' in result.comparison,
        false
    )
})