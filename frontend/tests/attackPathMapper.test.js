import test from 'node:test'
import assert from 'node:assert/strict'

import {
    getNodeTypeConfig,
    isValidSecurityGraph,
    buildNodeIndex,
    resolveNodeIdentity,
    buildAttackPaths,
} from '../src/services/attackPathMapper.js'

// --------------------------------------------------
// Test fixtures
// --------------------------------------------------

function createGraph() {
    return {
        nodes: [
            {
                id: 'src_001',
                name: 'web content: unknown',
                type: 'UNTRUSTED_SOURCE',
            },
            {
                id: 'llm_001',
                name: 'openai:gpt-4o',
                type: 'LLM',
            },
            {
                id: 'tool_001',
                name: 'run_sql',
                type: 'PRIVILEGED_TOOL',
            },
            {
                id: 'res_001',
                name: 'sqlite: customers.db',
                type: 'SENSITIVE_RESOURCE',
            },
            {
                id: 'approval_001',
                name: 'human approval: console prompt',
                type: 'HUMAN_APPROVAL',
            },
            {
                id: 'sink_001',
                name: 'email: smtp.example.com',
                type: 'EXTERNAL_SINK',
            },
            {
                id: 'identity_001',
                name: 'Service identity',
                type: 'IDENTITY',
            },
        ],

        relationships: [
            {
                source: 'src_001',
                target: 'llm_001',
                type: 'DATA_FLOW',
            },
            {
                source: 'llm_001',
                target: 'tool_001',
                type: 'TOOL_INVOCATION',
            },
            {
                source: 'tool_001',
                target: 'res_001',
                type: 'RESOURCE_ACCESS',
            },
            {
                source: 'approval_001',
                target: 'tool_001',
                type: 'APPROVAL_GATE',
            },
        ],
    }
}

function createFinding(overrides = {}) {
    return {
        finding_id: 'PROMPT-001',

        type: 'PROMPT_INJECTION',

        classification: 'POTENTIAL_ARCHITECTURAL_CONDITION',

        severity: 'HIGH',

        risk_score: 60,

        risk_assessment_status: 'COMPLETE',

        reason: 'Untrusted content reaches a privileged tool.',

        attack_path: [
            'src_001',
            'llm_001',
            'tool_001',
        ],

        evidence_mapping: {
            nodes: [
                {
                    source_id: 'src_001',
                    source_type: 'graph_node',
                    evidence: [
                        {
                            file: 'agent.py',
                            line: 43,
                            snippet: 'content = retrieve_content()',
                            description: 'External content enters the agent.',
                        },
                    ],
                },
                {
                    source_id: 'tool_001',
                    source_type: 'graph_node',
                    evidence: [
                        {
                            file: 'agent.py',
                            line: 81,
                            snippet: 'def run_sql(query):',
                        },
                    ],
                },
            ],

            relationships: [
                {
                    source_node: 'src_001',
                    target_node: 'llm_001',
                    relationship_type: 'DATA_FLOW',
                },
                {
                    source_node: 'llm_001',
                    target_node: 'tool_001',
                    relationship_type: 'TOOL_INVOCATION',
                },
            ],
        },

        evidence_inventory: {},

        mitre_mapping: {},

        ...overrides,
    }
}

// --------------------------------------------------
// Node type tests
// --------------------------------------------------

const expectedIcons = {
    UNTRUSTED_SOURCE: 'shield-alert',
    LLM: 'bot',
    SENSITIVE_RESOURCE: 'database',
    PRIVILEGED_TOOL: 'terminal',
    EXTERNAL_SINK: 'globe',
    HUMAN_APPROVAL: 'user-check',
    IDENTITY: 'fingerprint',
}

for (const [type, icon] of Object.entries(expectedIcons)) {
    test(`Correct icon for ${type}`, () => {
        assert.equal(
            getNodeTypeConfig(type).icon,
            icon
        )
    })
}

test('Node type normalization handles lowercase and whitespace', () => {
    assert.equal(
        getNodeTypeConfig('  privileged_tool  ').icon,
        'terminal'
    )
})

test('Unknown node types use a neutral fallback', () => {
    for (const value of [
        null,
        undefined,
        '',
        'UNSUPPORTED_TYPE',
        123,
    ]) {
        assert.equal(
            getNodeTypeConfig(value).icon,
            'workflow'
        )

        assert.equal(
            getNodeTypeConfig(value).label,
            'Unknown component'
        )
    }
})

// --------------------------------------------------
// Graph validation tests
// --------------------------------------------------

test('Valid security graph is accepted', () => {
    assert.equal(
        isValidSecurityGraph(createGraph()),
        true
    )
})

test('Empty but structurally valid graph is accepted', () => {
    assert.equal(
        isValidSecurityGraph({
            nodes: [],
            relationships: [],
        }),
        true
    )
})

test('Invalid graph structures are rejected', () => {
    for (const graph of [
        null,
        undefined,
        [],
        {},
        { nodes: [] },
        { relationships: [] },
        { nodes: {}, relationships: [] },
        { nodes: [], relationships: null },
    ]) {
        assert.equal(
            isValidSecurityGraph(graph),
            false
        )
    }
})

// --------------------------------------------------
// Node index tests
// --------------------------------------------------

test('Node index preserves actual graph names', () => {
    const index = buildNodeIndex(createGraph())

    assert.equal(index.size, 7)

    assert.equal(
        index.get('tool_001').name,
        'run_sql'
    )
})

test('Invalid graph node records are ignored', () => {
    const index = buildNodeIndex({
        nodes: [
            null,
            123,
            {},
            { id: '' },
            { id: '   ' },
            { id: 123 },
            {
                id: 'valid_001',
                name: 'Valid node',
                type: 'LLM',
            },
        ],
    })

    assert.equal(index.size, 1)

    assert.equal(
        index.get('valid_001').name,
        'Valid node'
    )
})

test('Duplicate graph node IDs preserve the first record', () => {
    const index = buildNodeIndex({
        nodes: [
            {
                id: 'node_001',
                name: 'Original name',
            },
            {
                id: 'node_001',
                name: 'Duplicate name',
            },
        ],
    })

    assert.equal(index.size, 1)

    assert.equal(
        index.get('node_001').name,
        'Original name'
    )
})

test('Missing graph produces an empty node index', () => {
    assert.equal(
        buildNodeIndex(null).size,
        0
    )
})

// --------------------------------------------------
// Node identity tests
// --------------------------------------------------

test('Resolved node uses actual name and type', () => {
    const identity = resolveNodeIdentity(
        'tool_001',
        buildNodeIndex(createGraph())
    )

    assert.equal(identity.id, 'tool_001')
    assert.equal(identity.label, 'run_sql')
    assert.equal(identity.category, 'Privileged tool')
    assert.equal(identity.nodeType, 'PRIVILEGED_TOOL')
    assert.equal(identity.icon, 'terminal')
    assert.equal(identity.resolved, true)
    assert.equal(identity.nameAvailable, true)
})

test('Missing node preserves its original ID', () => {
    const identity = resolveNodeIdentity(
        'missing_001',
        buildNodeIndex(createGraph())
    )

    assert.equal(identity.label, 'missing_001')
    assert.equal(identity.nodeType, 'UNKNOWN')
    assert.equal(identity.icon, 'workflow')
    assert.equal(identity.resolved, false)
    assert.equal(identity.nameAvailable, false)
})

test('Node without a name preserves its ID and known type', () => {
    const index = buildNodeIndex({
        nodes: [
            {
                id: 'tool_001',
                name: '',
                type: 'PRIVILEGED_TOOL',
            },
        ],
    })

    const identity = resolveNodeIdentity(
        'tool_001',
        index
    )

    assert.equal(identity.label, 'tool_001')
    assert.equal(identity.icon, 'terminal')
    assert.equal(identity.resolved, true)
    assert.equal(identity.nameAvailable, false)
})

// --------------------------------------------------
// Attack path construction tests
// --------------------------------------------------

test('Attack path uses actual graph node names', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(path.id, 'PROMPT-001')
    assert.equal(path.nodes.length, 3)

    assert.deepEqual(
        path.nodes.map(node => node.data.label),
        [
            'web content: unknown',
            'openai:gpt-4o',
            'run_sql',
        ]
    )
})

test('Attack path preserves original graph node IDs', () => {
    const finding = createFinding()

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.deepEqual(
        path.nodes.map(node => node.id),
        finding.attack_path
    )
})

test('Entry point uses the actual node name', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(
        path.entryPoint,
        'web content: unknown'
    )

    assert.equal(
        path.entryPointId,
        'src_001'
    )

    assert.equal(
        path.entryPointType,
        'UNTRUSTED_SOURCE'
    )
})

test('Attack path nodes use type-specific icons', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.deepEqual(
        path.nodes.map(node => node.data.icon),
        [
            'shield-alert',
            'bot',
            'terminal',
        ]
    )
})

test('Attack path preserves associated finding identity', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(path.findingCount, 1)

    assert.deepEqual(
        path.relatedFindings,
        ['PROMPT-001']
    )

    for (const node of path.nodes) {
        assert.equal(
            node.data.findingId,
            'PROMPT-001'
        )
    }
})

test('Finding severity and risk score are preserved', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(path.severity, 'High')
    assert.equal(path.riskScore, 60)
    assert.equal(path.isRiskAssessed, true)
})

test('Node severity is not inferred from finding severity', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    for (const node of path.nodes) {
        assert.equal(
            node.data.severity,
            'Unknown'
        )

        assert.equal(
            node.data.findingSeverity,
            'High'
        )
    }
})

test('Unassessed findings preserve Unknown severity and null risk', () => {
    const finding = createFinding({
        severity: null,
        risk_score: null,
        risk_assessment_status: 'INSUFFICIENT_DATA',
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(path.severity, 'Unknown')
    assert.equal(path.riskScore, null)
    assert.equal(path.isRiskAssessed, false)
})

test('Zero risk score is preserved', () => {
    const finding = createFinding({
        severity: 'LOW',
        risk_score: 0,
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(path.riskScore, 0)
    assert.equal(path.severity, 'Low')
})

test('Multiple findings produce separate attack paths', () => {
    const paths = buildAttackPaths(
        [
            createFinding(),
            createFinding({
                finding_id: 'AGENCY-001',
                type: 'EXCESSIVE_AGENCY',
            }),
        ],
        createGraph()
    )

    assert.equal(paths.length, 2)

    assert.deepEqual(
        paths.map(path => path.id),
        ['PROMPT-001', 'AGENCY-001']
    )
})

// --------------------------------------------------
// Relationship tests
// --------------------------------------------------

test('Relationships use the original security graph', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(path.graphAvailable, true)
    assert.equal(path.relationshipSource, 'graph')
    assert.equal(path.edges.length, 2)

    assert.deepEqual(
        path.edges.map(edge => [
            edge.source,
            edge.target,
            edge.label,
        ]),
        [
            ['src_001', 'llm_001', 'DATA_FLOW'],
            ['llm_001', 'tool_001', 'TOOL_INVOCATION'],
        ]
    )
})

test('Relationships outside the selected path are excluded', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(
        path.edges.some(
            edge =>
                edge.source === 'approval_001' ||
                edge.target === 'res_001'
        ),
        false
    )
})

test('Original graph takes precedence over evidence mapping', () => {
    const finding = createFinding({
        evidence_mapping: {
            relationships: [
                {
                    source_node: 'src_001',
                    target_node: 'tool_001',
                    relationship_type: 'UNSUPPORTED_EDGE',
                },
            ],
        },
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(path.edges.length, 2)

    assert.equal(
        path.edges.some(
            edge => edge.label === 'UNSUPPORTED_EDGE'
        ),
        false
    )
})

test('Missing graph relationships are not invented', () => {
    const graph = createGraph()

    graph.relationships = [
        graph.relationships[0],
    ]

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 1)
    assert.equal(path.missingConnections.length, 1)

    assert.equal(
        path.missingConnections[0].id,
        'tool_001'
    )
})

test('Empty graph relationships do not trigger evidence fallback', () => {
    const graph = createGraph()

    graph.relationships = []

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 0)
    assert.equal(path.missingConnections.length, 2)
    assert.equal(path.relationshipSource, 'graph')
})

test('Duplicate relationships are removed', () => {
    const graph = createGraph()

    graph.relationships.push(
        { ...graph.relationships[0] }
    )

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 2)
})

test('Different relationship types between the same nodes are preserved', () => {
    const graph = createGraph()

    graph.relationships.push({
        source: 'src_001',
        target: 'llm_001',
        type: 'ADDITIONAL_RELATIONSHIP',
    })

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 3)

    assert.deepEqual(
        path.steps[1].relationshipTypes,
        [
            'DATA_FLOW',
            'ADDITIONAL_RELATIONSHIP',
        ]
    )
})

test('Relationship direction is preserved', () => {
    const graph = createGraph()

    graph.relationships = [
        {
            source: 'llm_001',
            target: 'src_001',
            type: 'DATA_FLOW',
        },
    ]

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 1)

    assert.equal(
        path.edges[0].source,
        'llm_001'
    )

    assert.equal(
        path.edges[0].target,
        'src_001'
    )

    assert.equal(
        path.steps[1].connectionAvailable,
        false
    )
})

test('Malformed relationship records are ignored', () => {
    const graph = createGraph()

    graph.relationships.push(
        null,
        {},
        123,
        { source: 'src_001' },
        { target: 'tool_001' },
        { source: '', target: 'tool_001' }
    )

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(path.edges.length, 2)
})

test('Missing relationship type is not fabricated', () => {
    const graph = createGraph()

    graph.relationships = [
        {
            source: 'src_001',
            target: 'llm_001',
        },
    ]

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.equal(
        path.edges[0].label,
        'Relationship'
    )

    assert.equal(
        path.edges[0].data.relationshipType,
        null
    )

    assert.deepEqual(
        path.steps[1].relationshipTypes,
        []
    )

    assert.equal(
        path.steps[1].connectionAvailable,
        true
    )
})

// --------------------------------------------------
// Attack path sequence tests
// --------------------------------------------------

test('Sequence preserves the reported component order', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.deepEqual(
        path.steps.map(step => step.label),
        [
            'web content: unknown',
            'openai:gpt-4o',
            'run_sql',
        ]
    )

    assert.deepEqual(
        path.steps.map(step => step.position),
        [1, 2, 3]
    )
})

test('Sequence identifies verified incoming relationships', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.equal(
        path.steps[0].connectionAvailable,
        null
    )

    assert.equal(
        path.steps[1].connectionAvailable,
        true
    )

    assert.equal(
        path.steps[2].connectionAvailable,
        true
    )

    assert.deepEqual(
        path.steps[2].relationshipTypes,
        ['TOOL_INVOCATION']
    )
})

test('Repeated nodes remain in the ordered sequence', () => {
    const finding = createFinding({
        attack_path: [
            'src_001',
            'llm_001',
            'tool_001',
            'llm_001',
        ],
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(path.nodes.length, 3)
    assert.equal(path.steps.length, 4)

    assert.deepEqual(
        path.steps.map(step => step.id),
        finding.attack_path
    )
})

test('Single-component attack path remains valid', () => {
    const finding = createFinding({
        attack_path: ['tool_001'],
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(path.nodes.length, 1)
    assert.equal(path.edges.length, 0)
    assert.equal(path.steps.length, 1)
    assert.equal(path.missingConnections.length, 0)
})

// --------------------------------------------------
// Evidence tests
// --------------------------------------------------

test('Mapped source evidence is preserved', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    const sourceNode = path.nodes.find(
        node => node.id === 'src_001'
    )

    assert.equal(
        sourceNode.data.evidenceCount,
        1
    )

    assert.equal(
        sourceNode.data.evidence[0].file,
        'agent.py'
    )

    assert.equal(
        sourceNode.data.evidence[0].line,
        43
    )

    assert.match(
        sourceNode.data.description,
        /agent\.py:43/
    )

    assert.match(
        sourceNode.data.description,
        /External content enters the agent/
    )

    assert.match(
        sourceNode.data.description,
        /retrieve_content/
    )
})

test('Nodes without evidence display an explicit fallback', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    const modelNode = path.nodes.find(
        node => node.id === 'llm_001'
    )

    assert.equal(
        modelNode.data.evidenceCount,
        0
    )

    assert.deepEqual(
        modelNode.data.evidence,
        []
    )

    assert.equal(
        modelNode.data.description,
        'No mapped source evidence available.'
    )
})

test('Multiple evidence records for a node are preserved', () => {
    const finding = createFinding({
        evidence_mapping: {
            nodes: [
                {
                    source_id: 'src_001',
                    evidence: [
                        'First evidence record',
                    ],
                },
                {
                    source_id: 'src_001',
                    evidence: [
                        {
                            file: 'agent.py',
                            line: 0,
                            snippet: 'Second evidence record',
                        },
                    ],
                },
            ],
        },
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    const node = path.nodes[0]

    assert.equal(node.data.evidenceCount, 2)

    assert.match(
        node.data.description,
        /First evidence record/
    )

    assert.match(
        node.data.description,
        /agent\.py:0/
    )

    assert.match(
        node.data.description,
        /Second evidence record/
    )
})

test('Malformed evidence records are safely ignored', () => {
    const finding = createFinding({
        evidence_mapping: {
            nodes: [
                {
                    source_id: 'src_001',
                    evidence: [
                        null,
                        123,
                        false,
                        [],
                        'Valid evidence',
                    ],
                },
            ],
        },
    })

    const [path] = buildAttackPaths(
        [finding],
        createGraph()
    )

    assert.equal(
        path.nodes[0].data.evidenceCount,
        1
    )

    assert.equal(
        path.nodes[0].data.description,
        'Valid evidence'
    )
})

// --------------------------------------------------
// Legacy and incomplete report tests
// --------------------------------------------------

test('Legacy report uses evidence mapping relationships', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        null
    )

    assert.equal(path.graphAvailable, false)

    assert.equal(
        path.relationshipSource,
        'evidence_mapping'
    )

    assert.equal(path.edges.length, 2)

    assert.equal(
        path.edges[0].data.sourceKind,
        'evidence_mapping'
    )
})

test('Legacy report preserves IDs without inventing names or types', () => {
    const [path] = buildAttackPaths(
        [createFinding()]
    )

    assert.deepEqual(
        path.nodes.map(node => node.data.label),
        [
            'src_001',
            'llm_001',
            'tool_001',
        ]
    )

    for (const node of path.nodes) {
        assert.equal(
            node.data.nodeType,
            'UNKNOWN'
        )

        assert.equal(
            node.data.icon,
            'workflow'
        )
    }

    assert.equal(
        path.unresolvedNodeIds.length,
        3
    )
})

test('Missing graph and evidence mapping do not invent relationships', () => {
    const finding = createFinding({
        evidence_mapping: null,
    })

    const [path] = buildAttackPaths(
        [finding],
        null
    )

    assert.equal(path.nodes.length, 3)
    assert.equal(path.edges.length, 0)
    assert.equal(path.missingConnections.length, 2)
})

test('Invalid graph structure permits legacy evidence fallback', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        { nodes: [] }
    )

    assert.equal(path.graphAvailable, false)
    assert.equal(path.edges.length, 2)

    assert.equal(
        path.relationshipSource,
        'evidence_mapping'
    )
})

test('Unresolved nodes are explicitly identified', () => {
    const graph = createGraph()

    graph.nodes = graph.nodes.filter(
        node => node.id !== 'tool_001'
    )

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.deepEqual(
        path.unresolvedNodeIds,
        ['tool_001']
    )

    assert.equal(
        path.nodes[2].data.label,
        'tool_001'
    )

    assert.equal(
        path.nodes[2].data.resolved,
        false
    )
})

test('Unnamed graph nodes are explicitly identified', () => {
    const graph = createGraph()

    graph.nodes.find(
        node => node.id === 'tool_001'
    ).name = ''

    const [path] = buildAttackPaths(
        [createFinding()],
        graph
    )

    assert.deepEqual(
        path.unnamedNodeIds,
        ['tool_001']
    )

    assert.deepEqual(
        path.unresolvedNodeIds,
        []
    )
})

// --------------------------------------------------
// Invalid findings and empty states
// --------------------------------------------------

test('Empty findings produce no attack paths', () => {
    assert.deepEqual(
        buildAttackPaths([], createGraph()),
        []
    )
})

test('Missing findings produce no attack paths', () => {
    assert.deepEqual(
        buildAttackPaths(null, createGraph()),
        []
    )
})

test('Invalid finding records are ignored', () => {
    const paths = buildAttackPaths(
        [
            null,
            undefined,
            123,
            'invalid',
            [],
            {},
        ],
        createGraph()
    )

    assert.deepEqual(paths, [])
})

test('Findings without valid IDs are ignored', () => {
    const paths = buildAttackPaths(
        [
            createFinding({ finding_id: null }),
            createFinding({ finding_id: '' }),
            createFinding({ finding_id: '   ' }),
        ],
        createGraph()
    )

    assert.deepEqual(paths, [])
})

test('Findings without attack paths are ignored', () => {
    const paths = buildAttackPaths(
        [
            createFinding({ attack_path: [] }),
            createFinding({ attack_path: null }),
            createFinding({ attack_path: 'src_001' }),
        ],
        createGraph()
    )

    assert.deepEqual(paths, [])
})

test('Malformed attack path components are rejected', () => {
    const paths = buildAttackPaths(
        [
            createFinding({
                attack_path: ['src_001', null],
            }),
            createFinding({
                attack_path: ['src_001', 123],
            }),
            createFinding({
                attack_path: ['src_001', ''],
            }),
            createFinding({
                attack_path: ['src_001', '   '],
            }),
        ],
        createGraph()
    )

    assert.deepEqual(paths, [])
})

// --------------------------------------------------
// Integrity and interpretation tests
// --------------------------------------------------

test('Attack path mapping does not mutate input data', () => {
    const graph = createGraph()

    const findings = [
        createFinding(),
    ]

    const originalGraph = structuredClone(graph)

    const originalFindings = structuredClone(findings)

    buildAttackPaths(findings, graph)

    assert.deepEqual(graph, originalGraph)

    assert.deepEqual(
        findings,
        originalFindings
    )
})

test('Attack path mapping produces deterministic output', () => {
    const graph = createGraph()

    const findings = [
        createFinding(),
    ]

    assert.deepEqual(
        buildAttackPaths(findings, graph),
        buildAttackPaths(findings, graph)
    )
})

test('Attack path impact does not claim successful exploitation', () => {
    const [path] = buildAttackPaths(
        [createFinding()],
        createGraph()
    )

    assert.match(
        path.impact,
        /potential security finding/i
    )

    assert.match(
        path.impact,
        /do not establish successful exploitation/i
    )
})