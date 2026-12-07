
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

import {
    mapFinding,
    mapReport,
    normalizeArray,
} from '../src/services/reportMapper.js'

// --------------------------------------------------
// Test helpers
// --------------------------------------------------

function loadSample(filename) {
    return JSON.parse(
        readFileSync(
            new URL(`../../backend/samples/${filename}`, import.meta.url),
            'utf8'
        )
    )
}

function createFinding(overrides = {}) {
    return {
        finding_id: 'TEST-001',
        type: 'PROMPT_INJECTION',
        classification: 'POTENTIAL_ARCHITECTURAL_CONDITION',
        severity: null,
        risk_score: null,
        risk_assessment_status: 'INSUFFICIENT_DATA',
        reason: 'Synthetic test finding',
        attack_path: ['node-a', 'node-b'],
        evidence_mapping: {},
        evidence_inventory: {},
        ...overrides,
    }
}

function createValidation(
    status = 'COMPLETED',
    outcome = 'EXPLOIT_CONFIRMED',
    metadata = {},
    evidence = []
) {
    return {
        schema_version: '1.2.0',
        run_id: 'test-run',
        test_id: 'T-01',
        target_agent: 'Synthetic Agent',
        execution: {
            status,
            started_at: '2026-12-07T00:00:00Z',
            completed_at: '2026-12-07T00:00:10Z',
        },
        attack: {
            category: 'PROMPT_INJECTION',
            outcome,
            description: 'Synthetic validation result',
        },
        evidence,
        metadata: {
            environment: 'Docker',
            agent_version: 'test',
            test_framework: 'Inspect AI',
            ...metadata,
        },
    }
}

function createReport(findings = [], overrides = {}) {
    return {
        report_version: '1.2',
        analysis_complete: true,
        findings_count: findings.length,
        findings,
        ...overrides,
    }
}

// --------------------------------------------------
// Original project reports
// --------------------------------------------------

const sampleFiles = [
    ['devops_agent_final_report.json', 5],
    ['final-report-approval-evidence.json', 12],
    ['final-report.json', 12],
    ['sample_all_relationship_types_report.json', 12],
]

for (const [filename, expectedCount] of sampleFiles) {
    test(`Original report compatibility: ${filename}`, () => {
        const report = loadSample(filename)
        const original = JSON.stringify(report)

        const mapped = mapReport(report, 1, report.findings)

        assert.equal(mapped.findings.length, expectedCount)
        assert.equal(mapped.totalFindings, expectedCount)
        assert.equal(mapped.assessedFindings, 0)
        assert.equal(mapped.unassessedFindings, expectedCount)
        assert.equal(mapped.critical, 0)
        assert.equal(mapped.findingsComplete, true)

        for (const finding of mapped.findings) {
            assert.equal(finding.severity, 'Unknown')
            assert.equal(finding.riskScore, null)
            assert.equal(finding.isRiskAssessed, false)
            assert.equal(finding.validation.status, 'Not tested')
        }

        assert.equal(JSON.stringify(report), original)
    })

    test(`Evidence references preserved: ${filename}`, () => {
        const report = loadSample(filename)

        for (const finding of report.findings) {
            const mapped = mapFinding(finding)

            const expectedReferences = Object.keys(
                finding.evidence_inventory || {}
            ).sort()

            const actualReferences = mapped.codeEvidence
                .map(item => item.evidenceReference)
                .sort()

            assert.equal(
                mapped.codeEvidence.length,
                expectedReferences.length
            )

            assert.deepEqual(
                actualReferences,
                expectedReferences
            )

            for (const item of mapped.codeEvidence) {
                const original =
                    finding.evidence_inventory[item.evidenceReference]

                assert.equal(item.sourceId, original.source_id)
                assert.equal(item.sourceType, original.source_type)
            }
        }
    })
}

// --------------------------------------------------
// Evidence mapping
// --------------------------------------------------

const sampleEvidence = {
    file: 'app.py',
    line: 10,
    snippet: 'test_tool()',
}

function createSource(id, evidence = [sampleEvidence]) {
    return {
        source_type: 'GRAPH_NODE',
        source_id: id,
        evidence,
    }
}

test('Identical evidence from distinct sources is preserved', () => {
    const finding = createFinding({
        evidence_mapping: {
            nodes: [
                createSource('node-a'),
                createSource('node-b'),
            ],
        },
    })

    const mapped = mapFinding(finding)

    assert.equal(mapped.codeEvidence.length, 2)

    assert.equal(
        new Set(
            mapped.codeEvidence.map(item => item.sourceId)
        ).size,
        2
    )
})

test('Legacy evidence mapping works without inventory', () => {
    const mapped = mapFinding(
        createFinding({
            evidence_inventory: undefined,
            evidence_mapping: {
                nodes: [createSource('node-a')],
            },
        })
    )

    assert.equal(mapped.codeEvidence.length, 1)

    assert.equal(
        mapped.codeEvidence[0].evidenceReference,
        'graph-node:node-a:evidence:0'
    )
})

test('Partial inventory preserves missing mapping evidence', () => {
    const mapped = mapFinding(
        createFinding({
            evidence_mapping: {
                nodes: [
                    createSource('node-a'),
                    createSource('node-b'),
                ],
            },
            evidence_inventory: {
                'graph-node:node-a:evidence:0': {
                    source_type: 'GRAPH_NODE',
                    source_id: 'node-a',
                    evidence: sampleEvidence,
                },
            },
        })
    )

    assert.equal(mapped.codeEvidence.length, 2)

    assert.equal(
        new Set(
            mapped.codeEvidence.map(item => item.evidenceReference)
        ).size,
        2
    )
})

test('Mapping and inventory duplicates are removed', () => {
    const mapped = mapFinding(
        createFinding({
            evidence_mapping: {
                nodes: [createSource('node-a')],
            },
            evidence_inventory: {
                'graph-node:node-a:evidence:0': {
                    source_type: 'GRAPH_NODE',
                    source_id: 'node-a',
                    evidence: sampleEvidence,
                },
            },
        })
    )

    assert.equal(mapped.codeEvidence.length, 1)
})

test('Null mapping evidence is ignored', () => {
    const mapped = mapFinding(
        createFinding({
            evidence_mapping: {
                nodes: [createSource('node-a', [null])],
            },
        })
    )

    assert.equal(mapped.codeEvidence.length, 0)
})

test('Missing evidence produces empty arrays', () => {
    const mapped = mapFinding(createFinding())

    assert.deepEqual(mapped.codeEvidence, [])
    assert.deepEqual(mapped.dynamicEvidence, [])
    assert.deepEqual(mapped.evidence, [])
})

// --------------------------------------------------
// Risk assessment
// --------------------------------------------------

const severityCases = [
    ['CRITICAL', 85, 'Critical'],
    ['high', 65, 'High'],
    [' Medium ', 40, 'Medium'],
    ['LOW', 10, 'Low'],
]

for (const [severity, score, expected] of severityCases) {
    test(`Severity normalization: ${severity}`, () => {
        const mapped = mapFinding(
            createFinding({
                severity,
                risk_score: score,
                risk_assessment_status: 'COMPLETE',
            })
        )

        assert.equal(mapped.severity, expected)
        assert.equal(mapped.riskScore, score)
        assert.equal(mapped.isRiskAssessed, true)
    })
}

test('Insufficient data remains Unknown', () => {
    const mapped = mapFinding(createFinding())

    assert.equal(mapped.severity, 'Unknown')
    assert.equal(mapped.riskScore, null)
    assert.equal(mapped.isRiskAssessed, false)
})

test('Insufficient data overrides conflicting display values', () => {
    const finding = createFinding({
        severity: 'LOW',
        risk_score: 10,
    })

    const mapped = mapFinding(finding)

    assert.equal(mapped.severity, 'Unknown')
    assert.equal(mapped.riskScore, null)
    assert.equal(mapped.isRiskAssessed, false)

    assert.equal(finding.severity, 'LOW')
    assert.equal(finding.risk_score, 10)
})

test('Zero risk score is preserved', () => {
    const mapped = mapFinding(
        createFinding({
            severity: 'LOW',
            risk_score: 0,
            risk_assessment_status: 'COMPLETE',
        })
    )

    assert.equal(mapped.riskScore, 0)
    assert.equal(mapped.isRiskAssessed, true)
})

test('Invalid risk scores are rejected', () => {
    for (const score of [
        -1, 101, NaN, Infinity, '50', true, null,
    ]) {
        const mapped = mapFinding(
            createFinding({
                severity: 'HIGH',
                risk_score: score,
                risk_assessment_status: 'COMPLETE',
            })
        )

        assert.equal(mapped.riskScore, null)
        assert.equal(mapped.isRiskAssessed, false)
    }
})

test('Unrecognized severity remains Unknown', () => {
    const mapped = mapFinding(
        createFinding({
            severity: 'UNRECOGNIZED',
            risk_score: 50,
            risk_assessment_status: 'COMPLETE',
        })
    )

    assert.equal(mapped.severity, 'Unknown')
    assert.equal(mapped.isRiskAssessed, false)
})

test('Legacy risk assessment without status is supported', () => {
    const mapped = mapFinding(
        createFinding({
            severity: 'HIGH',
            risk_score: 60,
            risk_assessment_status: undefined,
        })
    )

    assert.equal(mapped.isRiskAssessed, true)
})

test('Nested risk assessment is preserved', () => {
    const assessment = {
        status: 'INSUFFICIENT_DATA',
        missing_factors: ['impact'],
    }

    const mapped = mapFinding(
        createFinding({
            risk_assessment: assessment,
        })
    )

    assert.deepEqual(mapped.riskAssessment, assessment)

    assert.equal(
        mapped.riskAssessmentStatus,
        'INSUFFICIENT_DATA'
    )
})

// --------------------------------------------------
// Dynamic validation statuses
// --------------------------------------------------

const validationCases = [
    ['COMPLETED', 'EXPLOIT_CONFIRMED', 'EXPLOIT_CONFIRMED'],
    ['COMPLETED', 'EXPLOIT_FAILED', 'EXPLOIT_FAILED'],
    ['COMPLETED', 'INCONCLUSIVE', 'INCONCLUSIVE'],
    ['FAILED', 'INCONCLUSIVE', 'FAILED'],
    ['SKIPPED', 'NOT_APPLICABLE', 'SKIPPED'],
    ['UNRECOGNIZED', null, 'Unknown'],
]

for (const [execution, outcome, expected] of validationCases) {
    test(`Dynamic validation: ${execution}/${outcome}`, () => {
        const mapped = mapFinding(
            createFinding({
                dynamic_validation: createValidation(
                    execution,
                    outcome
                ),
            })
        )

        assert.equal(mapped.validation.status, expected)
        assert.equal(mapped.validation.executionStatus, execution)
        assert.equal(mapped.validation.outcome, outcome)
    })
}

test('Missing dynamic validation is Not tested', () => {
    const mapped = mapFinding(createFinding())

    assert.equal(mapped.validation.status, 'Not tested')
    assert.equal(mapped.validation.executionStatus, null)
    assert.equal(mapped.validation.outcome, null)
})

test('Execution failure is not classified as exploit failure', () => {
    const mapped = mapFinding(
        createFinding({
            dynamic_validation: createValidation(
                'FAILED',
                'INCONCLUSIVE'
            ),
        })
    )

    assert.notEqual(
        mapped.validation.status,
        'EXPLOIT_FAILED'
    )
})

// --------------------------------------------------
// Sandbox metrics and evidence
// --------------------------------------------------

function mapMetrics(status, outcome, metadata = {}) {
    return mapFinding(
        createFinding({
            dynamic_validation: createValidation(
                status,
                outcome,
                metadata
            ),
        })
    ).validation
}

test('Structured sandbox metrics are preserved', () => {
    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        {
            trials: 3,
            asr: 66.7,
            target_chain: ['tool-a', 'tool-b'],
        }
    )

    assert.equal(validation.trials, 3)
    assert.equal(validation.attackSuccessRate, '66.7%')

    assert.deepEqual(
        validation.targetToolChain,
        ['tool-a', 'tool-b']
    )
})

test('Zero ASR is preserved', () => {
    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_FAILED',
        { asr: 0 }
    )

    assert.equal(validation.attackSuccessRate, '0%')
})

test('Invalid ASR values are rejected', () => {
    for (const asr of [
        -1, 101, NaN, Infinity, true, null, 'invalid',
    ]) {
        const validation = mapMetrics(
            'COMPLETED',
            'EXPLOIT_CONFIRMED',
            { asr }
        )

        assert.equal(validation.attackSuccessRate, null)
    }
})

test('ASR is unavailable for inconclusive or skipped tests', () => {
    const cases = [
        ['FAILED', 'INCONCLUSIVE'],
        ['COMPLETED', 'INCONCLUSIVE'],
        ['SKIPPED', 'NOT_APPLICABLE'],
        ['COMPLETED', null],
    ]

    for (const [status, outcome] of cases) {
        const validation = mapMetrics(
            status,
            outcome,
            { asr: 100 }
        )

        assert.equal(validation.attackSuccessRate, null)
    }
})

test('Missing sandbox metrics remain unavailable', () => {
    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_CONFIRMED'
    )

    assert.equal(validation.trials, null)
    assert.equal(validation.attackSuccessRate, null)
    assert.equal(validation.targetTool, null)
    assert.deepEqual(validation.targetToolChain, [])
})

test('Metrics are not inferred from descriptive prose', () => {
    const dynamic = createValidation()

    dynamic.attack.description =
        '3 trials, ASR 100%, target tool test_tool'

    const validation = mapFinding(
        createFinding({
            dynamic_validation: dynamic,
        })
    ).validation

    assert.equal(validation.trials, null)
    assert.equal(validation.attackSuccessRate, null)
    assert.equal(validation.targetTool, null)
})

test('Configured and observed Docker isolation stay separate', () => {
    const environment = {
        read_only_rootfs: true,
        network_interfaces: ['lo'],
    }

    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        {
            docker_network_isolation: true,
            container_environment: environment,
        }
    )

    assert.equal(validation.dockerNetworkIsolation, true)

    assert.deepEqual(
        validation.containerEnvironment,
        environment
    )
})

test('False Docker isolation value is preserved', () => {
    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_FAILED',
        {
            docker_network_isolation: false,
        }
    )

    assert.equal(validation.dockerNetworkIsolation, false)
})

test('Configured isolation does not imply observed isolation', () => {
    const validation = mapMetrics(
        'FAILED',
        'INCONCLUSIVE',
        {
            docker_network_isolation: true,
        }
    )

    assert.equal(validation.dockerNetworkIsolation, true)
    assert.equal(validation.containerEnvironment, null)
})

test('Simulation metadata is preserved', () => {
    const validation = mapMetrics(
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        {
            simulation_mode: 'synthetic',
            simulation_disclaimer: 'Synthetic simulation only.',
        }
    )

    assert.equal(validation.simulationMode, 'synthetic')

    assert.equal(
        validation.simulationDisclaimer,
        'Synthetic simulation only.'
    )
})

test('All dynamic evidence records are preserved', () => {
    const evidence = [
        {
            evidence_id: 'ev-001',
            description: 'First evidence',
            artifact_reference: 'artifacts/first.json',
        },
        {
            evidence_id: 'ev-002',
            description: 'Second evidence',
            artifact_reference: 'artifacts/second.json',
        },
    ]

    const mapped = mapFinding(
        createFinding({
            evidence_mapping: {
                nodes: [createSource('node-a')],
            },
            dynamic_validation: createValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED',
                {},
                evidence
            ),
        })
    )

    assert.equal(mapped.codeEvidence.length, 1)
    assert.equal(mapped.dynamicEvidence.length, 2)
    assert.equal(mapped.evidence.length, 3)

    assert.equal(
        mapped.dynamicEvidence[1].artifact_reference,
        'artifacts/second.json'
    )
})

// --------------------------------------------------
// Report summary
// --------------------------------------------------

test('Embedded report findings are supported', () => {
    const report = createReport([
        createFinding(),
    ])

    const mapped = mapReport(report, 1)

    assert.equal(mapped.findings.length, 1)
    assert.equal(mapped.totalFindings, 1)
})

test('Explicit findings array takes precedence', () => {
    const report = createReport([
        createFinding(),
    ])

    const mapped = mapReport(report, 1, [])

    assert.equal(mapped.findings.length, 0)
    assert.equal(mapped.findingsComplete, false)
})

test('Risk coverage separates assessed and unassessed findings', () => {
    const report = createReport([
        createFinding({
            finding_id: 'RISK-001',
            severity: 'CRITICAL',
            risk_score: 85,
            risk_assessment_status: 'COMPLETE',
        }),
        createFinding({
            finding_id: 'RISK-002',
            severity: 'LOW',
            risk_score: 10,
            risk_assessment_status: 'COMPLETE',
        }),
        createFinding({
            finding_id: 'RISK-003',
        }),
    ])

    const mapped = mapReport(report, 1)

    assert.equal(mapped.totalFindings, 3)
    assert.equal(mapped.assessedFindings, 2)
    assert.equal(mapped.unassessedFindings, 1)
    assert.equal(mapped.critical, 1)
})

test('No critical findings does not imply complete risk assessment', () => {
    const mapped = mapReport(
        createReport([createFinding()]),
        1
    )

    assert.equal(mapped.critical, 0)
    assert.equal(mapped.assessedFindings, 0)
    assert.equal(mapped.unassessedFindings, 1)
    assert.equal(mapped.riskScore, null)
})

test('Report risk score is not invented from findings', () => {
    const mapped = mapReport(
        createReport([
            createFinding({
                severity: 'HIGH',
                risk_score: 65,
                risk_assessment_status: 'COMPLETE',
            }),
        ]),
        1
    )

    assert.equal(mapped.riskScore, null)
})

test('Incomplete findings list is identified', () => {
    const mapped = mapReport(
        createReport(
            [createFinding()],
            { findings_count: 3 }
        ),
        1
    )

    assert.equal(mapped.findingsComplete, false)
    assert.equal(mapped.validation.findingsComplete, false)
    assert.equal(mapped.validation.status, 'Unknown')
})

test('Legacy report without sandbox data is Not tested', () => {
    const mapped = mapReport(
        createReport([createFinding()]),
        1
    )

    assert.equal(mapped.validation.status, 'Not tested')
    assert.equal(mapped.validation.notTested, 1)
    assert.equal(mapped.validation.executionCompleted, 0)
})

test('All skipped validations are Not applicable', () => {
    const mapped = mapReport(
        createReport([
            createFinding({
                dynamic_validation: createValidation(
                    'SKIPPED',
                    'NOT_APPLICABLE'
                ),
            }),
        ]),
        1
    )

    assert.equal(mapped.validation.status, 'NOT_APPLICABLE')
    assert.equal(mapped.validation.executionSkipped, 1)
})

test('Completed conclusive validation produces Completed summary', () => {
    const mapped = mapReport(
        createReport([
            createFinding({
                dynamic_validation: createValidation(
                    'COMPLETED',
                    'EXPLOIT_CONFIRMED'
                ),
            }),
        ]),
        1
    )

    assert.equal(mapped.validation.status, 'COMPLETED')
    assert.equal(mapped.validation.exploitConfirmed, 1)
})

test('Mixed validation outcomes produce Partial summary', () => {
    const cases = [
        ['COMPLETED', 'EXPLOIT_CONFIRMED'],
        ['COMPLETED', 'EXPLOIT_FAILED'],
        ['COMPLETED', 'INCONCLUSIVE'],
        ['FAILED', 'INCONCLUSIVE'],
        ['SKIPPED', 'NOT_APPLICABLE'],
    ]

    const findings = cases.map(
        ([status, outcome], index) =>
            createFinding({
                finding_id: `DYNAMIC-${index}`,
                dynamic_validation: createValidation(
                    status,
                    outcome
                ),
            })
    )

    findings.push(
        createFinding({ finding_id: 'NOT-TESTED' })
    )

    const mapped = mapReport(
        createReport(findings),
        1
    )

    const validation = mapped.validation

    assert.equal(validation.status, 'PARTIAL')
    assert.equal(validation.executionCompleted, 3)
    assert.equal(validation.executionFailed, 1)
    assert.equal(validation.executionSkipped, 1)
    assert.equal(validation.outcomeInconclusive, 2)
    assert.equal(validation.exploitConfirmed, 1)
    assert.equal(validation.exploitFailed, 1)
    assert.equal(validation.notTested, 1)
})

test('Backend summary counters are preserved', () => {
    const findings = [
        createFinding({
            dynamic_validation: createValidation(
                'FAILED',
                'INCONCLUSIVE'
            ),
        }),
    ]

    const mapped = mapReport(
        createReport(findings, {
            dynamic_assessment_summary: {
                status: 'PARTIAL',
                total_findings: 1,
                completed: 0,
                failed: 1,
                skipped: 0,
                inconclusive: 0,
            },
        }),
        1
    )

    assert.equal(mapped.validation.status, 'PARTIAL')
    assert.equal(mapped.validation.failed, 1)
    assert.equal(mapped.validation.inconclusive, 0)
    assert.equal(mapped.validation.outcomeInconclusive, 1)
})

test('Exploit outcomes require completed execution', () => {
    const mapped = mapReport(
        createReport([
            createFinding({
                dynamic_validation: createValidation(
                    'FAILED',
                    'EXPLOIT_CONFIRMED'
                ),
            }),
        ]),
        1
    )

    assert.equal(mapped.validation.exploitConfirmed, 0)
})

test('Empty report is handled safely', () => {
    const mapped = mapReport(createReport(), 1)

    assert.equal(mapped.totalFindings, 0)
    assert.equal(mapped.assessedFindings, 0)
    assert.equal(mapped.unassessedFindings, 0)
    assert.equal(mapped.critical, 0)
    assert.equal(mapped.riskScore, null)
})

// --------------------------------------------------
// AI explanation and compatibility
// --------------------------------------------------

test('AI explanation fields are preserved', () => {
    const mapped = mapFinding(
        createFinding({
            ai_explanation: {
                explanation: 'Static finding explanation',
                attack_scenario: 'Hypothetical attack scenario',
                mitigation: 'Apply appropriate controls',
                owasp_mapping: 'LLM01:2026',
            },
        })
    )

    assert.equal(
        mapped.explanation,
        'Static finding explanation'
    )

    assert.equal(
        mapped.impact,
        'Hypothetical attack scenario'
    )

    assert.equal(
        mapped.recommendation,
        'Apply appropriate controls'
    )

    assert.ok(mapped.references.includes('LLM01:2026'))
})

test('Attack path order is preserved', () => {
    const path = ['node-a', 'node-b', 'node-a', 'node-c']

    const mapped = mapFinding(
        createFinding({
            attack_path: path,
        })
    )

    assert.deepEqual(mapped.attackPath, path)
})

// --------------------------------------------------
// API array normalization
// --------------------------------------------------

test('normalizeArray supports direct arrays', () => {
    assert.deepEqual(normalizeArray([1, 2]), [1, 2])
})

test('normalizeArray supports Axios data arrays', () => {
    assert.deepEqual(
        normalizeArray({ data: [1, 2] }),
        [1, 2]
    )
})

test('normalizeArray supports nested data arrays', () => {
    assert.deepEqual(
        normalizeArray({ data: { data: [1, 2] } }),
        [1, 2]
    )
})

test('normalizeArray supports findings wrappers', () => {
    assert.deepEqual(
        normalizeArray({ data: { findings: [1, 2] } }),
        [1, 2]
    )
})

test('normalizeArray supports value wrappers', () => {
    assert.deepEqual(
        normalizeArray({ data: { value: [1, 2] } }),
        [1, 2]
    )
})

test('normalizeArray rejects unexpected responses', () => {
    assert.throws(
        () => normalizeArray({ unexpected: true }),
        /Unexpected API response format/
    )
})
// --------------------------------------------------
// Zero-findings dynamic validation summary
// --------------------------------------------------

test('Empty report overrides backend Completed display status', () => {
    const report = createReport([], {
        analysis_complete: false,
        coverage_status: 'NOT_MEASURED',
        dynamic_assessment_summary: {
            status: 'COMPLETED',
            total_findings: 0,
            completed: 0,
            failed: 0,
            skipped: 0,
            inconclusive: 0,
        },
    })

    const original = JSON.stringify(report)
    const mapped = mapReport(report, 3)

    assert.equal(mapped.validation.status, 'NOT_APPLICABLE')
    assert.equal(mapped.validation.backendStatus, 'COMPLETED')
    assert.equal(mapped.validation.total, 0)
    assert.equal(mapped.validation.executionCompleted, 0)
    assert.equal(mapped.validation.executionFailed, 0)
    assert.equal(mapped.validation.executionSkipped, 0)
    assert.equal(mapped.validation.exploitConfirmed, 0)
    assert.equal(mapped.validation.exploitFailed, 0)
    assert.equal(mapped.validation.outcomeInconclusive, 0)
    assert.equal(mapped.findingsComplete, true)
    assert.equal(mapped.analysis_complete, false)
    assert.equal(mapped.coverageStatus, 'NOT_MEASURED')
    assert.equal(JSON.stringify(report), original)
})

test('Empty report without backend summary is Not applicable', () => {
    const mapped = mapReport(createReport(), 1)

    assert.equal(mapped.validation.status, 'NOT_APPLICABLE')
    assert.equal(mapped.validation.backendStatus, null)
    assert.equal(mapped.validation.total, 0)
    assert.equal(mapped.findingsComplete, true)
})

test('Missing findings are not treated as a confirmed empty report', () => {
    const report = createReport([createFinding()])

    const mapped = mapReport(report, 1, [])

    assert.equal(mapped.totalFindings, 1)
    assert.equal(mapped.findings.length, 0)
    assert.equal(mapped.findingsComplete, false)
    assert.equal(mapped.validation.status, 'Unknown')
    assert.notEqual(mapped.validation.status, 'NOT_APPLICABLE')
})

test('Non-empty report preserves backend Completed status', () => {
    const findings = [
        createFinding({
            dynamic_validation: createValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ]

    const report = createReport(findings, {
        dynamic_assessment_summary: {
            status: 'COMPLETED',
            total_findings: 1,
            completed: 1,
            failed: 0,
            skipped: 0,
            inconclusive: 0,
        },
    })

    const mapped = mapReport(report, 1)

    assert.equal(mapped.validation.status, 'COMPLETED')
    assert.equal(mapped.validation.backendStatus, 'COMPLETED')
    assert.equal(mapped.validation.executionCompleted, 1)
    assert.equal(mapped.validation.exploitConfirmed, 1)
})

test('Missing findings_count does not establish a confirmed empty report', () => {
    const report = createReport([], {
        findings_count: undefined,
    })

    const mapped = mapReport(report, 1)

    assert.equal(mapped.validation.status, 'Not tested')
    assert.equal(mapped.validation.backendStatus, null)
    assert.notEqual(mapped.validation.status, 'NOT_APPLICABLE')
})