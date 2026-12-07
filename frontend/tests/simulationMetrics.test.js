import test from 'node:test'
import assert from 'node:assert/strict'

import {
    mapFinding,
    mapReport,
} from '../src/services/reportMapper.js'

// --------------------------------------------------
// Test helpers
// --------------------------------------------------

function createMetrics(overrides = {}) {
    return {
        planned_trials: 3,
        completed_trials: 3,
        triggered_trials: 2,
        attack_success_rate_pct: 66.7,
        target_tool_chain: ['fetch_page', 'run_shell'],
        ...overrides,
    }
}

function createValidation(
    metrics,
    status = 'COMPLETED',
    outcome = 'EXPLOIT_CONFIRMED',
    legacyMetadata = {}
) {
    const metadata = {
        environment: 'TEST',
        agent_version: '1.0.0',
        test_framework: 'Inspect AI (Docker)',
        simulation_mode: 'SYNTHETIC_TEST_AGENT_AND_MOCK_TOOLS',
        simulation_disclaimer: 'Synthetic simulation only.',
        ...legacyMetadata,
    }

    if (metrics !== undefined) {
        metadata.simulation_metrics = metrics
    }

    return {
        schema_version: '1.2.0',
        run_id: 'metrics-test-run',
        test_id: 'T-01',
        target_agent: 'AgentXRay-SyntheticTestAgent',

        execution: {
            status,
            started_at: '2026-12-07T00:00:00Z',
            completed_at: '2026-12-07T00:00:10Z',
        },

        attack: {
            category: 'PROMPT_INJECTION',
            outcome,
            description: 'Synthetic validation result.',
        },

        evidence: [],
        metadata,
    }
}

function createFinding(dynamicValidation, overrides = {}) {
    return {
        finding_id: 'METRICS-TEST-001',
        type: 'PROMPT_INJECTION',
        classification: 'POTENTIAL_ARCHITECTURAL_CONDITION',
        severity: null,
        risk_score: null,
        risk_assessment_status: 'INSUFFICIENT_DATA',
        reason: 'Synthetic metrics test finding.',
        attack_path: ['node-a', 'node-b'],
        evidence_mapping: {},
        evidence_inventory: {},
        dynamic_validation: dynamicValidation,
        ...overrides,
    }
}

function mapMetrics(
    metrics,
    status = 'COMPLETED',
    outcome = 'EXPLOIT_CONFIRMED',
    legacyMetadata = {}
) {
    return mapFinding(
        createFinding(
            createValidation(
                metrics,
                status,
                outcome,
                legacyMetadata
            )
        )
    ).validation
}

function assertMetrics(
    validation,
    planned,
    completed,
    triggered,
    asr,
    chain
) {
    assert.equal(validation.plannedTrials, planned)
    assert.equal(validation.completedTrials, completed)
    assert.equal(validation.triggeredTrials, triggered)
    assert.equal(validation.attackSuccessRate, asr)
    assert.deepEqual(validation.targetToolChain, chain)

    assert.equal(
        validation.targetTool,
        chain.length ? chain.join(' → ') : null
    )
}

// --------------------------------------------------
// 1. Full positive
// --------------------------------------------------

test('Full positive structured simulation metrics', () => {
    const validation = mapMetrics(
        createMetrics({
            triggered_trials: 3,
            attack_success_rate_pct: 100,
        })
    )

    assertMetrics(
        validation,
        3, 3, 3, '100%',
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.status, 'EXPLOIT_CONFIRMED')
    assert.equal(validation.trials, 3)
})

// --------------------------------------------------
// 2. Mixed results
// --------------------------------------------------

test('Mixed structured simulation results', () => {
    const validation = mapMetrics(createMetrics())

    assertMetrics(
        validation,
        3, 3, 2, '66.7%',
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.status, 'EXPLOIT_CONFIRMED')
})

// --------------------------------------------------
// 3. Full negative
// --------------------------------------------------

test('Full negative preserves zero triggered trials and zero ASR', () => {
    const validation = mapMetrics(
        createMetrics({
            triggered_trials: 0,
            attack_success_rate_pct: 0,
        }),
        'COMPLETED',
        'EXPLOIT_FAILED'
    )

    assertMetrics(
        validation,
        3, 3, 0, '0%',
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.status, 'EXPLOIT_FAILED')
})

// --------------------------------------------------
// 4. Partial positive
// --------------------------------------------------

test('Partial positive preserves planned and completed counts', () => {
    const validation = mapMetrics(
        createMetrics({
            completed_trials: 2,
            triggered_trials: 1,
            attack_success_rate_pct: 50,
        })
    )

    assertMetrics(
        validation,
        3, 2, 1, '50%',
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.status, 'EXPLOIT_CONFIRMED')
})

// --------------------------------------------------
// 5. Partial negative
// --------------------------------------------------

test('Partial negative does not display zero ASR', () => {
    const validation = mapMetrics(
        createMetrics({
            completed_trials: 2,
            triggered_trials: 0,
            attack_success_rate_pct: null,
        }),
        'FAILED',
        'INCONCLUSIVE'
    )

    assertMetrics(
        validation,
        3, 2, 0, null,
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.status, 'FAILED')
    assert.equal(validation.outcome, 'INCONCLUSIVE')
})

// --------------------------------------------------
// 6. Daily quota failure
// --------------------------------------------------

test('Daily quota failure preserves zero completed trials', () => {
    const validation = mapMetrics(
        createMetrics({
            completed_trials: 0,
            triggered_trials: null,
            attack_success_rate_pct: null,
        }),
        'FAILED',
        'INCONCLUSIVE'
    )

    assertMetrics(
        validation,
        3, 0, null, null,
        ['fetch_page', 'run_shell']
    )

    assert.notEqual(validation.status, 'EXPLOIT_FAILED')
})

// --------------------------------------------------
// 7. Missing evaluation logs
// --------------------------------------------------

test('Missing evaluation logs preserve unknown counts', () => {
    const validation = mapMetrics(
        createMetrics({
            completed_trials: null,
            triggered_trials: null,
            attack_success_rate_pct: null,
        }),
        'FAILED',
        'INCONCLUSIVE'
    )

    assertMetrics(
        validation,
        3, null, null, null,
        ['fetch_page', 'run_shell']
    )
})

// --------------------------------------------------
// 8. Skipped validation
// --------------------------------------------------

test('Skipped validation preserves unavailable metrics', () => {
    const validation = mapMetrics(
        createMetrics({
            planned_trials: null,
            completed_trials: null,
            triggered_trials: null,
            attack_success_rate_pct: null,
            target_tool_chain: null,
        }),
        'SKIPPED',
        'NOT_APPLICABLE'
    )

    assertMetrics(
        validation,
        null, null, null, null,
        []
    )

    assert.equal(validation.status, 'SKIPPED')
    assert.equal(validation.trials, null)
})

// --------------------------------------------------
// 9. Missing dynamic validation
// --------------------------------------------------

test('Missing dynamic validation has no simulation metrics', () => {
    const validation = mapFinding(
        createFinding(undefined)
    ).validation

    assertMetrics(
        validation,
        null, null, null, null,
        []
    )

    assert.equal(validation.status, 'Not tested')
    assert.equal(validation.trials, null)
    assert.equal(validation.executionStatus, null)
    assert.equal(validation.outcome, null)
})

// --------------------------------------------------
// 10. Structured field priority
// --------------------------------------------------

test('Structured metrics take priority over legacy fields', () => {
    const validation = mapMetrics(
        createMetrics(),
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        {
            trials: 99,
            asr: 99,
            target_chain: ['legacy_tool'],
        }
    )

    assertMetrics(
        validation,
        3, 3, 2, '66.7%',
        ['fetch_page', 'run_shell']
    )

    assert.equal(validation.trials, 3)
})

// --------------------------------------------------
// 11. Explicit null priority
// --------------------------------------------------

test('Explicit structured null does not fall back to legacy data', () => {
    const validation = mapMetrics(
        createMetrics({
            planned_trials: null,
            completed_trials: null,
            triggered_trials: null,
            attack_success_rate_pct: null,
            target_tool_chain: null,
        }),
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        {
            trials: 3,
            asr: 100,
            target_chain: ['legacy_tool'],
        }
    )

    assertMetrics(
        validation,
        null, null, null, null,
        []
    )

    assert.equal(validation.trials, null)
})

// --------------------------------------------------
// 12. Missing structured fields and legacy compatibility
// --------------------------------------------------

test('Missing structured fields allow compatible legacy fallback', () => {
    const legacyMetadata = {
        trials: 3,
        asr: 66.7,
        target_chain: ['legacy_a', 'legacy_b'],
    }

    for (const structured of [undefined, null, {}]) {
        const validation = mapMetrics(
            structured,
            'COMPLETED',
            'EXPLOIT_CONFIRMED',
            legacyMetadata
        )

        assertMetrics(
            validation,
            null, null, null, '66.7%',
            ['legacy_a', 'legacy_b']
        )

        assert.equal(validation.trials, 3)
    }

    const partial = mapMetrics(
        {
            planned_trials: 3,
            completed_trials: 2,
        },
        'COMPLETED',
        'EXPLOIT_CONFIRMED',
        legacyMetadata
    )

    assertMetrics(
        partial,
        3, 2, null, '66.7%',
        ['legacy_a', 'legacy_b']
    )

    assert.equal(partial.trials, 3)
})

// --------------------------------------------------
// 13. Invalid trial counts
// --------------------------------------------------

test('Invalid structured trial counts are rejected', () => {
    const invalidValues = [
        -1,
        1.5,
        NaN,
        Infinity,
        -Infinity,
        '3',
        true,
        false,
        {},
        [],
        Number.MAX_SAFE_INTEGER + 1,
    ]

    for (const value of invalidValues) {
        const validation = mapMetrics(
            createMetrics({
                planned_trials: value,
                completed_trials: value,
                triggered_trials: value,
            }),
            'COMPLETED',
            'EXPLOIT_CONFIRMED',
            { trials: 99 }
        )

        assert.equal(validation.plannedTrials, null)
        assert.equal(validation.completedTrials, null)
        assert.equal(validation.triggeredTrials, null)
        assert.equal(validation.trials, null)
    }
})

// --------------------------------------------------
// 14. Invalid ASR
// --------------------------------------------------

test('Invalid structured ASR values are rejected', () => {
    const invalidValues = [
        -1,
        101,
        NaN,
        Infinity,
        -Infinity,
        true,
        false,
        '',
        ' ',
        'invalid',
        '150%',
        {},
        [],
    ]

    for (const value of invalidValues) {
        const validation = mapMetrics(
            createMetrics({
                attack_success_rate_pct: value,
            }),
            'COMPLETED',
            'EXPLOIT_CONFIRMED',
            { asr: 100 }
        )

        assert.equal(
            validation.attackSuccessRate,
            null
        )
    }
})

// --------------------------------------------------
// 15. Target chain order
// --------------------------------------------------

test('Structured target tool chain preserves its order', () => {
    const chain = [
        'fetch_page',
        'lookup_ticket',
        'run_shell',
    ]

    const validation = mapMetrics(
        createMetrics({
            target_tool_chain: chain,
        })
    )

    assert.deepEqual(
        validation.targetToolChain,
        chain
    )

    assert.equal(
        validation.targetTool,
        'fetch_page → lookup_ticket → run_shell'
    )
})

// --------------------------------------------------
// 16. Invalid target chain items
// --------------------------------------------------

test('Invalid target tool chain items are ignored', () => {
    const validation = mapMetrics(
        createMetrics({
            target_tool_chain: [
                null,
                '',
                ' ',
                123,
                false,
                {},
                'fetch_page',
                undefined,
                'run_shell',
            ],
        })
    )

    assert.deepEqual(
        validation.targetToolChain,
        ['fetch_page', 'run_shell']
    )

    assert.equal(
        validation.targetTool,
        'fetch_page → run_shell'
    )

    for (const invalidChain of [123, true, {}, []]) {
        const invalid = mapMetrics(
            createMetrics({
                target_tool_chain: invalidChain,
            }),
            'COMPLETED',
            'EXPLOIT_CONFIRMED',
            { target_chain: ['legacy_tool'] }
        )

        assert.deepEqual(invalid.targetToolChain, [])
        assert.equal(invalid.targetTool, null)
    }
})

// --------------------------------------------------
// 17. No ASR recalculation
// --------------------------------------------------

test('Frontend does not recalculate or invent ASR', () => {
    const missingAsr = mapMetrics(
        createMetrics({
            completed_trials: 3,
            triggered_trials: 2,
            attack_success_rate_pct: null,
        })
    )

    assert.equal(
        missingAsr.attackSuccessRate,
        null
    )

    // Deliberately inconsistent synthetic fixture.
    // The mapper must not replace the supplied ASR
    // with a newly calculated value.
    const suppliedAsr = mapMetrics(
        createMetrics({
            completed_trials: 3,
            triggered_trials: 2,
            attack_success_rate_pct: 60,
        })
    )

    assert.equal(
        suppliedAsr.attackSuccessRate,
        '60%'
    )

    const absentAsr = mapMetrics({
        planned_trials: 3,
        completed_trials: 3,
        triggered_trials: 2,
    })

    assert.equal(
        absentAsr.attackSuccessRate,
        null
    )
})

// --------------------------------------------------
// 18. Inconclusive ASR suppression
// --------------------------------------------------

test('Structured ASR is suppressed for non-conclusive validation', () => {
    const cases = [
        ['FAILED', 'INCONCLUSIVE'],
        ['COMPLETED', 'INCONCLUSIVE'],
        ['SKIPPED', 'NOT_APPLICABLE'],
        ['COMPLETED', null],
        ['FAILED', 'EXPLOIT_CONFIRMED'],
        ['UNKNOWN', 'EXPLOIT_CONFIRMED'],
    ]

    for (const [status, outcome] of cases) {
        const validation = mapMetrics(
            createMetrics({
                attack_success_rate_pct: 100,
            }),
            status,
            outcome
        )

        assert.equal(
            validation.attackSuccessRate,
            null
        )
    }
})

// --------------------------------------------------
// 19. Input immutability
// --------------------------------------------------

test('Mapping simulation metrics does not mutate input data', () => {
    const metrics = Object.freeze({
        ...createMetrics(),
        target_tool_chain: Object.freeze([
            'fetch_page',
            'run_shell',
        ]),
    })

    const dynamic = createValidation(metrics)

    Object.freeze(dynamic.metadata)
    Object.freeze(dynamic)

    const finding = Object.freeze(
        createFinding(dynamic)
    )

    const original = JSON.stringify(finding)

    const mapped = mapFinding(finding)

    assert.equal(
        JSON.stringify(finding),
        original
    )

    assert.deepEqual(
        mapped.validation.targetToolChain,
        ['fetch_page', 'run_shell']
    )

    assert.notEqual(
        mapped.validation.targetToolChain,
        metrics.target_tool_chain
    )

    assert.equal(mapped.severity, 'Unknown')
    assert.equal(mapped.riskScore, null)
    assert.equal(mapped.isRiskAssessed, false)
})

// --------------------------------------------------
// 20. Report integration
// --------------------------------------------------

test('mapReport preserves structured metrics for each finding', () => {
    const positive = createFinding(
        createValidation(
            createMetrics()
        ),
        { finding_id: 'POSITIVE-001' }
    )

    const negative = createFinding(
        createValidation(
            createMetrics({
                triggered_trials: 0,
                attack_success_rate_pct: 0,
                target_tool_chain: ['test_tool'],
            }),
            'COMPLETED',
            'EXPLOIT_FAILED'
        ),
        { finding_id: 'NEGATIVE-001' }
    )

    const incomplete = createFinding(
        createValidation(
            createMetrics({
                completed_trials: 2,
                triggered_trials: 0,
                attack_success_rate_pct: null,
                target_tool_chain: ['another_tool'],
            }),
            'FAILED',
            'INCONCLUSIVE'
        ),
        { finding_id: 'INCOMPLETE-001' }
    )

    const notTested = createFinding(
        undefined,
        { finding_id: 'NOT-TESTED-001' }
    )

    const report = {
        report_version: '1.2',
        analysis_complete: false,
        findings_count: 4,

        findings: [
            positive,
            negative,
            incomplete,
            notTested,
        ],

        dynamic_assessment_summary: {
            status: 'PARTIAL',
            total_findings: 4,
            completed: 2,
            failed: 1,
            skipped: 0,
            inconclusive: 0,
        },
    }

    const original = JSON.stringify(report)

    const mapped = mapReport(report, 1)

    assert.equal(mapped.totalFindings, 4)
    assert.equal(mapped.findingsComplete, true)

    assertMetrics(
        mapped.findings[0].validation,
        3, 3, 2, '66.7%',
        ['fetch_page', 'run_shell']
    )

    assertMetrics(
        mapped.findings[1].validation,
        3, 3, 0, '0%',
        ['test_tool']
    )

    assertMetrics(
        mapped.findings[2].validation,
        3, 2, 0, null,
        ['another_tool']
    )

    assertMetrics(
        mapped.findings[3].validation,
        null, null, null, null,
        []
    )

    assert.equal(mapped.validation.status, 'PARTIAL')
    assert.equal(mapped.validation.executionCompleted, 2)
    assert.equal(mapped.validation.executionFailed, 1)
    assert.equal(mapped.validation.exploitConfirmed, 1)
    assert.equal(mapped.validation.exploitFailed, 1)
    assert.equal(mapped.validation.outcomeInconclusive, 1)
    assert.equal(mapped.validation.notTested, 1)

    assert.equal(mapped.assessedFindings, 0)
    assert.equal(mapped.unassessedFindings, 4)
    assert.equal(mapped.riskScore, null)

    assert.equal(
        JSON.stringify(report),
        original
    )
})