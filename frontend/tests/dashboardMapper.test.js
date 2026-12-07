import test from 'node:test'
import assert from 'node:assert/strict'

import {
    buildDashboardSummary,
} from '../src/services/dashboardMapper.js'

// --------------------------------------------------
// Test fixtures
// --------------------------------------------------

function makeReport(id = 1, count = 1, overrides = {}) {
    return {
        id,
        report_version: '1.2',
        analysis_complete: false,
        coverage_status: 'NOT_MEASURED',
        findings_count: count,
        ...overrides,
    }
}

function makeFinding(id = 'F-001', overrides = {}) {
    return {
        finding_id: id,
        type: 'PROMPT_INJECTION',
        classification: 'INSUFFICIENT_EVIDENCE',
        severity: null,
        risk_score: null,
        risk_assessment_status: 'INSUFFICIENT_DATA',
        reason: 'Potential architectural condition.',
        attack_path: [],
        evidence_mapping: {},
        evidence_inventory: {},
        mitre_mapping: {},
        ...overrides,
    }
}

function makeAssessedFinding(
    id = 'F-001',
    severity = 'HIGH',
    score = 60
) {
    return makeFinding(id, {
        severity,
        risk_score: score,
        risk_assessment_status: 'COMPLETE',
    })
}

function makeValidation(executionStatus, outcome) {
    return {
        execution: {
            status: executionStatus,
        },
        attack: {
            outcome,
        },
        metadata: {},
        evidence: [],
    }
}

function fulfilled(findings) {
    return {
        status: 'fulfilled',
        findings,
    }
}

function rejected() {
    return {
        status: 'rejected',
    }
}

function summarize(findings, reportOverrides = {}) {
    return buildDashboardSummary(
        [
            makeReport(
                1,
                findings.length,
                reportOverrides
            ),
        ],
        new Map([
            ['1', fulfilled(findings)],
        ])
    )
}

function severityCount(summary, severity) {
    return summary.severityData.find(
        item => item.name === severity
    )?.value
}

// --------------------------------------------------
// Empty dashboard
// --------------------------------------------------

test('01 - empty dashboard has no reports', () => {
    const result = buildDashboardSummary([])

    assert.equal(result.totalReports, 0)
    assert.equal(result.hasReports, false)
})

test('02 - empty dashboard has zero findings', () => {
    const result = buildDashboardSummary([])

    assert.equal(result.totalFindings, 0)
    assert.equal(result.loadedFindings, 0)
    assert.equal(result.hasFindings, false)
})

test('03 - empty dashboard has no load issues', () => {
    const result = buildDashboardSummary([])

    assert.equal(result.findingsComplete, true)
    assert.equal(result.hasLoadIssues, false)
})

test('04 - empty dashboard risk percentage is null', () => {
    const result = buildDashboardSummary([])

    assert.equal(result.risk.percentage, null)
    assert.equal(result.overallRiskScore, null)
})

test('05 - saved empty report is not a missing report', () => {
    const result = summarize([])

    assert.equal(result.totalReports, 1)
    assert.equal(result.totalFindings, 0)
    assert.equal(result.completeReports, 1)
    assert.equal(result.hasReports, true)
    assert.equal(result.hasFindings, false)
    assert.equal(result.risk.percentage, null)
})

// --------------------------------------------------
// Report aggregation
// --------------------------------------------------

test('06 - counts findings across multiple reports', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 2),
            makeReport(2, 1),
        ],
        new Map([
            [
                '1',
                fulfilled([
                    makeFinding('F-001'),
                    makeFinding('F-002'),
                ]),
            ],
            [
                '2',
                fulfilled([
                    makeFinding('F-003'),
                ]),
            ],
        ])
    )

    assert.equal(result.totalReports, 2)
    assert.equal(result.totalFindings, 3)
    assert.equal(result.loadedFindings, 3)
    assert.equal(result.completeReports, 2)
    assert.equal(result.findingsComplete, true)
})

test('07 - counts reports containing findings', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 0),
        ],
        new Map([
            ['1', fulfilled([makeFinding()])],
            ['2', fulfilled([])],
        ])
    )

    assert.equal(result.reportsWithFindings, 1)
})

test('08 - repeated finding IDs across reports are valid', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 1),
        ],
        new Map([
            ['1', fulfilled([makeFinding('F-001')])],
            ['2', fulfilled([makeFinding('F-001')])],
        ])
    )

    assert.equal(result.loadedFindings, 2)
    assert.equal(result.findingsComplete, true)
})

test('09 - duplicate report IDs are rejected', () => {
    assert.throws(
        () =>
            buildDashboardSummary([
                makeReport(1),
                makeReport(1),
            ]),
        /Duplicate report identifier/
    )
})

test('10 - numeric and string report IDs are normalized', () => {
    assert.throws(
        () =>
            buildDashboardSummary([
                makeReport(1),
                makeReport('1'),
            ]),
        /Duplicate report identifier/
    )
})

test('11 - missing report identifier is rejected', () => {
    assert.throws(
        () =>
            buildDashboardSummary([
                makeReport(null),
            ]),
        /Report identifier is unavailable/
    )
})

test('12 - invalid report record is rejected', () => {
    assert.throws(
        () => buildDashboardSummary([null]),
        /Invalid report record/
    )
})

test('13 - invalid reports collection is rejected', () => {
    assert.throws(
        () => buildDashboardSummary(null),
        TypeError
    )
})

test('14 - invalid findings map is rejected', () => {
    assert.throws(
        () => buildDashboardSummary([], {}),
        TypeError
    )
})

// --------------------------------------------------
// Risk assessment coverage
// --------------------------------------------------

test('15 - unknown findings remain unassessed', () => {
    const result = summarize([
        makeFinding('F-001'),
        makeFinding('F-002'),
    ])

    assert.equal(result.risk.assessed, 0)
    assert.equal(result.risk.unassessed, 2)
    assert.equal(result.risk.percentage, 0)
})

test('16 - fully assessed findings produce 100 percent coverage', () => {
    const result = summarize([
        makeAssessedFinding('F-001'),
        makeAssessedFinding('F-002'),
    ])

    assert.equal(result.risk.assessed, 2)
    assert.equal(result.risk.unassessed, 0)
    assert.equal(result.risk.percentage, 100)
})

test('17 - mixed findings produce partial risk coverage', () => {
    const result = summarize([
        makeAssessedFinding('F-001'),
        makeFinding('F-002'),
    ])

    assert.equal(result.risk.assessed, 1)
    assert.equal(result.risk.unassessed, 1)
    assert.equal(result.risk.percentage, 50)
})

test('18 - risk coverage is rounded to one decimal place', () => {
    const result = summarize([
        makeAssessedFinding('F-001'),
        makeFinding('F-002'),
        makeFinding('F-003'),
    ])

    assert.equal(result.risk.percentage, 33.3)
})

test('19 - insufficient data overrides a supplied risk score', () => {
    const result = summarize([
        makeFinding('F-001', {
            severity: 'CRITICAL',
            risk_score: 90,
            risk_assessment_status: 'INSUFFICIENT_DATA',
        }),
    ])

    assert.equal(result.risk.assessed, 0)
    assert.equal(result.risk.unassessed, 1)
    assert.equal(result.criticalFindings, 0)
    assert.equal(severityCount(result, 'Unknown'), 1)
})

test('20 - missing risk score is not assessed', () => {
    const result = summarize([
        makeFinding('F-001', {
            severity: 'HIGH',
            risk_score: null,
            risk_assessment_status: 'COMPLETE',
        }),
    ])

    assert.equal(result.risk.assessed, 0)
    assert.equal(result.risk.unassessed, 1)
})

test('21 - zero risk score is a valid assessed score', () => {
    const result = summarize([
        makeAssessedFinding('F-001', 'LOW', 0),
    ])

    assert.equal(result.risk.assessed, 1)
    assert.equal(result.risk.percentage, 100)
})

test('22 - invalid risk score is not assessed', () => {
    const result = summarize([
        makeAssessedFinding('F-001', 'HIGH', 101),
    ])

    assert.equal(result.risk.assessed, 0)
    assert.equal(result.risk.unassessed, 1)
})

test('23 - aggregate risk score is never invented', () => {
    const result = summarize([
        makeAssessedFinding('F-001', 'HIGH', 60),
        makeAssessedFinding('F-002', 'CRITICAL', 90),
    ])

    assert.equal(result.overallRiskScore, null)
})

// --------------------------------------------------
// Severity distribution
// --------------------------------------------------

test('24 - critical findings are counted', () => {
    const result = summarize([
        makeAssessedFinding('F-001', 'CRITICAL', 90),
        makeAssessedFinding('F-002', 'HIGH', 60),
    ])

    assert.equal(result.criticalFindings, 1)
    assert.equal(severityCount(result, 'Critical'), 1)
    assert.equal(severityCount(result, 'High'), 1)
})

test('25 - unknown severity is distinct from low', () => {
    const result = summarize([
        makeFinding('F-001'),
        makeAssessedFinding('F-002', 'LOW', 10),
    ])

    assert.equal(severityCount(result, 'Unknown'), 1)
    assert.equal(severityCount(result, 'Low'), 1)
})

test('26 - unknown and low have different colors', () => {
    const result = summarize([])

    const unknown = result.severityData.find(
        item => item.name === 'Unknown'
    )

    const low = result.severityData.find(
        item => item.name === 'Low'
    )

    assert.notEqual(unknown.color, low.color)
})

test('27 - all five severity categories are preserved', () => {
    const result = summarize([
        makeAssessedFinding('F-001', 'CRITICAL', 90),
        makeAssessedFinding('F-002', 'HIGH', 60),
        makeAssessedFinding('F-003', 'MEDIUM', 35),
        makeAssessedFinding('F-004', 'LOW', 10),
        makeFinding('F-005'),
    ])

    assert.equal(result.severityData.length, 5)

    for (const entry of result.severityData) {
        assert.equal(entry.value, 1)
    }
})

test('28 - severity distribution matches loaded findings', () => {
    const result = summarize([
        makeFinding('F-001'),
        makeAssessedFinding('F-002'),
    ])

    const total = result.severityData.reduce(
        (sum, item) => sum + item.value,
        0
    )

    assert.equal(total, result.loadedFindings)
})

test('29 - zero critical does not imply all findings are assessed', () => {
    const result = summarize([
        makeFinding('F-001'),
        makeFinding('F-002'),
    ])

    assert.equal(result.criticalFindings, 0)
    assert.equal(result.risk.unassessed, 2)
    assert.equal(result.risk.percentage, 0)
})

// --------------------------------------------------
// Dynamic validation execution
// --------------------------------------------------

test('30 - missing validation is not tested', () => {
    const result = summarize([
        makeFinding(),
    ])

    assert.equal(result.validation.notTested, 1)
    assert.equal(result.validation.outcomeNotTested, 1)
    assert.equal(result.validation.executionCompleted, 0)
})

test('31 - completed execution is counted', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ])

    assert.equal(result.validation.executionCompleted, 1)
})

test('32 - failed execution is counted separately', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'FAILED',
                'INCONCLUSIVE'
            ),
        }),
    ])

    assert.equal(result.validation.executionFailed, 1)
    assert.equal(result.validation.executionCompleted, 0)
    assert.equal(result.validation.exploitFailed, 0)
})

test('33 - skipped execution is counted separately', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'SKIPPED',
                'NOT_APPLICABLE'
            ),
        }),
    ])

    assert.equal(result.validation.executionSkipped, 1)
    assert.equal(result.validation.notTested, 0)
})

test('34 - unrecognized execution is unknown', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'UNRECOGNIZED',
                null
            ),
        }),
    ])

    assert.equal(result.validation.executionUnknown, 1)
    assert.equal(result.validation.notTested, 0)
})

test('35 - missing execution status is unknown', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: {},
        }),
    ])

    assert.equal(result.validation.executionUnknown, 1)
    assert.equal(result.validation.outcomeUnknown, 1)
})

// --------------------------------------------------
// Dynamic validation outcomes
// --------------------------------------------------

test('36 - confirmed synthetic outcome is counted', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ])

    assert.equal(result.validation.exploitConfirmed, 1)
    assert.equal(result.validation.exploitFailed, 0)
})

test('37 - negative synthetic outcome is counted', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_FAILED'
            ),
        }),
    ])

    assert.equal(result.validation.exploitFailed, 1)
    assert.equal(result.validation.executionFailed, 0)
})

test('38 - completed inconclusive outcome is counted', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'INCONCLUSIVE'
            ),
        }),
    ])

    assert.equal(result.validation.executionCompleted, 1)
    assert.equal(result.validation.outcomeInconclusive, 1)
})

test('39 - failed inconclusive outcome is counted', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'FAILED',
                'INCONCLUSIVE'
            ),
        }),
    ])

    assert.equal(result.validation.executionFailed, 1)
    assert.equal(result.validation.outcomeInconclusive, 1)
})

test('40 - skipped outcome is not applicable', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'SKIPPED',
                'NOT_APPLICABLE'
            ),
        }),
    ])

    assert.equal(result.validation.outcomeNotApplicable, 1)
})

test('41 - completed execution without outcome remains unknown', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                null
            ),
        }),
    ])

    assert.equal(result.validation.executionCompleted, 1)
    assert.equal(result.validation.executionUnknown, 0)
    assert.equal(result.validation.outcomeUnknown, 1)
})

test('42 - failed execution cannot confirm exploitation', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'FAILED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ])

    assert.equal(result.validation.exploitConfirmed, 0)
    assert.equal(result.validation.outcomeUnknown, 1)
})

test('43 - failed execution cannot establish a negative outcome', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'FAILED',
                'EXPLOIT_FAILED'
            ),
        }),
    ])

    assert.equal(result.validation.exploitFailed, 0)
    assert.equal(result.validation.outcomeUnknown, 1)
})

test('44 - skipped execution cannot confirm exploitation', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'SKIPPED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ])

    assert.equal(result.validation.exploitConfirmed, 0)
    assert.equal(result.validation.outcomeUnknown, 1)
})

test('45 - execution and outcome buckets independently match total', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
        makeFinding('F-002', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_FAILED'
            ),
        }),
        makeFinding('F-003', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'INCONCLUSIVE'
            ),
        }),
        makeFinding('F-004', {
            dynamic_validation: makeValidation(
                'FAILED',
                'INCONCLUSIVE'
            ),
        }),
        makeFinding('F-005', {
            dynamic_validation: makeValidation(
                'SKIPPED',
                'NOT_APPLICABLE'
            ),
        }),
        makeFinding('F-006'),
        makeFinding('F-007', {
            dynamic_validation: {},
        }),
    ])

    const v = result.validation

    const executionTotal =
        v.executionCompleted +
        v.executionFailed +
        v.executionSkipped +
        v.executionUnknown +
        v.notTested

    const outcomeTotal =
        v.exploitConfirmed +
        v.exploitFailed +
        v.outcomeInconclusive +
        v.outcomeNotApplicable +
        v.outcomeUnknown +
        v.outcomeNotTested

    assert.equal(v.totalFindings, 7)
    assert.equal(executionTotal, 7)
    assert.equal(outcomeTotal, 7)
})

test('46 - validation counters aggregate across reports', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 1),
        ],
        new Map([
            [
                '1',
                fulfilled([
                    makeFinding('F-001', {
                        dynamic_validation: makeValidation(
                            'COMPLETED',
                            'EXPLOIT_CONFIRMED'
                        ),
                    }),
                ]),
            ],
            [
                '2',
                fulfilled([
                    makeFinding('F-001', {
                        dynamic_validation: makeValidation(
                            'FAILED',
                            'INCONCLUSIVE'
                        ),
                    }),
                ]),
            ],
        ])
    )

    assert.equal(result.validation.totalFindings, 2)
    assert.equal(result.validation.executionCompleted, 1)
    assert.equal(result.validation.executionFailed, 1)
    assert.equal(result.validation.exploitConfirmed, 1)
    assert.equal(result.validation.outcomeInconclusive, 1)
})

// --------------------------------------------------
// Partial and failed loading
// --------------------------------------------------

test('47 - failed report preserves successful report findings', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 3),
        ],
        new Map([
            ['1', fulfilled([makeFinding()])],
            ['2', rejected()],
        ])
    )

    assert.equal(result.totalReports, 2)
    assert.equal(result.totalFindings, 4)
    assert.equal(result.loadedFindings, 1)
    assert.equal(result.completeReports, 1)
    assert.equal(result.failedReports, 1)
    assert.equal(result.hasLoadIssues, true)
})

test('48 - missing findings are not counted as unassessed', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 3),
        ],
        new Map([
            ['1', fulfilled([makeFinding()])],
            ['2', rejected()],
        ])
    )

    assert.equal(result.risk.unassessed, 1)
    assert.equal(result.risk.missing, 3)
    assert.equal(result.risk.percentage, null)
})

test('49 - fewer loaded findings produce partial status', () => {
    const result = summarize(
        [makeFinding()],
        { findings_count: 3 }
    )

    assert.equal(result.partialReports, 1)
    assert.equal(result.findingsComplete, false)
    assert.equal(result.risk.missing, 2)
    assert.equal(result.risk.percentage, null)
})

test('50 - more loaded findings produce partial status', () => {
    const result = summarize(
        [
            makeFinding('F-001'),
            makeFinding('F-002'),
        ],
        { findings_count: 1 }
    )

    assert.equal(result.partialReports, 1)
    assert.equal(result.findingsComplete, false)
    assert.equal(result.risk.missing, null)
    assert.equal(result.risk.percentage, null)
})

test('51 - missing expected count remains unknown', () => {
    const result = summarize(
        [makeFinding()],
        { findings_count: null }
    )

    assert.equal(result.totalFindings, null)
    assert.equal(result.loadedFindings, 1)
    assert.equal(result.partialReports, 1)
    assert.equal(result.risk.percentage, null)
})

test('52 - negative expected count is invalid', () => {
    const result = summarize(
        [makeFinding()],
        { findings_count: -1 }
    )

    assert.equal(result.totalFindings, null)
    assert.equal(result.findingsComplete, false)
})

test('53 - string expected count is not silently coerced', () => {
    const result = summarize(
        [makeFinding()],
        { findings_count: '1' }
    )

    assert.equal(result.totalFindings, null)
    assert.equal(result.partialReports, 1)
})

test('54 - unloaded report is unavailable', () => {
    const result = buildDashboardSummary([
        makeReport(1, 2),
    ])

    assert.equal(result.unavailableReports, 1)
    assert.equal(result.loadedFindings, 0)
    assert.equal(result.risk.missing, 2)
    assert.equal(result.hasLoadIssues, true)
})

test('55 - all failed requests do not establish zero risk', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 2),
            makeReport(2, 3),
        ],
        new Map([
            ['1', rejected()],
            ['2', rejected()],
        ])
    )

    assert.equal(result.totalFindings, 5)
    assert.equal(result.loadedFindings, 0)
    assert.equal(result.failedReports, 2)
    assert.equal(result.risk.missing, 5)
    assert.equal(result.risk.percentage, null)
    assert.equal(result.findingsComplete, false)
})

test('56 - malformed findings response fails only its report', () => {
    const result = buildDashboardSummary(
        [
            makeReport(1, 1),
            makeReport(2, 1),
        ],
        new Map([
            ['1', fulfilled([makeFinding()])],
            ['2', fulfilled(null)],
        ])
    )

    assert.equal(result.failedReports, 1)
    assert.equal(result.completeReports, 1)
    assert.equal(result.loadedFindings, 1)
})

test('57 - invalid finding record is rejected', () => {
    const result = summarize([null])

    assert.equal(result.failedReports, 1)
    assert.equal(result.loadedFindings, 0)
    assert.equal(result.risk.percentage, null)
})

test('58 - missing finding identifier is rejected', () => {
    const result = summarize([
        makeFinding(null),
    ])

    assert.equal(result.failedReports, 1)
    assert.equal(result.loadedFindings, 0)
})

test('59 - duplicate finding IDs within one report are rejected', () => {
    const result = summarize([
        makeFinding('F-001'),
        makeFinding('F-001'),
    ])

    assert.equal(result.failedReports, 1)
    assert.equal(result.loadedFindings, 0)
})

test('60 - failed report does not become not tested', () => {
    const result = buildDashboardSummary(
        [makeReport(1, 3)],
        new Map([
            ['1', rejected()],
        ])
    )

    assert.equal(result.validation.notTested, 0)
    assert.equal(result.validation.outcomeNotTested, 0)
    assert.equal(result.validation.totalFindings, 0)
    assert.equal(result.risk.missing, 3)
})

// --------------------------------------------------
// Report metadata and history
// --------------------------------------------------

test('61 - missing creation date remains null', () => {
    const result = summarize([])

    assert.equal(result.reports[0].createdAt, null)
})

test('62 - invalid creation date remains null', () => {
    const result = summarize([], {
        created_at: 'invalid-date',
    })

    assert.equal(result.reports[0].createdAt, null)
})

test('63 - valid creation date is preserved', () => {
    const result = summarize([], {
        created_at: '2026-12-07T12:00:00Z',
    })

    assert.equal(
        result.reports[0].createdAt,
        '2026-12-07T12:00:00.000Z'
    )
})

test('64 - incomplete analysis is explicitly represented', () => {
    const result = summarize([])

    assert.equal(
        result.reports[0].analysisStatus,
        'Incomplete'
    )
})

test('65 - complete analysis is explicitly represented', () => {
    const result = summarize([], {
        analysis_complete: true,
    })

    assert.equal(
        result.reports[0].analysisStatus,
        'Complete'
    )
})

test('66 - missing analysis status remains unknown', () => {
    const result = summarize([], {
        analysis_complete: null,
    })

    assert.equal(
        result.reports[0].analysisStatus,
        'Unknown'
    )
})

test('67 - unmeasured coverage is explicitly represented', () => {
    const result = summarize([])

    assert.equal(
        result.reports[0].coverageStatus,
        'Not measured'
    )
})

test('68 - missing coverage status remains unknown', () => {
    const result = summarize([], {
        coverage_status: null,
    })

    assert.equal(
        result.reports[0].coverageStatus,
        'Unknown'
    )
})

test('69 - recent reports are limited to five', () => {
    const reports = [
        makeReport(6, 0),
        makeReport(5, 0),
        makeReport(4, 0),
        makeReport(3, 0),
        makeReport(2, 0),
        makeReport(1, 0),
    ]

    const findingsByReport = new Map(
        reports.map(report => [
            String(report.id),
            fulfilled([]),
        ])
    )

    const result = buildDashboardSummary(
        reports,
        findingsByReport
    )

    assert.equal(result.recentReports.length, 5)
    assert.equal(result.reports.length, 6)
    assert.equal(result.recentReports[0].id, '6')
})

test('70 - report history reverses backend list order', () => {
    const result = buildDashboardSummary(
        [
            makeReport(3, 14),
            makeReport(2, 0),
            makeReport(1, 12),
        ]
    )

    assert.deepEqual(
        result.analysisTrend,
        [
            { day: '#1', findings: 12 },
            { day: '#2', findings: 0 },
            { day: '#3', findings: 14 },
        ]
    )
})

test('71 - report history preserves unknown finding counts', () => {
    const result = buildDashboardSummary([
        makeReport(1, null),
    ])

    assert.equal(
        result.analysisTrend[0].findings,
        null
    )
})

// --------------------------------------------------
// Data integrity
// --------------------------------------------------

test('72 - original report and finding records remain unchanged', () => {
    const reports = [
        makeReport(1, 1),
    ]

    const findings = [
        makeFinding('F-001', {
            dynamic_validation: makeValidation(
                'COMPLETED',
                'EXPLOIT_CONFIRMED'
            ),
        }),
    ]

    const reportsBefore = structuredClone(reports)
    const findingsBefore = structuredClone(findings)

    buildDashboardSummary(
        reports,
        new Map([
            ['1', fulfilled(findings)],
        ])
    )

    assert.deepEqual(reports, reportsBefore)
    assert.deepEqual(findings, findingsBefore)
})

test('73 - repeated aggregation is deterministic', () => {
    const reports = [
        makeReport(1, 1),
    ]

    const findingsByReport = new Map([
        ['1', fulfilled([makeFinding()])],
    ])

    const first = buildDashboardSummary(
        reports,
        findingsByReport
    )

    const second = buildDashboardSummary(
        reports,
        findingsByReport
    )

    assert.deepEqual(first, second)
})

test('74 - validation aggregation does not invent global ASR', () => {
    const result = summarize([
        makeFinding('F-001', {
            dynamic_validation: {
                ...makeValidation(
                    'COMPLETED',
                    'EXPLOIT_CONFIRMED'
                ),
                metadata: {
                    simulation_metrics: {
                        planned_trials: 3,
                        completed_trials: 3,
                        triggered_trials: 2,
                        attack_success_rate_pct: 66.7,
                    },
                },
            },
        }),
    ])

    assert.equal(
        Object.hasOwn(
            result.validation,
            'attackSuccessRate'
        ),
        false
    )

    assert.equal(result.validation.exploitConfirmed, 1)
})

test('75 - reproduces current four-report dashboard counts', () => {
    const reports = [
        makeReport(4, 14),
        makeReport(3, 0),
        makeReport(2, 14),
        makeReport(1, 14),
    ]

    const findingsByReport = new Map(
        reports.map(report => [
            String(report.id),
            fulfilled(
                Array.from(
                    { length: report.findings_count },
                    (_, index) =>
                        makeFinding(`F-${index + 1}`)
                )
            ),
        ])
    )

    const result = buildDashboardSummary(
        reports,
        findingsByReport
    )

    assert.equal(result.totalReports, 4)
    assert.equal(result.totalFindings, 42)
    assert.equal(result.loadedFindings, 42)
    assert.equal(result.reportsWithFindings, 3)
    assert.equal(result.criticalFindings, 0)
    assert.equal(result.risk.assessed, 0)
    assert.equal(result.risk.unassessed, 42)
    assert.equal(result.risk.percentage, 0)
    assert.equal(result.findingsComplete, true)
    assert.equal(severityCount(result, 'Unknown'), 42)
    assert.equal(result.overallRiskScore, null)
})