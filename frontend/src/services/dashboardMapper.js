import { mapReport } from './reportMapper.js'

import {
    SEVERITY_LEVELS,
    normalizeSeverity,
    severityColor,
} from '../lib/utils.js'

// --------------------------------------------------
// General helpers
// --------------------------------------------------

function isRecord(value) {
    return (
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value)
    )
}

function normalizeCount(value) {
    return Number.isSafeInteger(value) && value >= 0
        ? value
        : null
}

function normalizeReportId(value) {
    if (
        typeof value !== 'string' &&
        typeof value !== 'number'
    ) {
        return null
    }

    const id = String(value).trim()

    return id || null
}

function normalizeDate(value) {
    if (typeof value !== 'string' || !value.trim()) {
        return null
    }

    const date = new Date(value)

    return Number.isFinite(date.getTime())
        ? date.toISOString()
        : null
}

function calculatePercentage(numerator, denominator) {
    if (
        !Number.isSafeInteger(numerator) ||
        !Number.isSafeInteger(denominator) ||
        numerator < 0 ||
        denominator <= 0 ||
        numerator > denominator
    ) {
        return null
    }

    return Math.round(
        (numerator / denominator) * 1000
    ) / 10
}

// --------------------------------------------------
// Coverage status
// --------------------------------------------------

function getAnalysisStatus(report) {
    if (report.analysis_complete === true) {
        return 'Complete'
    }

    if (report.analysis_complete === false) {
        return 'Incomplete'
    }

    return 'Unknown'
}

function getCoverageStatus(report) {
    const status = report.coverage_status

    if (
        typeof status !== 'string' ||
        !status.trim()
    ) {
        return 'Unknown'
    }

    if (status === 'NOT_MEASURED') {
        return 'Not measured'
    }

    return status
}

// --------------------------------------------------
// Dynamic validation counters
// --------------------------------------------------

function createValidationCounters() {
    return {
        totalFindings: 0,

        executionCompleted: 0,
        executionFailed: 0,
        executionSkipped: 0,
        executionUnknown: 0,
        notTested: 0,

        exploitConfirmed: 0,
        exploitFailed: 0,
        outcomeInconclusive: 0,
        outcomeNotApplicable: 0,
        outcomeUnknown: 0,
        outcomeNotTested: 0,
    }
}

function countValidation(findings) {
    const counters = createValidationCounters()

    for (const finding of findings) {
        const validation = finding.validation || {}

        counters.totalFindings += 1

        // Execution status and attack outcome are
        // independent dimensions.

        if (validation.status === 'Not tested') {
            counters.notTested += 1
            counters.outcomeNotTested += 1
            continue
        }

        switch (validation.executionStatus) {
            case 'COMPLETED':
                counters.executionCompleted += 1
                break

            case 'FAILED':
                counters.executionFailed += 1
                break

            case 'SKIPPED':
                counters.executionSkipped += 1
                break

            default:
                counters.executionUnknown += 1
        }

        // Confirmed and negative outcomes require
        // a completed validation execution.

        if (
            validation.executionStatus === 'COMPLETED' &&
            validation.outcome === 'EXPLOIT_CONFIRMED'
        ) {
            counters.exploitConfirmed += 1
        } else if (
            validation.executionStatus === 'COMPLETED' &&
            validation.outcome === 'EXPLOIT_FAILED'
        ) {
            counters.exploitFailed += 1
        } else if (
            ['COMPLETED', 'FAILED'].includes(
                validation.executionStatus
            ) &&
            validation.outcome === 'INCONCLUSIVE'
        ) {
            counters.outcomeInconclusive += 1
        } else if (
            validation.executionStatus === 'SKIPPED' &&
            validation.outcome === 'NOT_APPLICABLE'
        ) {
            counters.outcomeNotApplicable += 1
        } else {
            counters.outcomeUnknown += 1
        }
    }

    return counters
}

function mergeValidationCounters(target, source) {
    for (const key of Object.keys(target)) {
        target[key] += source[key]
    }
}

// --------------------------------------------------
// Severity distribution
// --------------------------------------------------

function createSeverityDistribution(findings) {
    return SEVERITY_LEVELS.map(name => ({
        name,

        color: severityColor(name),

        value: findings.filter(
            finding =>
                normalizeSeverity(finding.severity) === name
        ).length,
    }))
}

// --------------------------------------------------
// Risk assessment coverage
// --------------------------------------------------

function createRiskCoverage(
    findings,
    expectedFindings,
    findingsComplete
) {
    const assessed = findings.filter(
        finding => finding.isRiskAssessed === true
    ).length

    const unassessed = findings.length - assessed

    const missing =
        expectedFindings !== null &&
            expectedFindings >= findings.length
            ? expectedFindings - findings.length
            : null

    return {
        assessed,
        unassessed,
        loaded: findings.length,
        expected: expectedFindings,
        missing,

        complete: findingsComplete,

        percentage: findingsComplete
            ? calculatePercentage(
                assessed,
                expectedFindings
            )
            : null,
    }
}

// --------------------------------------------------
// Individual report summary
// --------------------------------------------------

function summarizeReport(report, result) {
    const id = normalizeReportId(report.id)

    const expectedFindings = normalizeCount(
        report.findings_count
    )

    let findings = []
    let loadStatus = 'unavailable'
    let loadError = null

    if (result?.status === 'fulfilled') {
        try {
            const rawFindings = result.findings

            if (!Array.isArray(rawFindings)) {
                throw new Error(
                    'Unexpected findings response format.'
                )
            }

            // Reject malformed records instead of silently
            // presenting them as valid security findings.

            const seenIds = new Set()

            for (const finding of rawFindings) {
                if (!isRecord(finding)) {
                    throw new Error(
                        'Invalid finding record.'
                    )
                }

                const findingId = normalizeReportId(
                    finding.finding_id ?? finding.id
                )

                if (!findingId) {
                    throw new Error(
                        'Finding identifier is unavailable.'
                    )
                }

                if (seenIds.has(findingId)) {
                    throw new Error(
                        'Duplicate finding identifier.'
                    )
                }

                seenIds.add(findingId)
            }

            const mapped = mapReport(
                report,
                report.id,
                rawFindings
            )

            findings = mapped.findings

            loadStatus =
                expectedFindings !== null &&
                    expectedFindings === findings.length
                    ? 'complete'
                    : 'partial'

            if (loadStatus === 'partial') {
                loadError =
                    expectedFindings === null
                        ? 'Expected finding count is unavailable.'
                        : 'Loaded finding count does not match the report.'
            }
        } catch {
            findings = []
            loadStatus = 'failed'
            loadError = 'Unable to process report findings.'
        }
    } else if (result?.status === 'rejected') {
        loadStatus = 'failed'
        loadError = 'Unable to load report findings.'
    } else {
        loadError = 'Report findings were not loaded.'
    }

    const findingsComplete =
        loadStatus === 'complete'

    const risk = createRiskCoverage(
        findings,
        expectedFindings,
        findingsComplete
    )

    const validation = countValidation(findings)

    const severityData =
        createSeverityDistribution(findings)

    const criticalFindings = severityData.find(
        item => item.name === 'Critical'
    )?.value ?? 0

    return {
        id,

        name: `Security assessment #${id}`,

        createdAt: normalizeDate(report.created_at),

        reportVersion:
            report.report_version ?? null,

        analysisComplete:
            typeof report.analysis_complete === 'boolean'
                ? report.analysis_complete
                : null,

        analysisStatus: getAnalysisStatus(report),

        coverageStatus: getCoverageStatus(report),

        expectedFindings,

        loadedFindings: findings.length,

        findingsComplete,

        loadStatus,

        loadError,

        criticalFindings,

        risk,

        validation,

        severityData,

        findings,
    }
}

// --------------------------------------------------
// Dashboard summary
// --------------------------------------------------

export function buildDashboardSummary(
    reports,
    findingsByReport = new Map()
) {
    if (!Array.isArray(reports)) {
        throw new TypeError(
            'Expected an array of saved reports.'
        )
    }

    if (!(findingsByReport instanceof Map)) {
        throw new TypeError(
            'Expected a map of report findings.'
        )
    }

    const seenReportIds = new Set()

    const reportSummaries = reports.map(report => {
        if (!isRecord(report)) {
            throw new Error('Invalid report record.')
        }

        const id = normalizeReportId(report.id)

        if (!id) {
            throw new Error(
                'Report identifier is unavailable.'
            )
        }

        if (seenReportIds.has(id)) {
            throw new Error(
                'Duplicate report identifier.'
            )
        }

        seenReportIds.add(id)

        return summarizeReport(
            report,
            findingsByReport.get(id)
        )
    })

    // Findings are scoped to their original reports.
    // The same finding identifier may appear in
    // multiple saved assessments.

    const allFindings = reportSummaries.flatMap(
        report => report.findings
    )

    const expectedCountsAvailable =
        reportSummaries.every(
            report => report.expectedFindings !== null
        )

    const totalFindings = expectedCountsAvailable
        ? reportSummaries.reduce(
            (sum, report) =>
                sum + report.expectedFindings,
            0
        )
        : null

    const completeReports = reportSummaries.filter(
        report => report.loadStatus === 'complete'
    ).length

    const partialReports = reportSummaries.filter(
        report => report.loadStatus === 'partial'
    ).length

    const failedReports = reportSummaries.filter(
        report => report.loadStatus === 'failed'
    ).length

    const unavailableReports = reportSummaries.filter(
        report => report.loadStatus === 'unavailable'
    ).length

    const findingsComplete =
        completeReports === reportSummaries.length

    const risk = createRiskCoverage(
        allFindings,
        totalFindings,
        findingsComplete
    )

    const severityData =
        createSeverityDistribution(allFindings)

    const validation = createValidationCounters()

    for (const report of reportSummaries) {
        mergeValidationCounters(
            validation,
            report.validation
        )
    }

    const criticalFindings = severityData.find(
        item => item.name === 'Critical'
    )?.value ?? 0

    const reportsWithFindings =
        expectedCountsAvailable
            ? reportSummaries.filter(
                report => report.expectedFindings > 0
            ).length
            : null

    const analysisTrend = [...reportSummaries]
        .reverse()
        .map(report => ({
            day: `#${report.id}`,
            findings: report.expectedFindings,
        }))

    return {
        totalReports: reportSummaries.length,

        totalFindings,

        loadedFindings: allFindings.length,

        criticalFindings,

        reportsWithFindings,

        findingsComplete,

        completeReports,

        partialReports,

        failedReports,

        unavailableReports,

        hasReports: reportSummaries.length > 0,

        hasFindings: allFindings.length > 0,

        hasLoadIssues: !findingsComplete,

        risk,

        validation,

        severityData,

        analysisTrend,

        recentReports: reportSummaries.slice(0, 5),

        reports: reportSummaries,

        // The backend does not provide an aggregate
        // dashboard risk score.

        overallRiskScore: null,
    }
}