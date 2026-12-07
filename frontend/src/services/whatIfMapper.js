import {
    buildNodeIndex,
    resolveNodeIdentity,
    isValidSecurityGraph,
} from './attackPathMapper.js'

import { mapFinding } from './reportMapper.js'

// --------------------------------------------------
// Safe data helpers
// --------------------------------------------------

function isRecord(value) {
    return (
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value)
    )
}

function nonEmptyString(value) {
    return typeof value === 'string' && value.trim()
        ? value.trim()
        : null
}

function isCount(value) {
    return Number.isSafeInteger(value) && value >= 0
}

function formatLabel(value) {
    return nonEmptyString(value)?.replaceAll('_', ' ')
        || 'Unknown'
}

function requireCondition(condition, message) {
    if (!condition) {
        throw new Error(message)
    }
}

// --------------------------------------------------
// Build simulation options
// --------------------------------------------------

export function buildWhatIfOptions(graph) {
    if (!isValidSecurityGraph(graph)) {
        return {
            available: false,
            nodes: [],
            relationships: [],
        }
    }

    const nodeIndex = buildNodeIndex(graph)

    const nodes = [...nodeIndex.keys()].map(id => {
        const identity = resolveNodeIdentity(
            id,
            nodeIndex
        )

        return {
            value: id,

            id,

            name: identity.label,

            type: identity.nodeType,

            category: identity.category,

            nameAvailable: identity.nameAvailable,

            label:
                `${identity.label} (${identity.category})` +
                ` - ${id}`,
        }
    })

    const relationships = []
    const seen = new Set()

    graph.relationships.forEach((edge, index) => {
        if (!isRecord(edge)) return

        const source = nonEmptyString(edge.source)
        const target = nonEmptyString(edge.target)

        if (!source || !target) return

        if (
            !nodeIndex.has(source) ||
            !nodeIndex.has(target)
        ) {
            return
        }

        const type = nonEmptyString(edge.type)

        const key = JSON.stringify([
            source,
            target,
            type,
        ])

        if (seen.has(key)) return

        seen.add(key)

        const sourceIdentity = resolveNodeIdentity(
            source,
            nodeIndex
        )

        const targetIdentity = resolveNodeIdentity(
            target,
            nodeIndex
        )

        relationships.push({
            value: String(index),

            source,
            target,
            type,

            sourceName: sourceIdentity.label,

            targetName: targetIdentity.label,

            sourceNameAvailable:
                sourceIdentity.nameAvailable,

            targetNameAvailable:
                targetIdentity.nameAvailable,

            label:
                `${sourceIdentity.label} -> ` +
                `${targetIdentity.label} ` +
                `(${type || 'Relationship'})`,
        })
    })

    return {
        available: true,
        nodes,
        relationships,
    }
}

// --------------------------------------------------
// Build a single hypothetical change
// --------------------------------------------------

export function buildWhatIfChange(
    graph,
    mode,
    selection,
    changeId
) {
    const options = buildWhatIfOptions(graph)

    requireCondition(
        options.available,
        'The original security graph is unavailable.'
    )

    requireCondition(
        nonEmptyString(changeId),
        'A valid change identifier is required.'
    )

    requireCondition(
        mode === 'node' || mode === 'edge',
        'Unsupported simulation change type.'
    )

    requireCondition(
        typeof selection === 'string' &&
        selection.trim(),
        'Select a component before running the simulation.'
    )

    if (mode === 'node') {
        const node = options.nodes.find(
            item => item.value === selection
        )

        requireCondition(
            node,
            'The selected node is unavailable.'
        )

        return {
            change_id: changeId,

            description:
                `Hypothetical removal of node ${node.id}`,

            removed_nodes: [node.id],
        }
    }

    const relationship = options.relationships.find(
        item => item.value === selection
    )

    requireCondition(
        relationship,
        'The selected relationship is unavailable.'
    )

    const removedRelationship = {
        source: relationship.source,
        target: relationship.target,
    }

    if (relationship.type !== null) {
        removedRelationship.type = relationship.type
    }

    return {
        change_id: changeId,

        description:
            'Hypothetical removal of relationship ' +
            `${relationship.source} -> ` +
            `${relationship.target}`,

        removed_relationships: [
            removedRelationship,
        ],
    }
}

// --------------------------------------------------
// Validate report findings
// --------------------------------------------------

function validateReport(report, label) {
    requireCondition(
        isRecord(report),
        `${label} report is unavailable.`
    )

    requireCondition(
        Array.isArray(report.findings),
        `${label} findings are unavailable.`
    )

    requireCondition(
        isCount(report.findings_count),
        `${label} finding count is invalid.`
    )

    requireCondition(
        report.findings_count === report.findings.length,
        `${label} finding count does not match its findings.`
    )

    const ids = new Set()

    for (const finding of report.findings) {
        requireCondition(
            isRecord(finding),
            `${label} contains an invalid finding.`
        )

        const id = nonEmptyString(finding.finding_id)

        requireCondition(
            id,
            `${label} contains a finding without an identifier.`
        )

        requireCondition(
            !ids.has(id),
            `${label} contains duplicate finding identifiers.`
        )

        ids.add(id)

        requireCondition(
            nonEmptyString(finding.type),
            `${label} contains a finding without a valid type.`
        )

        requireCondition(
            Array.isArray(finding.attack_path) &&
            finding.attack_path.every(
                item => Boolean(nonEmptyString(item))
            ),
            `${label} contains an invalid attack path.`
        )
    }

    return report.findings
}

// --------------------------------------------------
// Match the backend path identity
// --------------------------------------------------

function findingKey(finding) {
    return JSON.stringify([
        finding.type,
        finding.attack_path,
    ])
}

function countFindingPaths(findings) {
    const counts = new Map()

    for (const finding of findings) {
        const key = findingKey(finding)

        counts.set(
            key,
            (counts.get(key) || 0) + 1
        )
    }

    return counts
}

// --------------------------------------------------
// Reconstruct comparison counts for verification
// --------------------------------------------------

function calculatePathComparison(before, after) {
    const beforeCounts = countFindingPaths(before)
    const afterCounts = countFindingPaths(after)

    const keys = new Set([
        ...beforeCounts.keys(),
        ...afterCounts.keys(),
    ])

    let removed = 0
    let added = 0
    let retained = 0

    for (const key of keys) {
        const beforeCount = beforeCounts.get(key) || 0
        const afterCount = afterCounts.get(key) || 0

        removed += Math.max(
            beforeCount - afterCount,
            0
        )

        added += Math.max(
            afterCount - beforeCount,
            0
        )

        retained += Math.min(
            beforeCount,
            afterCount
        )
    }

    return {
        removed,
        added,
        retained,
    }
}

// --------------------------------------------------
// Validate finding type summaries
// --------------------------------------------------

function countFindingTypes(findings) {
    const counts = new Map()

    for (const finding of findings) {
        const type = finding.type

        counts.set(
            type,
            (counts.get(type) || 0) + 1
        )
    }

    return counts
}

function validateTypeSummary(
    summary,
    findings,
    label
) {
    requireCondition(
        isRecord(summary),
        `${label} finding type summary is unavailable.`
    )

    const actual = countFindingTypes(findings)

    const types = new Set([
        ...Object.keys(summary),
        ...actual.keys(),
    ])

    for (const type of types) {
        const reported =
            Object.prototype.hasOwnProperty.call(
                summary,
                type
            )
                ? summary[type]
                : 0

        requireCondition(
            isCount(reported),
            `${label} contains an invalid type count.`
        )

        requireCondition(
            reported === (actual.get(type) || 0),
            `${label} finding type counts are inconsistent.`
        )
    }
}

// --------------------------------------------------
// Resolve finding details
// --------------------------------------------------

function mapSimulationFinding(
    finding,
    nodeIndex,
    pathStatus
) {
    const mapped = mapFinding(finding)

    const path = finding.attack_path.map(
        (id, index) => ({
            ...resolveNodeIdentity(id, nodeIndex),

            position: index + 1,
        })
    )

    return {
        id: finding.finding_id,

        type: finding.type,

        title: mapped.title,

        classification: mapped.category,

        severity: mapped.severity,

        riskScore: mapped.riskScore,

        isRiskAssessed: mapped.isRiskAssessed,

        riskAssessmentStatus:
            mapped.riskAssessmentStatus,

        reason: mapped.description,

        path,

        pathStatus,

        hasUnresolvedNames: path.some(
            node => !node.nameAvailable
        ),
    }
}

// --------------------------------------------------
// Classify individual findings by path identity
// --------------------------------------------------

function classifyFindings(
    findings,
    oppositeFindings,
    nodeIndex,
    unmatchedStatus
) {
    const available = countFindingPaths(
        oppositeFindings
    )

    return findings.map(finding => {
        const key = findingKey(finding)

        const remaining = available.get(key) || 0

        let status = unmatchedStatus

        if (remaining > 0) {
            status = 'retained'

            available.set(
                key,
                remaining - 1
            )
        }

        return mapSimulationFinding(
            finding,
            nodeIndex,
            status
        )
    })
}

// --------------------------------------------------
// Build finding type comparison rows
// --------------------------------------------------

function buildTypeComparison(
    beforeFindings,
    afterFindings
) {
    const before = countFindingTypes(beforeFindings)
    const after = countFindingTypes(afterFindings)

    const types = [
        ...new Set([
            ...before.keys(),
            ...after.keys(),
        ]),
    ].sort()

    return types.map(type => {
        const beforeCount = before.get(type) || 0
        const afterCount = after.get(type) || 0

        return {
            type,

            label: formatLabel(type),

            before: beforeCount,

            after: afterCount,

            difference: afterCount - beforeCount,
        }
    })
}

// --------------------------------------------------
// Finding count change
// --------------------------------------------------

export function calculateFindingChange(
    before,
    after
) {
    if (!isCount(before) || !isCount(after)) {
        return {
            difference: null,
            percentage: null,
            direction: 'unknown',
        }
    }

    const difference = after - before

    const percentage = before > 0
        ? Number(
            ((difference / before) * 100).toFixed(1)
        )
        : null

    return {
        difference,

        percentage,

        direction:
            difference < 0
                ? 'decreased'
                : difference > 0
                    ? 'increased'
                    : 'unchanged',
    }
}

// --------------------------------------------------
// Validate and map simulation response
// --------------------------------------------------

export function mapWhatIfResult(
    response,
    graph,
    expectedChangeId = null
) {
    requireCondition(
        isRecord(response),
        'Invalid simulation response.'
    )

    requireCondition(
        response.assessment_type ===
        'HYPOTHETICAL_STATIC_ANALYSIS',
        'Unsupported simulation assessment type.'
    )

    requireCondition(
        nonEmptyString(response.change_id),
        'Simulation change identifier is unavailable.'
    )

    if (expectedChangeId !== null) {
        requireCondition(
            response.change_id === expectedChangeId,
            'Simulation response does not match the requested change.'
        )
    }

    const beforeFindings = validateReport(
        response.before,
        'Before'
    )

    const afterFindings = validateReport(
        response.after,
        'After'
    )

    const comparison = response.comparison

    requireCondition(
        isRecord(comparison),
        'Simulation comparison is unavailable.'
    )

    const requiredCounts = [
        'before_findings',
        'after_findings',
        'removed_paths',
        'added_paths',
        'retained_paths',
    ]

    for (const field of requiredCounts) {
        requireCondition(
            isCount(comparison[field]),
            `Invalid simulation comparison count: ${field}.`
        )
    }

    requireCondition(
        comparison.before_findings ===
        beforeFindings.length,
        'Before comparison count is inconsistent.'
    )

    requireCondition(
        comparison.after_findings ===
        afterFindings.length,
        'After comparison count is inconsistent.'
    )

    requireCondition(
        comparison.before_findings ===
        comparison.removed_paths +
        comparison.retained_paths,
        'Before path comparison is inconsistent.'
    )

    requireCondition(
        comparison.after_findings ===
        comparison.added_paths +
        comparison.retained_paths,
        'After path comparison is inconsistent.'
    )

    // Verify path identities independently using the
    // same multiset semantics as the backend.

    const verified = calculatePathComparison(
        beforeFindings,
        afterFindings
    )

    requireCondition(
        comparison.removed_paths === verified.removed &&
        comparison.added_paths === verified.added &&
        comparison.retained_paths === verified.retained,
        'Reported path counts do not match the finding paths.'
    )

    validateTypeSummary(
        comparison.before_by_type,
        beforeFindings,
        'Before'
    )

    validateTypeSummary(
        comparison.after_by_type,
        afterFindings,
        'After'
    )

    const nodeIndex = buildNodeIndex(graph)

    const before = classifyFindings(
        beforeFindings,
        afterFindings,
        nodeIndex,
        'removed'
    )

    const after = classifyFindings(
        afterFindings,
        beforeFindings,
        nodeIndex,
        'added'
    )

    const limitations = Array.isArray(
        response.limitations
    )
        ? response.limitations
            .filter(item => nonEmptyString(item))
            .map(item => item.trim())
        : []

    return {
        changeId: response.change_id,

        description:
            nonEmptyString(response.description),

        assessmentType:
            response.assessment_type,

        comparison: {
            beforeFindings:
                comparison.before_findings,

            afterFindings:
                comparison.after_findings,

            removedPaths:
                comparison.removed_paths,

            addedPaths:
                comparison.added_paths,

            retainedPaths:
                comparison.retained_paths,

            ...calculateFindingChange(
                comparison.before_findings,
                comparison.after_findings
            ),
        },

        typeComparison: buildTypeComparison(
            beforeFindings,
            afterFindings
        ),

        before: {
            findings: before,

            analysisComplete:
                typeof response.before.analysis_complete
                    === 'boolean'
                    ? response.before.analysis_complete
                    : null,

            coverageStatus:
                nonEmptyString(
                    response.before.coverage_status
                ),
        },

        after: {
            findings: after,

            analysisComplete:
                typeof response.after.analysis_complete
                    === 'boolean'
                    ? response.after.analysis_complete
                    : null,

            coverageStatus:
                nonEmptyString(
                    response.after.coverage_status
                ),
        },

        removedFindings: before.filter(
            item => item.pathStatus === 'removed'
        ),

        addedFindings: after.filter(
            item => item.pathStatus === 'added'
        ),

        retainedFindings: after.filter(
            item => item.pathStatus === 'retained'
        ),

        limitations: [...new Set(limitations)],

        graphAvailable:
            isValidSecurityGraph(graph),

        hasUnresolvedNames: [
            ...before,
            ...after,
        ].some(
            item => item.hasUnresolvedNames
        ),
    }
}

// --------------------------------------------------
// Format backend validation errors
// --------------------------------------------------

function formatValidationDetail(detail) {
    if (typeof detail === 'string') {
        return nonEmptyString(detail)
    }

    if (!Array.isArray(detail)) {
        return null
    }

    const messages = detail
        .filter(isRecord)
        .map(item => {
            const message = nonEmptyString(item.msg)

            if (!message) return null

            const location = Array.isArray(item.loc)
                ? item.loc.join('.')
                : ''

            return location
                ? `${location}: ${message}`
                : message
        })
        .filter(Boolean)

    return messages.length
        ? messages.join('; ')
        : null
}

// --------------------------------------------------
// Read Retry-After response header
// --------------------------------------------------

function getRetryAfter(headers) {
    const raw =
        headers?.get?.('retry-after') ??
        headers?.['retry-after'] ??
        null

    if (
        raw === null ||
        raw === undefined ||
        String(raw).trim() === ''
    ) {
        return null
    }

    const seconds = Number(raw)

    if (
        Number.isFinite(seconds) &&
        seconds >= 0
    ) {
        return Math.ceil(seconds)
    }

    return null
}

// --------------------------------------------------
// Simulation error handling
// --------------------------------------------------

export function mapWhatIfError(error) {
    const status = error?.response?.status ?? null

    const detail = formatValidationDetail(
        error?.response?.data?.detail
    )

    const retryAfterSeconds = getRetryAfter(
        error?.response?.headers
    )

    const retryMessage =
        retryAfterSeconds !== null
            ? ` Wait at least ${retryAfterSeconds} seconds before trying again.`
            : ' Please wait before trying again.'

    const base = {
        status,

        detail,

        retryAfterSeconds,

        retryAutomatically: false,
    }

    if (
        error?.code === 'ECONNABORTED' ||
        error?.code === 'ETIMEDOUT'
    ) {
        return {
            ...base,

            kind: 'timeout',

            title: 'Simulation request timed out',

            message:
                'The server did not respond within the request timeout. ' +
                'Processing may still be running on the server.',
        }
    }

    if (status === 404) {
        return {
            ...base,

            kind: 'not_found',

            title: 'Report unavailable',

            message:
                'The selected report could not be found.',
        }
    }

    if (status === 409) {
        return {
            ...base,

            kind: 'conflict',

            title: 'Simulation unavailable',

            message:
                'The report may not contain the original analysis required for simulation.',
        }
    }

    if (status === 422 || status === 400) {
        return {
            ...base,

            kind: 'validation',

            title: 'Invalid simulation change',

            message:
                'The backend rejected the requested hypothetical change.',
        }
    }

    if (status === 429) {
        return {
            ...base,

            kind: 'rate_limit',

            title: 'Simulation rate limit reached',

            message:
                'Too many simulation requests.' +
                retryMessage,
        }
    }

    if (status === 503) {
        return {
            ...base,

            kind: 'unavailable',

            title: 'Simulation service busy',

            message:
                'The backend is temporarily unavailable.' +
                retryMessage,
        }
    }

    if (
        status !== null &&
        status >= 500
    ) {
        return {
            ...base,

            kind: 'server',

            title: 'Backend simulation error',

            message:
                'The server could not complete the simulation.',
        }
    }

    if (
        !error?.response &&
        (
            error?.request ||
            error?.code === 'ERR_NETWORK'
        )
    ) {
        return {
            ...base,

            kind: 'network',

            title: 'Backend connection unavailable',

            message:
                'Unable to receive a response from the backend. ' +
                'Check the connection before trying again.',
        }
    }

    if (status !== null) {
        return {
            ...base,

            kind: 'http',

            title: 'Simulation request rejected',

            message:
                `The backend returned HTTP ${status}.`,
        }
    }

    return {
        ...base,

        kind: 'client',

        title: 'Unable to process simulation',

        message:
            nonEmptyString(error?.message) ||
            'An unexpected simulation error occurred.',
    }
}