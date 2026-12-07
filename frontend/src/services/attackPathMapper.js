import { mapFinding } from './reportMapper.js'

// --------------------------------------------------
// Node type configuration
// --------------------------------------------------

const NODE_TYPES = {
    UNTRUSTED_SOURCE: {
        label: 'Untrusted source',
        icon: 'shield-alert',
    },

    LLM: {
        label: 'Language model',
        icon: 'bot',
    },

    SENSITIVE_RESOURCE: {
        label: 'Sensitive resource',
        icon: 'database',
    },

    PRIVILEGED_TOOL: {
        label: 'Privileged tool',
        icon: 'terminal',
    },

    EXTERNAL_SINK: {
        label: 'External destination',
        icon: 'globe',
    },

    HUMAN_APPROVAL: {
        label: 'Human approval',
        icon: 'user-check',
    },

    IDENTITY: {
        label: 'Identity',
        icon: 'fingerprint',
    },
}

const UNKNOWN_NODE_TYPE = {
    label: 'Unknown component',
    icon: 'workflow',
}

// --------------------------------------------------
// Safe data helpers
// --------------------------------------------------

function asArray(value) {
    return Array.isArray(value) ? value : []
}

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

function formatLabel(value) {
    return nonEmptyString(value)?.replaceAll('_', ' ') || ''
}

// --------------------------------------------------
// Node type resolution
// --------------------------------------------------

export function getNodeTypeConfig(type) {
    const normalized = nonEmptyString(type)?.toUpperCase()

    return (
        NODE_TYPES[normalized] ||
        UNKNOWN_NODE_TYPE
    )
}

// --------------------------------------------------
// Original graph validation
// --------------------------------------------------

export function isValidSecurityGraph(graph) {
    return (
        isRecord(graph) &&
        Array.isArray(graph.nodes) &&
        Array.isArray(graph.relationships)
    )
}

// --------------------------------------------------
// Graph node index
// --------------------------------------------------

export function buildNodeIndex(graph) {
    const index = new Map()

    for (const node of asArray(graph?.nodes)) {
        if (!isRecord(node)) continue

        const id = nonEmptyString(node.id)

        if (!id || index.has(id)) continue

        index.set(id, node)
    }

    return index
}

// --------------------------------------------------
// Node identity resolution
// --------------------------------------------------

export function resolveNodeIdentity(id, nodeIndex) {
    const node = nodeIndex.get(id)

    const name = nonEmptyString(node?.name)
    const type = nonEmptyString(node?.type)?.toUpperCase()

    const config = getNodeTypeConfig(type)

    return {
        id,

        label: name || id,

        category: config.label,

        nodeType: type || 'UNKNOWN',

        icon: config.icon,

        resolved: Boolean(node),

        nameAvailable: Boolean(name),
    }
}

// --------------------------------------------------
// Evidence normalization
// --------------------------------------------------

function evidenceToText(evidence) {
    if (typeof evidence === 'string') {
        return evidence.trim()
    }

    if (!isRecord(evidence)) {
        return ''
    }

    const file = nonEmptyString(evidence.file)

    const line =
        evidence.line !== null &&
            evidence.line !== undefined
            ? String(evidence.line)
            : null

    const location = file
        ? `${file}${line !== null ? `:${line}` : ''}`
        : line !== null
            ? `Line ${line}`
            : null

    const content = [
        nonEmptyString(evidence.description),
        nonEmptyString(evidence.summary),
        nonEmptyString(evidence.snippet),
    ].filter(Boolean)

    return [
        location,
        ...new Set(content),
    ].filter(Boolean).join('\n')
}

function collectNodeEvidence(mapping, nodeId) {
    return asArray(mapping?.nodes)
        .filter(
            node =>
                isRecord(node) &&
                node.source_id === nodeId
        )
        .flatMap(node => asArray(node.evidence))
        .filter(
            evidence =>
                typeof evidence === 'string' ||
                isRecord(evidence)
        )
}

// --------------------------------------------------
// Relationship normalization
// --------------------------------------------------

function normalizeRelationship(
    relationship,
    sourceKind
) {
    if (!isRecord(relationship)) {
        return null
    }

    const source = nonEmptyString(
        sourceKind === 'graph'
            ? relationship.source
            : relationship.source_node
    )

    const target = nonEmptyString(
        sourceKind === 'graph'
            ? relationship.target
            : relationship.target_node
    )

    const type = nonEmptyString(
        sourceKind === 'graph'
            ? relationship.type
            : relationship.relationship_type
    )

    if (!source || !target) {
        return null
    }

    return {
        source,
        target,
        type,
        sourceKind,
    }
}

// --------------------------------------------------
// Resolve relationships within the selected path
// --------------------------------------------------

function collectPathRelationships(
    pathIds,
    graph,
    mapping
) {
    const allowedIds = new Set(pathIds)

    const graphAvailable = isValidSecurityGraph(graph)

    // Use the original graph when available.
    // Evidence mapping is only a fallback for older reports.

    const sourceKind = graphAvailable
        ? 'graph'
        : 'evidence_mapping'

    const relationships = graphAvailable
        ? graph.relationships
        : asArray(mapping?.relationships)

    const seen = new Set()
    const result = []

    for (const raw of relationships) {
        const relationship = normalizeRelationship(
            raw,
            sourceKind
        )

        if (!relationship) continue

        if (
            !allowedIds.has(relationship.source) ||
            !allowedIds.has(relationship.target)
        ) {
            continue
        }

        const key = JSON.stringify([
            relationship.source,
            relationship.target,
            relationship.type,
        ])

        if (seen.has(key)) continue

        seen.add(key)
        result.push(relationship)
    }

    return result
}

// --------------------------------------------------
// Build React Flow edges
// --------------------------------------------------

function buildEdges(
    findingId,
    relationships
) {
    return relationships.map(
        (relationship, index) => ({
            id: `${findingId}-edge-${index}`,

            source: relationship.source,

            target: relationship.target,

            label: relationship.type || 'Relationship',

            type: 'smoothstep',

            animated: false,

            style: {
                stroke: '#64748b',
                strokeWidth: 2,
            },

            labelStyle: {
                fill: '#cbd5e1',
                fontSize: 10,
            },

            labelBgStyle: {
                fill: '#111b2b',
            },

            markerEnd: {
                type: 'arrowclosed',
                color: '#64748b',
            },

            data: {
                relationshipType: relationship.type,

                sourceKind: relationship.sourceKind,
            },
        })
    )
}

// --------------------------------------------------
// Build ordered attack path sequence
// --------------------------------------------------

function buildSteps(
    pathIds,
    nodeIndex,
    relationships
) {
    return pathIds.map((id, index) => {
        const identity = resolveNodeIdentity(
            id,
            nodeIndex
        )

        const previousId =
            index > 0
                ? pathIds[index - 1]
                : null

        const incomingRelationships =
            previousId === null
                ? []
                : relationships.filter(
                    relationship =>
                        relationship.source === previousId &&
                        relationship.target === id
                )

        const relationshipTypes = [
            ...new Set(
                incomingRelationships
                    .map(relationship => relationship.type)
                    .filter(Boolean)
            ),
        ]

        return {
            ...identity,

            position: index + 1,

            previousId,

            relationshipTypes,

            connectionAvailable:
                previousId === null
                    ? null
                    : incomingRelationships.length > 0,
        }
    })
}

// --------------------------------------------------
// Build attack paths
// --------------------------------------------------

export function buildAttackPaths(
    findings,
    graph = null
) {
    const nodeIndex = buildNodeIndex(graph)

    const graphAvailable = isValidSecurityGraph(graph)

    const paths = []

    for (const finding of asArray(findings)) {
        if (!isRecord(finding)) continue

        const findingId = nonEmptyString(
            finding.finding_id
        )

        if (!findingId) continue

        const pathIds = asArray(finding.attack_path)

        if (
            pathIds.length === 0 ||
            pathIds.some(id => !nonEmptyString(id))
        ) {
            continue
        }

        const mappedFinding = mapFinding(finding)

        const uniqueIds = [...new Set(pathIds)]

        const mapping = isRecord(
            finding.evidence_mapping
        )
            ? finding.evidence_mapping
            : {}

        const relationships = collectPathRelationships(
            uniqueIds,
            graph,
            mapping
        )

        const nodes = uniqueIds.map((id, index) => {
            const identity = resolveNodeIdentity(
                id,
                nodeIndex
            )

            const evidence = collectNodeEvidence(
                mapping,
                id
            )

            const description = evidence
                .map(evidenceToText)
                .filter(Boolean)
                .join('\n\n')

            return {
                id,

                type: 'agentxray',

                position: {
                    x: index * 380,
                    y: 100,
                },

                data: {
                    ...identity,

                    // The backend does not provide independent
                    // severity assessments for graph nodes.

                    severity: 'Unknown',

                    findingSeverity: mappedFinding.severity,

                    findingId,

                    evidence,

                    evidenceCount: evidence.length,

                    description:
                        description ||
                        'No mapped source evidence available.',
                },
            }
        })

        const steps = buildSteps(
            pathIds,
            nodeIndex,
            relationships
        )

        const unresolvedNodeIds = nodes
            .filter(node => !node.data.resolved)
            .map(node => node.id)

        const unnamedNodeIds = nodes
            .filter(node => !node.data.nameAvailable)
            .map(node => node.id)

        const missingConnections = steps.filter(
            step => step.connectionAvailable === false
        )

        paths.push({
            id: findingId,

            title:
                formatLabel(finding.type) ||
                'Security finding',

            severity: mappedFinding.severity,

            riskScore: mappedFinding.riskScore,

            isRiskAssessed: mappedFinding.isRiskAssessed,

            summary:
                nonEmptyString(finding.reason) ||
                'No finding description available.',

            entryPoint: steps[0].label,

            entryPointId: steps[0].id,

            entryPointType: steps[0].nodeType,

            findingCount: 1,

            relatedFindings: [findingId],

            nodes,

            edges: buildEdges(
                findingId,
                relationships
            ),

            steps,

            graphAvailable,

            relationshipSource: graphAvailable
                ? 'graph'
                : 'evidence_mapping',

            unresolvedNodeIds,

            unnamedNodeIds,

            missingConnections,

            impact:
                'This path represents a potential security ' +
                'finding based on analysis evidence. ' +
                'Graph relationships do not establish ' +
                'successful exploitation.',
        })
    }

    return paths
}