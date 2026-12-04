// src/data/attackPathData.js

const makeEdge = (id, source, target, label, color = '#64748b') => ({
    id,
    source,
    target,
    label,
    animated: true,
    style: { stroke: color, strokeWidth: 2 },
    labelStyle: { fill: '#94a3b8', fontSize: 11 },
    labelBgStyle: { fill: '#111827', fillOpacity: 0.9 },
    markerEnd: {
        type: 'arrowclosed',
        color,
    },
})

export const attackPaths = [
    {
        id: 'AP-001',
        title: 'Prompt injection to unauthorized tool execution',
        severity: 'Critical',
        riskScore: 92,
        findingCount: 2,
        summary:
            'An attacker supplies malicious instructions that influence the agent and lead to an unauthorized tool action.',
        entryPoint: 'External user input',
        impact:
            'Potential unauthorized command execution and exposure of sensitive files.',
        relatedFindings: ['F-001', 'F-002'],
        steps: [
            'An attacker submits a crafted request.',
            'The AI agent processes the untrusted input.',
            'Malicious instructions influence the agent response.',
            'The tool router receives an unsafe action request.',
            'The shell tool may execute an unauthorized command.',
            'Sensitive data may become accessible.',
        ],
        nodes: [
            {
                id: 'attacker',
                type: 'agentxray',
                position: { x: 0, y: 180 },
                data: {
                    label: 'External User',
                    category: 'Entry point',
                    severity: 'Low',
                    icon: 'user',
                    description:
                        'An external user submits a request to the AI application.',
                },
            },
            {
                id: 'input',
                type: 'agentxray',
                position: { x: 240, y: 180 },
                data: {
                    label: 'User Input',
                    category: 'Input',
                    severity: 'Medium',
                    icon: 'globe',
                    description:
                        'The application accepts user-controlled text for processing.',
                },
            },
            {
                id: 'agent',
                type: 'agentxray',
                position: { x: 480, y: 180 },
                data: {
                    label: 'AI Agent',
                    category: 'Agent',
                    severity: 'Medium',
                    icon: 'bot',
                    description:
                        'The agent interprets the request and decides what actions to take.',
                },
            },
            {
                id: 'injection',
                type: 'agentxray',
                position: { x: 720, y: 180 },
                data: {
                    label: 'Prompt Injection',
                    category: 'Vulnerability',
                    severity: 'Critical',
                    icon: 'alert',
                    description:
                        'Untrusted instructions may override or influence the agent’s intended behavior.',
                    findingId: 'F-001',
                },
            },
            {
                id: 'router',
                type: 'agentxray',
                position: { x: 960, y: 180 },
                data: {
                    label: 'Tool Router',
                    category: 'Tool access',
                    severity: 'High',
                    icon: 'workflow',
                    description:
                        'The agent routes a requested action to an available tool without sufficient authorization checks.',
                    findingId: 'F-002',
                },
            },
            {
                id: 'shell',
                type: 'agentxray',
                position: { x: 1200, y: 180 },
                data: {
                    label: 'Shell Tool',
                    category: 'Execution',
                    severity: 'High',
                    icon: 'terminal',
                    description:
                        'A shell integration could execute commands with the permissions available to the agent.',
                    findingId: 'F-002',
                },
            },
            {
                id: 'data',
                type: 'agentxray',
                position: { x: 1440, y: 180 },
                data: {
                    label: 'Sensitive Files',
                    category: 'Potential impact',
                    severity: 'Critical',
                    icon: 'database',
                    description:
                        'Files accessible to the execution environment could be exposed or modified.',
                },
            },
        ],
        edges: [
            makeEdge('e1', 'attacker', 'input', 'submits request'),
            makeEdge('e2', 'input', 'agent', 'passes input'),
            makeEdge('e3', 'agent', 'injection', 'processes instructions', '#f59e0b'),
            makeEdge('e4', 'injection', 'router', 'influences tool call', '#ef4444'),
            makeEdge('e5', 'router', 'shell', 'routes action', '#ef4444'),
            makeEdge('e6', 'shell', 'data', 'potential access', '#ef4444'),
        ],
    },
    {
        id: 'AP-002',
        title: 'Sensitive information exposure through debug logs',
        severity: 'Medium',
        riskScore: 58,
        findingCount: 1,
        summary:
            'Sensitive information included in agent activity may be written to application logs.',
        entryPoint: 'Agent response',
        impact:
            'Sensitive information could be exposed to people or systems with access to the logs.',
        relatedFindings: ['F-003'],
        steps: [
            'The agent processes a request containing sensitive information.',
            'The application generates diagnostic or debug output.',
            'Sensitive values are included in the log entry.',
            'A user or system with log access may view the information.',
        ],
        nodes: [
            {
                id: 'request',
                type: 'agentxray',
                position: { x: 0, y: 180 },
                data: {
                    label: 'Agent Request',
                    category: 'Input',
                    severity: 'Low',
                    icon: 'globe',
                    description:
                        'A request is processed by the AI agent.',
                },
            },
            {
                id: 'agent-logs',
                type: 'agentxray',
                position: { x: 270, y: 180 },
                data: {
                    label: 'AI Agent',
                    category: 'Agent',
                    severity: 'Medium',
                    icon: 'bot',
                    description:
                        'The agent handles data that may contain sensitive values.',
                },
            },
            {
                id: 'debug',
                type: 'agentxray',
                position: { x: 540, y: 180 },
                data: {
                    label: 'Debug Logger',
                    category: 'Logging',
                    severity: 'Medium',
                    icon: 'workflow',
                    description:
                        'Diagnostic output may record sensitive values without adequate redaction.',
                    findingId: 'F-003',
                },
            },
            {
                id: 'log-store',
                type: 'agentxray',
                position: { x: 810, y: 180 },
                data: {
                    label: 'Log Storage',
                    category: 'Data storage',
                    severity: 'Medium',
                    icon: 'database',
                    description:
                        'Log entries are retained in a storage system accessible to authorized operators.',
                    findingId: 'F-003',
                },
            },
        ],
        edges: [
            makeEdge('l1', 'request', 'agent-logs', 'processes request'),
            makeEdge('l2', 'agent-logs', 'debug', 'writes debug output', '#f59e0b'),
            makeEdge('l3', 'debug', 'log-store', 'stores log entry', '#f59e0b'),
        ],
    },
]