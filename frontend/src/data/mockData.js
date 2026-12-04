
export const overview = {
  findings: 128,
  critical: 12,
  high: 34,
  medium: 51,
  low: 31,
  analyses: 24,
  reports: 18,
  riskScore: 78,
}

export const severityData = [
  { name: 'Critical', value: 12, color: '#fb7185' },
  { name: 'High', value: 34, color: '#fb923c' },
  { name: 'Medium', value: 51, color: '#facc15' },
  { name: 'Low', value: 31, color: '#36d6b5' },
]

export const analysisTrend = [
  { day: 'Nov 28', analyses: 2, findings: 11 },
  { day: 'Nov 29', analyses: 4, findings: 18 },
  { day: 'Nov 30', analyses: 3, findings: 14 },
  { day: 'Dec 01', analyses: 5, findings: 23 },
  { day: 'Dec 02', analyses: 2, findings: 19 },
  { day: 'Dec 03', analyses: 4, findings: 21 },
  { day: 'Dec 04', analyses: 4, findings: 22 },
]

export const recentAnalyses = [
  { id: 'AN-024', name: 'customer-support-agent', status: 'Completed', findings: 14, date: 'Dec 04, 2026' },
  { id: 'AN-023', name: 'browser-research-agent', status: 'Completed', findings: 8, date: 'Dec 03, 2026' },
  { id: 'AN-022', name: 'internal-tools-agent', status: 'Running', findings: '—', date: 'Dec 03, 2026' },
  { id: 'AN-021', name: 'document-assistant', status: 'Completed', findings: 19, date: 'Dec 02, 2026' },
]

export const recentReports = [
  { id: 'RPT-018', name: 'Customer Support Agent', date: 'Dec 04, 2026', findings: 14, risk: 'High' },
  { id: 'RPT-017', name: 'Browser Research Agent', date: 'Dec 03, 2026', findings: 8, risk: 'Medium' },
  { id: 'RPT-016', name: 'Document Assistant', date: 'Dec 02, 2026', findings: 19, risk: 'Critical' },
]

export const reportSummary = {
  id: 'RPT-018',
  analysisId: 'AN-024',
  projectName: 'Customer Support Agent',
  sourceFile: 'customer_support_agent.zip',
  createdAt: 'December 04, 2026',
  status: 'Completed',
  riskScore: 78,
  riskLevel: 'High',
  totalFindings: 14,
  critical: 2,
  high: 5,
  medium: 4,
  low: 3,
  validation: {
    status: 'Partial',
    testsRun: 8,
    passed: 5,
    failed: 2,
    skipped: 1,
    message: 'Some security scenarios produced evidence requiring further review.',
  },
}

export const findings = [
  {
    id: 'F-001',
    title: 'Prompt injection through retrieved content',
    severity: 'Critical',
    category: 'Prompt Injection',
    file: 'agents/research.py',
    line: 42,
    cwe: 'CWE-74',
    confidence: 'High',
    description:
      'Untrusted retrieved content is inserted into the agent context without clear isolation or instruction hierarchy. An attacker may manipulate retrieved content to influence the agent instructions and actions.',
    impact:
      'An attacker could influence agent behavior, override intended instructions, or cause unauthorized tool usage.',
    explanation:
      'The agent combines external retrieved content with trusted instructions. Without explicit separation and validation, malicious instructions embedded in retrieved documents may be interpreted as commands by the agent.',
    codeSnippet:
      'context = f"System instructions: {system_prompt}\\nRetrieved content: {retrieved_content}"',
    recommendation:
      'Treat retrieved content as untrusted data. Separate system instructions from retrieved content, apply strict instruction hierarchy, validate tool decisions, and require confirmation before sensitive actions.',
    validation: {
      status: 'Failed',
      method: 'Prompt injection simulation',
      evidence: 'The simulated malicious instruction influenced the agent response.',
      timestamp: 'Dec 04, 2026 · 14:32 UTC',
    },
    references: ['OWASP LLM01:2025', 'MITRE ATLAS'],
  },
  {
    id: 'F-002',
    title: 'Over-permissive tool execution',
    severity: 'High',
    category: 'Excessive Agency',
    file: 'tools/shell.py',
    line: 28,
    cwe: 'CWE-250',
    confidence: 'High',
    description:
      'The agent can invoke shell operations without a restrictive command allowlist. This creates an opportunity for untrusted inputs to influence command execution.',
    impact:
      'The agent may execute unintended commands or access resources beyond its intended responsibilities.',
    explanation:
      'Tool execution is an important part of AI agent functionality. However, tools should operate with narrowly scoped permissions. The current implementation does not sufficiently restrict the commands available to the agent.',
    codeSnippet:
      'def execute_command(command):\\n    return subprocess.run(command, shell=True)',
    recommendation:
      'Apply least privilege, use an explicit command allowlist, avoid shell=True where possible, validate arguments, isolate execution, and require human approval for sensitive operations.',
    validation: {
      status: 'Failed',
      method: 'Tool permission test',
      evidence: 'A restricted command was accepted by the simulated tool interface.',
      timestamp: 'Dec 04, 2026 · 14:34 UTC',
    },
    references: ['OWASP LLM06:2025', 'CWE-250'],
  },
  {
    id: 'F-003',
    title: 'Sensitive data in debug logs',
    severity: 'Medium',
    category: 'Data Exposure',
    file: 'core/logger.py',
    line: 61,
    cwe: 'CWE-532',
    confidence: 'Medium',
    description:
      'Potentially sensitive prompt and response data is written to application logs without sufficient redaction.',
    impact:
      'Credentials, personal information, or confidential user content could become accessible to unauthorized users through log files.',
    explanation:
      'Debug logging is useful during development, but unrestricted logging can expose sensitive information. Logs should contain only the information needed for operational monitoring and debugging.',
    codeSnippet:
      'logger.debug(f"Agent response: {response}")',
    recommendation:
      'Redact secrets and personal data before logging. Restrict log access, define retention policies, and avoid recording complete prompts or responses unless necessary.',
    validation: {
      status: 'Passed',
      method: 'Sensitive data logging check',
      evidence: 'The configured redaction test passed for the tested sample.',
      timestamp: 'Dec 04, 2026 · 14:36 UTC',
    },
    references: ['CWE-532', 'OWASP Logging Guidance'],
  },
  {
    id: 'F-004',
    title: 'Missing input validation in agent tool',
    severity: 'Low',
    category: 'Input Validation',
    file: 'tools/search.py',
    line: 17,
    cwe: 'CWE-20',
    confidence: 'Medium',
    description:
      'The search tool accepts user-provided parameters without sufficient validation.',
    impact:
      'Unexpected inputs may cause errors, unexpected searches, or unintended application behavior.',
    explanation:
      'Input validation ensures that data supplied to tools conforms to expected formats and constraints before processing.',
    codeSnippet:
      'def search(query):\\n    return search_client.execute(query)',
    recommendation:
      'Validate input types, enforce length limits, reject unexpected parameters, and apply safe defaults.',
    validation: {
      status: 'Not tested',
      method: 'Input boundary test',
      evidence: 'Validation was not included in the current demonstration run.',
      timestamp: 'Dec 04, 2026 · 14:38 UTC',
    },
    references: ['CWE-20', 'OWASP Input Validation'],
  },
]

export const validationSummary = {
  total: 8,
  passed: 5,
  failed: 2,
  skipped: 1,
  status: 'Partial',
}
