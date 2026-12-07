// --------------------------------------------------
// Analysis job configuration
// --------------------------------------------------

export const POLL_INTERVAL_MS = 1400
export const INITIAL_RETRY_DELAY_MS = 2000
export const MAX_RETRY_DELAY_MS = 30000

export const ACTIVE_JOB_STORAGE_KEY = 'agentxray.activeJobId'

// --------------------------------------------------
// Job status normalization
// --------------------------------------------------

export function normalizeJobStatus(status) {
    if (typeof status !== 'string') {
        return 'unknown'
    }

    const value = status.trim().toLowerCase()

    if (['pending', 'queued'].includes(value)) {
        return 'queued'
    }

    if (
        ['running', 'processing', 'in_progress', 'in-progress'].includes(value)
    ) {
        return 'running'
    }

    if (
        ['complete', 'completed', 'succeeded', 'success', 'done'].includes(value)
    ) {
        return 'completed'
    }

    if (['failed', 'failure'].includes(value)) {
        return 'failed'
    }

    return 'unknown'
}

export function isTerminalStatus(status) {
    const normalized = normalizeJobStatus(status)

    return normalized === 'completed' || normalized === 'failed'
}

// --------------------------------------------------
// Error message extraction
// --------------------------------------------------

export function getErrorMessage(error) {
    const candidates = [
        error?.response?.data?.detail,
        error?.response?.data?.message,
        error?.message,
    ]

    for (const candidate of candidates) {
        if (
            typeof candidate === 'string' &&
            candidate.trim()
        ) {
            return candidate.trim()
        }
    }

    return 'Something went wrong. Please try again.'
}

// --------------------------------------------------
// Retry-After handling
// --------------------------------------------------

export function parseRetryAfter(value, now = Date.now()) {
    if (typeof value === 'number') {
        if (!Number.isFinite(value) || value < 0) {
            return null
        }

        const milliseconds = value * 1000

        return Number.isSafeInteger(milliseconds)
            ? milliseconds
            : null
    }

    if (typeof value !== 'string') {
        return null
    }

    const text = value.trim()

    if (!text) {
        return null
    }

    // Retry-After expressed in seconds.
    if (/^\d+(?:\.\d+)?$/.test(text)) {
        const milliseconds = Math.ceil(Number(text) * 1000)

        return Number.isSafeInteger(milliseconds)
            ? milliseconds
            : null
    }

    // Reject malformed numeric values before parsing dates.
    if (/^[+-]?[\d.]+$/.test(text)) {
        return null
    }

    // Retry-After expressed as an HTTP date.
    const timestamp = Date.parse(text)

    if (!Number.isFinite(timestamp) || !Number.isFinite(now)) {
        return null
    }

    return Math.max(0, timestamp - now)
}

function readRetryAfter(error) {
    const headers = error?.response?.headers

    if (!headers) {
        return null
    }

    const value = typeof headers.get === 'function'
        ? headers.get('retry-after')
        : headers['retry-after'] ?? headers['Retry-After']

    return parseRetryAfter(value)
}

// --------------------------------------------------
// Polling error classification
// --------------------------------------------------

export function classifyPollingError(error) {
    const status = error?.response?.status
    const code = error?.code

    if (
        code === 'ERR_CANCELED' ||
        error?.name === 'CanceledError' ||
        error?.name === 'AbortError'
    ) {
        return {
            kind: 'cancelled',
            retryable: false,
            retryAfterMs: null,
            message: 'Status check was cancelled.',
        }
    }

    if (status === 404) {
        return {
            kind: 'not_found',
            retryable: false,
            retryAfterMs: null,
            message:
                'The analysis job could not be found on the server. Its current status cannot be verified.',
        }
    }

    if (status === 401 || status === 403) {
        return {
            kind: 'access_denied',
            retryable: false,
            retryAfterMs: null,
            message:
                'Access to the analysis job was denied. Check your connection or permissions.',
        }
    }

    if (status === 429) {
        return {
            kind: 'rate_limited',
            retryable: true,
            retryAfterMs: readRetryAfter(error),
            message:
                'The server is limiting status requests. Monitoring will resume automatically.',
        }
    }

    if (status === 408) {
        return {
            kind: 'timeout',
            retryable: true,
            retryAfterMs: readRetryAfter(error),
            message:
                'The status request timed out. Monitoring will retry automatically.',
        }
    }

    if (
        Number.isInteger(status) &&
        status >= 500 &&
        status <= 599
    ) {
        return {
            kind: 'server_error',
            retryable: true,
            retryAfterMs: readRetryAfter(error),
            message:
                'The server is temporarily unavailable. Monitoring will retry automatically.',
        }
    }

    if (
        !error?.response &&
        ['ECONNABORTED', 'ETIMEDOUT'].includes(code)
    ) {
        return {
            kind: 'timeout',
            retryable: true,
            retryAfterMs: null,
            message:
                'The status request timed out. Monitoring will retry automatically.',
        }
    }

    if (
        !error?.response &&
        (code === 'ERR_NETWORK' || Boolean(error?.request))
    ) {
        return {
            kind: 'network',
            retryable: true,
            retryAfterMs: null,
            message:
                'Connection to the AgentXRay API was interrupted. Monitoring will retry automatically.',
        }
    }

    return {
        kind: 'unexpected',
        retryable: false,
        retryAfterMs: null,
        message:
            'The analysis status could not be retrieved. Retry monitoring manually.',
    }
}

// --------------------------------------------------
// Exponential backoff
// --------------------------------------------------

export function getRetryDelay(
    consecutiveFailures = 1,
    retryAfterMs = null
) {
    const failures =
        Number.isSafeInteger(consecutiveFailures) &&
            consecutiveFailures > 0
            ? consecutiveFailures
            : 1

    const exponent = Math.min(failures - 1, 10)

    const backoff = Math.min(
        INITIAL_RETRY_DELAY_MS * (2 ** exponent),
        MAX_RETRY_DELAY_MS
    )

    const serverDelay =
        Number.isSafeInteger(retryAfterMs) &&
            retryAfterMs >= 0
            ? retryAfterMs
            : 0

    // Respect a longer server-provided Retry-After delay.
    return Math.max(backoff, serverDelay)
}

// --------------------------------------------------
// Analysis submission errors
// --------------------------------------------------

export function getSubmissionError(error) {
    const status = error?.response?.status
    const code = error?.code

    if (
        !error?.response &&
        (
            ['ECONNABORTED', 'ETIMEDOUT', 'ERR_NETWORK', 'ERR_CANCELED']
                .includes(code) ||
            Boolean(error?.request)
        )
    ) {
        return (
            'The submission result could not be verified. ' +
            'The server may have accepted the analysis request. ' +
            'Check existing analyses before submitting again. ' +
            'No automatic resubmission was performed.'
        )
    }

    if (status === 408) {
        return (
            'The submission request timed out. ' +
            'The server may have accepted the request. ' +
            'Check existing analyses before submitting again.'
        )
    }

    if (status === 429) {
        return (
            'Too many analysis requests. ' +
            'Please wait before submitting another analysis.'
        )
    }

    if (status === 503) {
        return (
            'The analysis service is currently unavailable or busy. ' +
            'The submission result could not be verified. ' +
            'Check existing analyses before trying again.'
        )
    }

    if (
        Number.isInteger(status) &&
        status >= 500 &&
        status <= 599
    ) {
        return (
            'The server encountered an error during submission. ' +
            'The analysis request may have been accepted. ' +
            'Check existing analyses before trying again.'
        )
    }

    if (status === 401 || status === 403) {
        return 'The analysis request was denied. Check your permissions.'
    }

    if (status === 422) {
        return (
            'The submitted analysis input was rejected. ' +
            'Check the source code and input requirements.'
        )
    }

    return getErrorMessage(error)
}

// --------------------------------------------------
// Report ID validation
// --------------------------------------------------

export function isValidReportId(value) {
    if (typeof value === 'number') {
        return Number.isSafeInteger(value) && value > 0
    }

    if (typeof value === 'string') {
        const normalized = value.trim()

        if (!/^[1-9]\d*$/.test(normalized)) {
            return false
        }

        return Number.isSafeInteger(Number(normalized))
    }

    return false
}

// --------------------------------------------------
// Job ID validation
// --------------------------------------------------

export function isValidJobId(value) {
    if (typeof value !== 'string') {
        return false
    }

    return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
        .test(value)
}

// --------------------------------------------------
// Session storage helpers
// --------------------------------------------------

function resolveStorage(storage) {
    if (storage !== undefined) {
        return storage
    }

    return globalThis.sessionStorage
}

export function saveActiveJobId(jobId, storage) {
    if (!isValidJobId(jobId)) {
        return false
    }

    try {
        const target = resolveStorage(storage)

        if (!target) {
            return false
        }

        target.setItem(ACTIVE_JOB_STORAGE_KEY, jobId)

        return true
    } catch {
        // Storage restrictions must not interrupt analysis.
        return false
    }
}

export function loadActiveJobId(storage) {
    try {
        const target = resolveStorage(storage)

        if (!target) {
            return null
        }

        const jobId = target.getItem(ACTIVE_JOB_STORAGE_KEY)

        if (!isValidJobId(jobId)) {
            return null
        }

        return jobId
    } catch {
        return null
    }
}

export function clearActiveJobId(storage) {
    try {
        const target = resolveStorage(storage)

        if (!target) {
            return false
        }

        target.removeItem(ACTIVE_JOB_STORAGE_KEY)

        return true
    } catch {
        return false
    }
}