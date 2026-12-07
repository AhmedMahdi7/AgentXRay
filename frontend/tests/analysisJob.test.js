import test from 'node:test'
import assert from 'node:assert/strict'

import {
    POLL_INTERVAL_MS,
    INITIAL_RETRY_DELAY_MS,
    MAX_RETRY_DELAY_MS,
    ACTIVE_JOB_STORAGE_KEY,
    normalizeJobStatus,
    isTerminalStatus,
    getErrorMessage,
    parseRetryAfter,
    classifyPollingError,
    getRetryDelay,
    getSubmissionError,
    isValidReportId,
    isValidJobId,
    saveActiveJobId,
    loadActiveJobId,
    clearActiveJobId,
} from '../src/services/analysisJob.js'

// --------------------------------------------------
// Test helpers
// --------------------------------------------------

const VALID_JOB_ID = '80760aed-12eb-4fb6-8d2f-446d7fc46bed'

function createHttpError(status, headers = {}, data = {}) {
    return {
        response: {
            status,
            headers,
            data,
        },
    }
}

function createStorage() {
    const values = new Map()

    return {
        getItem(key) {
            return values.get(key) ?? null
        },

        setItem(key, value) {
            values.set(key, String(value))
        },

        removeItem(key) {
            values.delete(key)
        },

        values,
    }
}

// --------------------------------------------------
// Polling configuration
// --------------------------------------------------

test('Polling configuration uses expected intervals', () => {
    assert.equal(POLL_INTERVAL_MS, 1400)
    assert.equal(INITIAL_RETRY_DELAY_MS, 2000)
    assert.equal(MAX_RETRY_DELAY_MS, 30000)
})

// --------------------------------------------------
// Job status normalization
// --------------------------------------------------

const statusCases = [
    ['PENDING', 'queued'],
    ['queued', 'queued'],
    ['RUNNING', 'running'],
    ['processing', 'running'],
    ['in_progress', 'running'],
    ['in-progress', 'running'],
    ['COMPLETED', 'completed'],
    ['complete', 'completed'],
    ['succeeded', 'completed'],
    ['success', 'completed'],
    ['done', 'completed'],
    ['FAILED', 'failed'],
    ['failure', 'failed'],
    ['  RUNNING  ', 'running'],
]

for (const [input, expected] of statusCases) {
    test(`Job status normalization: ${input}`, () => {
        assert.equal(normalizeJobStatus(input), expected)
    })
}

test('Unknown job statuses are not classified as queued', () => {
    for (const value of [
        'UNRECOGNIZED',
        'CANCELLED',
        '',
        '   ',
        null,
        undefined,
        123,
        true,
        {},
        [],
    ]) {
        assert.equal(normalizeJobStatus(value), 'unknown')
    }
})

test('Completed and failed are terminal statuses', () => {
    for (const status of [
        'COMPLETED',
        'completed',
        'FAILED',
        'failed',
        'success',
        'failure',
    ]) {
        assert.equal(isTerminalStatus(status), true)
    }
})

test('Pending, running and unknown are not terminal', () => {
    for (const status of [
        'PENDING',
        'queued',
        'RUNNING',
        'unknown',
        null,
        undefined,
    ]) {
        assert.equal(isTerminalStatus(status), false)
    }
})

// --------------------------------------------------
// Error message extraction
// --------------------------------------------------

test('Backend detail message takes precedence', () => {
    const error = {
        response: {
            data: {
                detail: 'Backend detail',
                message: 'Backend message',
            },
        },
        message: 'Generic error',
    }

    assert.equal(getErrorMessage(error), 'Backend detail')
})

test('Structured validation errors are not rendered as strings', () => {
    const error = {
        response: {
            data: {
                detail: [
                    { msg: 'Invalid input' },
                ],
                message: 'Validation rejected',
            },
        },
    }

    assert.equal(
        getErrorMessage(error),
        'Validation rejected'
    )
})

test('Error extraction falls back to the error message', () => {
    assert.equal(
        getErrorMessage(new Error('Local validation error')),
        'Local validation error'
    )
})

test('Missing or invalid error messages use a safe fallback', () => {
    for (const error of [
        null,
        undefined,
        {},
        { message: {} },
        { message: '   ' },
    ]) {
        assert.equal(
            getErrorMessage(error),
            'Something went wrong. Please try again.'
        )
    }
})

// --------------------------------------------------
// Retry-After parsing
// --------------------------------------------------

test('Retry-After supports numeric seconds', () => {
    assert.equal(parseRetryAfter(5), 5000)
    assert.equal(parseRetryAfter(0), 0)
    assert.equal(parseRetryAfter(1.5), 1500)
})

test('Retry-After supports string seconds', () => {
    assert.equal(parseRetryAfter('5'), 5000)
    assert.equal(parseRetryAfter(' 10 '), 10000)
    assert.equal(parseRetryAfter('0'), 0)
    assert.equal(parseRetryAfter('2.5'), 2500)
})

test('Retry-After supports future HTTP dates', () => {
    const now = Date.parse('2026-12-07T12:00:00Z')

    const retryDate = new Date(
        now + 15000
    ).toUTCString()

    assert.equal(
        parseRetryAfter(retryDate, now),
        15000
    )
})

test('Expired Retry-After dates return zero', () => {
    const now = Date.parse('2026-12-07T12:00:00Z')

    const retryDate = new Date(
        now - 10000
    ).toUTCString()

    assert.equal(
        parseRetryAfter(retryDate, now),
        0
    )
})

test('Invalid Retry-After values are rejected', () => {
    for (const value of [
        null,
        undefined,
        '',
        '   ',
        -1,
        '-5',
        '+5',
        '1.2.3',
        'invalid',
        NaN,
        Infinity,
        -Infinity,
        true,
        {},
        [],
        Number.MAX_SAFE_INTEGER,
    ]) {
        assert.equal(
            parseRetryAfter(value),
            null
        )
    }
})

// --------------------------------------------------
// Polling error classification
// --------------------------------------------------

test('Network interruption is retryable', () => {
    const result = classifyPollingError({
        code: 'ERR_NETWORK',
        message: 'Network Error',
    })

    assert.equal(result.kind, 'network')
    assert.equal(result.retryable, true)
    assert.equal(result.retryAfterMs, null)
})

test('Request without response is retryable', () => {
    const result = classifyPollingError({
        request: {},
    })

    assert.equal(result.kind, 'network')
    assert.equal(result.retryable, true)
})

test('Axios request timeout is retryable', () => {
    for (const code of [
        'ECONNABORTED',
        'ETIMEDOUT',
    ]) {
        const result = classifyPollingError({ code })

        assert.equal(result.kind, 'timeout')
        assert.equal(result.retryable, true)
    }
})

test('HTTP 408 is retryable', () => {
    const result = classifyPollingError(
        createHttpError(408)
    )

    assert.equal(result.kind, 'timeout')
    assert.equal(result.retryable, true)
})

test('HTTP 429 respects Retry-After', () => {
    const result = classifyPollingError(
        createHttpError(429, {
            'retry-after': '10',
        })
    )

    assert.equal(result.kind, 'rate_limited')
    assert.equal(result.retryable, true)
    assert.equal(result.retryAfterMs, 10000)
})

test('Retry-After supports capitalized header names', () => {
    const result = classifyPollingError(
        createHttpError(429, {
            'Retry-After': '15',
        })
    )

    assert.equal(result.retryAfterMs, 15000)
})

test('Retry-After supports Axios-style header access', () => {
    const headers = {
        get(name) {
            return name === 'retry-after'
                ? '20'
                : null
        },
    }

    const result = classifyPollingError(
        createHttpError(429, headers)
    )

    assert.equal(result.retryAfterMs, 20000)
})

test('HTTP 429 without Retry-After uses default backoff', () => {
    const result = classifyPollingError(
        createHttpError(429)
    )

    assert.equal(result.retryable, true)
    assert.equal(result.retryAfterMs, null)

    assert.equal(
        getRetryDelay(1, result.retryAfterMs),
        2000
    )
})

test('HTTP server errors are retryable', () => {
    for (const status of [
        500,
        501,
        502,
        503,
        504,
        599,
    ]) {
        const result = classifyPollingError(
            createHttpError(status)
        )

        assert.equal(result.kind, 'server_error')
        assert.equal(result.retryable, true)
    }
})

test('HTTP 503 respects Retry-After', () => {
    const result = classifyPollingError(
        createHttpError(503, {
            'retry-after': '45',
        })
    )

    assert.equal(result.retryable, true)
    assert.equal(result.retryAfterMs, 45000)
})

test('HTTP 404 stops automatic polling', () => {
    const result = classifyPollingError(
        createHttpError(404)
    )

    assert.equal(result.kind, 'not_found')
    assert.equal(result.retryable, false)
    assert.match(result.message, /could not be found/i)
})

test('HTTP 401 and 403 stop automatic polling', () => {
    for (const status of [401, 403]) {
        const result = classifyPollingError(
            createHttpError(status)
        )

        assert.equal(result.kind, 'access_denied')
        assert.equal(result.retryable, false)
    }
})

test('Other client errors do not trigger automatic retries', () => {
    for (const status of [
        400,
        405,
        409,
        410,
        422,
    ]) {
        const result = classifyPollingError(
            createHttpError(status)
        )

        assert.equal(result.kind, 'unexpected')
        assert.equal(result.retryable, false)
    }
})

test('Cancelled requests are not automatically retried', () => {
    const errors = [
        { code: 'ERR_CANCELED' },
        { name: 'CanceledError' },
        { name: 'AbortError' },
    ]

    for (const error of errors) {
        const result = classifyPollingError(error)

        assert.equal(result.kind, 'cancelled')
        assert.equal(result.retryable, false)
    }
})

test('Unexpected local errors stop automatic polling', () => {
    const result = classifyPollingError(
        new Error('Unexpected local error')
    )

    assert.equal(result.kind, 'unexpected')
    assert.equal(result.retryable, false)
})

test('Polling errors do not produce a backend FAILED status', () => {
    const errors = [
        { code: 'ERR_NETWORK' },
        { code: 'ECONNABORTED' },
        createHttpError(404),
        createHttpError(403),
        createHttpError(429),
        createHttpError(503),
    ]

    for (const error of errors) {
        const result = classifyPollingError(error)

        assert.equal(
            Object.hasOwn(result, 'status'),
            false
        )

        assert.equal(
            Object.hasOwn(result, 'jobStatus'),
            false
        )
    }
})

// --------------------------------------------------
// Exponential backoff
// --------------------------------------------------

test('Backoff increases exponentially and stops at 30 seconds', () => {
    const actual = [
        1, 2, 3, 4, 5, 6, 7,
    ].map(count => getRetryDelay(count))

    assert.deepEqual(actual, [
        2000,
        4000,
        8000,
        16000,
        30000,
        30000,
        30000,
    ])
})

test('Invalid failure counts use the initial retry delay', () => {
    for (const count of [
        0,
        -1,
        1.5,
        NaN,
        Infinity,
        '3',
        null,
        undefined,
    ]) {
        assert.equal(
            getRetryDelay(count),
            INITIAL_RETRY_DELAY_MS
        )
    }
})

test('Large failure counts remain bounded', () => {
    assert.equal(
        getRetryDelay(Number.MAX_SAFE_INTEGER),
        MAX_RETRY_DELAY_MS
    )
})

test('Longer server Retry-After takes precedence', () => {
    assert.equal(
        getRetryDelay(1, 45000),
        45000
    )

    assert.equal(
        getRetryDelay(6, 60000),
        60000
    )
})

test('Shorter server Retry-After does not reduce backoff', () => {
    assert.equal(
        getRetryDelay(3, 1000),
        8000
    )
})

test('Invalid server delays are ignored', () => {
    for (const delay of [
        -1,
        NaN,
        Infinity,
        '5000',
        true,
        {},
        null,
        undefined,
    ]) {
        assert.equal(
            getRetryDelay(2, delay),
            4000
        )
    }
})

// --------------------------------------------------
// Submission error handling
// --------------------------------------------------

test('Network submission errors preserve uncertain acceptance', () => {
    const message = getSubmissionError({
        code: 'ERR_NETWORK',
    })

    assert.match(message, /may have accepted/i)
    assert.match(message, /no automatic resubmission/i)
})

test('Submission timeouts preserve uncertain acceptance', () => {
    for (const code of [
        'ECONNABORTED',
        'ETIMEDOUT',
    ]) {
        const message = getSubmissionError({ code })

        assert.match(message, /may have accepted/i)
        assert.match(message, /before submitting again/i)
    }
})

test('Cancelled submission does not assume rejection', () => {
    const message = getSubmissionError({
        code: 'ERR_CANCELED',
    })

    assert.match(message, /may have accepted/i)
})

test('HTTP 408 submission does not assume rejection', () => {
    const message = getSubmissionError(
        createHttpError(408)
    )

    assert.match(message, /may have accepted/i)
})

test('HTTP 429 submission asks the user to wait', () => {
    const message = getSubmissionError(
        createHttpError(429)
    )

    assert.match(message, /please wait/i)
})

test('HTTP 503 submission preserves uncertainty', () => {
    const message = getSubmissionError(
        createHttpError(503)
    )

    assert.match(message, /unavailable or busy/i)
    assert.match(message, /could not be verified/i)
})

test('Other server submission errors preserve uncertainty', () => {
    for (const status of [
        500,
        502,
        504,
    ]) {
        const message = getSubmissionError(
            createHttpError(status)
        )

        assert.match(message, /may have been accepted/i)
    }
})

test('Submission permission errors are clearly reported', () => {
    for (const status of [401, 403]) {
        const message = getSubmissionError(
            createHttpError(status)
        )

        assert.match(message, /denied/i)
    }
})

test('HTTP 422 identifies rejected input', () => {
    const message = getSubmissionError(
        createHttpError(422)
    )

    assert.match(message, /input was rejected/i)
})

test('Local source validation errors are preserved', () => {
    const message = getSubmissionError(
        new Error('Source code cannot be empty.')
    )

    assert.equal(
        message,
        'Source code cannot be empty.'
    )
})

// --------------------------------------------------
// Report ID validation
// --------------------------------------------------

test('Positive integer report IDs are accepted', () => {
    for (const value of [
        1,
        4,
        100,
        '1',
        '42',
        ' 42 ',
        Number.MAX_SAFE_INTEGER,
    ]) {
        assert.equal(isValidReportId(value), true)
    }
})

test('Invalid report IDs are rejected', () => {
    for (const value of [
        0,
        -1,
        1.5,
        NaN,
        Infinity,
        '',
        '0',
        '-1',
        '1.5',
        '01',
        '1e3',
        'latest',
        'undefined',
        'null',
        '1?report_id=2',
        null,
        undefined,
        true,
        {},
        [],
        Number.MAX_SAFE_INTEGER + 1,
        '9007199254740992',
    ]) {
        assert.equal(isValidReportId(value), false)
    }
})

// --------------------------------------------------
// Job ID validation
// --------------------------------------------------

test('Valid UUID job IDs are accepted', () => {
    assert.equal(
        isValidJobId(VALID_JOB_ID),
        true
    )

    assert.equal(
        isValidJobId(VALID_JOB_ID.toUpperCase()),
        true
    )
})

test('Invalid job IDs are rejected', () => {
    for (const value of [
        '',
        'invalid',
        '123',
        'latest',
        'job-123',
        ` ${VALID_JOB_ID} `,
        `${VALID_JOB_ID}/other`,
        null,
        undefined,
        123,
        true,
        {},
        [],
    ]) {
        assert.equal(isValidJobId(value), false)
    }
})

// --------------------------------------------------
// Session storage
// --------------------------------------------------

test('Active job ID is saved and recovered', () => {
    const storage = createStorage()

    assert.equal(
        saveActiveJobId(VALID_JOB_ID, storage),
        true
    )

    assert.equal(
        storage.getItem(ACTIVE_JOB_STORAGE_KEY),
        VALID_JOB_ID
    )

    assert.equal(
        loadActiveJobId(storage),
        VALID_JOB_ID
    )
})

test('Storage contains only the job ID', () => {
    const storage = createStorage()

    saveActiveJobId(VALID_JOB_ID, storage)

    assert.deepEqual(
        [...storage.values.entries()],
        [[ACTIVE_JOB_STORAGE_KEY, VALID_JOB_ID]]
    )
})

test('Missing stored job ID returns null', () => {
    const storage = createStorage()

    assert.equal(loadActiveJobId(storage), null)
})

test('Invalid job IDs are not saved', () => {
    const storage = createStorage()

    assert.equal(
        saveActiveJobId('invalid', storage),
        false
    )

    assert.equal(storage.values.size, 0)
})

test('Invalid stored job IDs are not recovered', () => {
    const storage = createStorage()

    storage.setItem(
        ACTIVE_JOB_STORAGE_KEY,
        'invalid'
    )

    assert.equal(loadActiveJobId(storage), null)
})

test('New valid job ID replaces the previous job ID', () => {
    const storage = createStorage()

    const secondJobId =
        '11111111-2222-4333-8444-555555555555'

    saveActiveJobId(VALID_JOB_ID, storage)
    saveActiveJobId(secondJobId, storage)

    assert.equal(
        loadActiveJobId(storage),
        secondJobId
    )

    assert.equal(storage.values.size, 1)
})

test('Clearing active job ID removes only its storage entry', () => {
    const storage = createStorage()

    storage.setItem('unrelated-setting', 'preserve')

    saveActiveJobId(VALID_JOB_ID, storage)

    assert.equal(clearActiveJobId(storage), true)
    assert.equal(loadActiveJobId(storage), null)

    assert.equal(
        storage.getItem('unrelated-setting'),
        'preserve'
    )
})

test('Clearing missing active job ID is safe', () => {
    const storage = createStorage()

    assert.equal(clearActiveJobId(storage), true)
    assert.equal(loadActiveJobId(storage), null)
})

test('Unavailable storage is handled safely', () => {
    assert.equal(
        saveActiveJobId(VALID_JOB_ID, null),
        false
    )

    assert.equal(loadActiveJobId(null), null)
    assert.equal(clearActiveJobId(null), false)
})

test('Storage access exceptions do not interrupt analysis', () => {
    const storage = {
        getItem() {
            throw new Error('Storage access denied')
        },

        setItem() {
            throw new Error('Storage access denied')
        },

        removeItem() {
            throw new Error('Storage access denied')
        },
    }

    assert.equal(
        saveActiveJobId(VALID_JOB_ID, storage),
        false
    )

    assert.equal(loadActiveJobId(storage), null)
    assert.equal(clearActiveJobId(storage), false)
})