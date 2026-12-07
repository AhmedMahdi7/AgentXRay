import test from 'node:test'
import assert from 'node:assert/strict'

import {
    SEVERITY_LEVELS,
    normalizeSeverity,
    severityClass,
    severityColor,
    severityNodeStyles,
} from '../src/lib/utils.js'

// --------------------------------------------------
// 1. Severity definitions
// --------------------------------------------------

test('severity levels contain all five supported categories', () => {
    assert.deepEqual(SEVERITY_LEVELS, [
        'Critical',
        'High',
        'Medium',
        'Low',
        'Unknown',
    ])
})

test('severity levels are immutable', () => {
    assert.equal(Object.isFrozen(SEVERITY_LEVELS), true)

    assert.throws(() => {
        SEVERITY_LEVELS.push('Invalid')
    }, TypeError)
})

// --------------------------------------------------
// 2. Severity normalization
// --------------------------------------------------

test('normalizes uppercase severity values', () => {
    assert.equal(normalizeSeverity('CRITICAL'), 'Critical')
    assert.equal(normalizeSeverity('HIGH'), 'High')
    assert.equal(normalizeSeverity('MEDIUM'), 'Medium')
    assert.equal(normalizeSeverity('LOW'), 'Low')
    assert.equal(normalizeSeverity('UNKNOWN'), 'Unknown')
})

test('normalizes lowercase severity values', () => {
    assert.equal(normalizeSeverity('critical'), 'Critical')
    assert.equal(normalizeSeverity('high'), 'High')
    assert.equal(normalizeSeverity('medium'), 'Medium')
    assert.equal(normalizeSeverity('low'), 'Low')
    assert.equal(normalizeSeverity('unknown'), 'Unknown')
})

test('preserves canonical severity values', () => {
    for (const severity of SEVERITY_LEVELS) {
        assert.equal(normalizeSeverity(severity), severity)
    }
})

test('normalizes mixed-case severity values', () => {
    assert.equal(normalizeSeverity('cRiTiCaL'), 'Critical')
    assert.equal(normalizeSeverity('hIgH'), 'High')
    assert.equal(normalizeSeverity('mEdIuM'), 'Medium')
    assert.equal(normalizeSeverity('lOw'), 'Low')
})

test('removes surrounding whitespace', () => {
    assert.equal(normalizeSeverity('  HIGH  '), 'High')
    assert.equal(normalizeSeverity('\tMedium\n'), 'Medium')
    assert.equal(normalizeSeverity(' Low '), 'Low')
})

test('missing severity becomes Unknown', () => {
    assert.equal(normalizeSeverity(null), 'Unknown')
    assert.equal(normalizeSeverity(undefined), 'Unknown')
    assert.equal(normalizeSeverity(), 'Unknown')
})

test('empty severity becomes Unknown', () => {
    assert.equal(normalizeSeverity(''), 'Unknown')
    assert.equal(normalizeSeverity('   '), 'Unknown')
    assert.equal(normalizeSeverity('\t\n'), 'Unknown')
})

test('unsupported severity becomes Unknown', () => {
    const unsupported = [
        'INVALID',
        'NONE',
        'SAFE',
        'INFO',
        'NOT_ASSESSED',
        'INSUFFICIENT_DATA',
        'N/A',
        'constructor',
        '__proto__',
        'toString',
    ]

    for (const value of unsupported) {
        assert.equal(normalizeSeverity(value), 'Unknown')
    }
})

test('non-string severity becomes Unknown', () => {
    const invalid = [
        0,
        25,
        50,
        75,
        100,
        NaN,
        Infinity,
        true,
        false,
        {},
        [],
        ['HIGH'],
        { severity: 'HIGH' },
    ]

    for (const value of invalid) {
        assert.equal(normalizeSeverity(value), 'Unknown')
    }
})

test('Unknown is never converted to Low', () => {
    assert.equal(normalizeSeverity(null), 'Unknown')
    assert.equal(normalizeSeverity('UNKNOWN'), 'Unknown')
    assert.notEqual(
        normalizeSeverity(null),
        normalizeSeverity('LOW')
    )
})

// --------------------------------------------------
// 3. Severity badge styles
// --------------------------------------------------

test('returns the expected badge styles', () => {
    const expected = {
        Critical:
            'border-rose-400/20 bg-rose-400/10 text-rose-300',

        High:
            'border-orange-400/20 bg-orange-400/10 text-orange-300',

        Medium:
            'border-yellow-300/20 bg-yellow-300/10 text-yellow-200',

        Low:
            'border-accent/20 bg-accent/10 text-accent',

        Unknown:
            'border-slate-400/20 bg-slate-400/10 text-slate-400',
    }

    for (const severity of SEVERITY_LEVELS) {
        assert.equal(
            severityClass(severity),
            expected[severity]
        )
    }
})

test('badge styles are case insensitive', () => {
    assert.equal(
        severityClass('HIGH'),
        severityClass('high')
    )

    assert.equal(
        severityClass(' Medium '),
        severityClass('MEDIUM')
    )
})

test('missing and invalid severity use Unknown badge styles', () => {
    const expected = severityClass('Unknown')

    for (const value of [
        null,
        undefined,
        '',
        'INVALID',
        100,
        {},
    ]) {
        assert.equal(severityClass(value), expected)
    }
})

test('Low and Unknown have different badge styles', () => {
    assert.notEqual(
        severityClass('Low'),
        severityClass('Unknown')
    )
})

// --------------------------------------------------
// 4. Severity chart colors
// --------------------------------------------------

test('returns the expected severity colors', () => {
    const expected = {
        Critical: '#fb7185',
        High: '#fb923c',
        Medium: '#facc15',
        Low: '#36d6b5',
        Unknown: '#94a3b8',
    }

    for (const severity of SEVERITY_LEVELS) {
        assert.equal(
            severityColor(severity),
            expected[severity]
        )
    }
})

test('all severity colors are valid hexadecimal colors', () => {
    for (const severity of SEVERITY_LEVELS) {
        assert.match(
            severityColor(severity),
            /^#[0-9a-fA-F]{6}$/
        )
    }
})

test('all five severity colors are distinct', () => {
    const colors = SEVERITY_LEVELS.map(severityColor)

    assert.equal(
        new Set(colors).size,
        SEVERITY_LEVELS.length
    )
})

test('severity colors are case insensitive', () => {
    assert.equal(
        severityColor('CRITICAL'),
        severityColor('critical')
    )

    assert.equal(
        severityColor(' LOW '),
        severityColor('Low')
    )
})

test('missing and invalid severity use Unknown color', () => {
    const expected = severityColor('Unknown')

    for (const value of [
        null,
        undefined,
        '',
        'INVALID',
        75,
        {},
    ]) {
        assert.equal(severityColor(value), expected)
    }
})

test('Low and Unknown have different chart colors', () => {
    assert.notEqual(
        severityColor('Low'),
        severityColor('Unknown')
    )
})

// --------------------------------------------------
// 5. Attack path node styles
// --------------------------------------------------

test('returns the expected node styles for every severity', () => {
    const expected = {
        Critical: {
            border: 'border-rose-400/40',
            bg: 'bg-rose-400/10',
            text: 'text-rose-300',
        },

        High: {
            border: 'border-orange-400/40',
            bg: 'bg-orange-400/10',
            text: 'text-orange-300',
        },

        Medium: {
            border: 'border-yellow-300/40',
            bg: 'bg-yellow-300/10',
            text: 'text-yellow-200',
        },

        Low: {
            border: 'border-accent/40',
            bg: 'bg-accent/10',
            text: 'text-accent',
        },

        Unknown: {
            border: 'border-slate-400/30',
            bg: 'bg-slate-400/5',
            text: 'text-slate-400',
        },
    }

    for (const severity of SEVERITY_LEVELS) {
        assert.deepEqual(
            severityNodeStyles(severity),
            expected[severity]
        )
    }
})

test('node styles expose the expected properties', () => {
    for (const severity of SEVERITY_LEVELS) {
        const styles = severityNodeStyles(severity)

        assert.deepEqual(
            Object.keys(styles).sort(),
            ['bg', 'border', 'text']
        )

        assert.match(styles.border, /^border-/)
        assert.match(styles.bg, /^bg-/)
        assert.match(styles.text, /^text-/)
    }
})

test('node styles are case insensitive', () => {
    assert.deepEqual(
        severityNodeStyles('HIGH'),
        severityNodeStyles('high')
    )

    assert.deepEqual(
        severityNodeStyles(' Medium '),
        severityNodeStyles('MEDIUM')
    )
})

test('missing and invalid severity use Unknown node styles', () => {
    const expected = severityNodeStyles('Unknown')

    for (const value of [
        null,
        undefined,
        '',
        'INVALID',
        50,
        {},
    ]) {
        assert.deepEqual(
            severityNodeStyles(value),
            expected
        )
    }
})

test('Low and Unknown have different node styles', () => {
    const low = severityNodeStyles('Low')
    const unknown = severityNodeStyles('Unknown')

    assert.notEqual(low.border, unknown.border)
    assert.notEqual(low.bg, unknown.bg)
    assert.notEqual(low.text, unknown.text)
})

test('returned node styles cannot mutate shared configuration', () => {
    const original = severityNodeStyles('Critical')
    const modified = severityNodeStyles('Critical')

    modified.border = 'invalid-border'
    modified.bg = 'invalid-background'
    modified.text = 'invalid-text'

    assert.deepEqual(
        severityNodeStyles('Critical'),
        original
    )
})

// --------------------------------------------------
// 6. Cross-component consistency
// --------------------------------------------------

test('badge and node text colors are consistent', () => {
    for (const severity of SEVERITY_LEVELS) {
        const badge = severityClass(severity)
        const node = severityNodeStyles(severity)

        assert.ok(
            badge.split(' ').includes(node.text),
            `Inconsistent text color for ${severity}`
        )
    }
})

test('all severity helpers use the same normalization', () => {
    const variants = [
        [' CRITICAL ', 'Critical'],
        ['high', 'High'],
        ['mEdIuM', 'Medium'],
        ['LOW', 'Low'],
        [null, 'Unknown'],
        ['INVALID', 'Unknown'],
    ]

    for (const [input, expected] of variants) {
        assert.equal(
            normalizeSeverity(input),
            expected
        )

        assert.equal(
            severityClass(input),
            severityClass(expected)
        )

        assert.equal(
            severityColor(input),
            severityColor(expected)
        )

        assert.deepEqual(
            severityNodeStyles(input),
            severityNodeStyles(expected)
        )
    }
})

test('numeric risk scores do not generate severity classifications', () => {
    for (const score of [
        0,
        24.99,
        25,
        49.99,
        50,
        74.99,
        75,
        100,
    ]) {
        assert.equal(
            normalizeSeverity(score),
            'Unknown'
        )

        assert.equal(
            severityColor(score),
            severityColor('Unknown')
        )

        assert.equal(
            severityClass(score),
            severityClass('Unknown')
        )

        assert.deepEqual(
            severityNodeStyles(score),
            severityNodeStyles('Unknown')
        )
    }
})