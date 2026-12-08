import { EXTERNAL_CONTEXT_FIELDS } from '../../services/externalContext.js'

const sectionLabels = {
  impact: 'Impact',
  exploitability: 'Exploitability',
  exposure: 'Exposure',
}

function formatLabel(value) {
  return value
    .toLowerCase()
    .replace(/_/g, ' ')
    .replace(/^\w/, char => char.toUpperCase())
}

export default function ExternalContextForm({
  values,
  onChange,
  disabled = false,
}) {
  const selectedCount = Object.entries(EXTERNAL_CONTEXT_FIELDS)
    .reduce((count, [section, fields]) => {
      return count + Object.keys(fields).filter(
        field => Boolean(values?.[section]?.[field])
      ).length
    }, 0)

  function updateField(section, field, value) {
    if (disabled) return

    onChange({
      ...values,
      [section]: {
        ...values?.[section],
        [field]: value,
      },
    })
  }

  return (
    <details className="mt-6 rounded-xl border border-line bg-ink/30">
      <summary className="cursor-pointer px-4 py-3 text-sm font-semibold text-slate-200">
        External Risk Context (Optional)
        <span className="ml-2 text-xs font-normal text-slate-500">
          {selectedCount}/9 selected
        </span>
      </summary>

      <div className="space-y-5 border-t border-line p-4">
        <p className="text-xs leading-5 text-slate-400">
          Provide optional deployment-level information to supplement
          the security assessment. All supplied values are treated as
          reported user assertions, not confirmed evidence.
          Providing context does not guarantee a risk score or severity.
        </p>

        {Object.entries(EXTERNAL_CONTEXT_FIELDS).map(([section, fields]) => (
          <fieldset key={section} disabled={disabled}>
            <legend className="mb-3 text-sm font-semibold text-slate-200">
              {sectionLabels[section]}
            </legend>

            <div className="grid gap-3 sm:grid-cols-2">
              {Object.entries(fields).map(([field, options]) => (
                <div key={field}>
                  <label
                    htmlFor={`external-${section}-${field}`}
                    className="mb-1.5 block text-xs text-slate-400"
                  >
                    {formatLabel(field)}
                  </label>

                  <select
                    id={`external-${section}-${field}`}
                    value={values?.[section]?.[field] ?? ''}
                    onChange={event =>
                      updateField(section, field, event.target.value)
                    }
                    className="field w-full text-xs disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    <option value="">Not provided</option>

                    {options.map(option => (
                      <option key={option} value={option}>
                        {formatLabel(option)}
                      </option>
                    ))}
                  </select>
                </div>
              ))}
            </div>
          </fieldset>
        ))}

        <button
          type="button"
          disabled={disabled || selectedCount === 0}
          onClick={() => onChange({})}
          className="secondary-btn disabled:cursor-not-allowed disabled:opacity-50"
        >
          Clear external context
        </button>
      </div>
    </details>
  )
}
