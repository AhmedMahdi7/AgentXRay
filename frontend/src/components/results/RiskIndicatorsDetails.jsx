function formatValue(value) {
  if (value === null || value === undefined) {
    return 'Not provided'
  }

  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2)
  }

  return String(value)
}

function formatLabel(value) {
  return formatValue(value).replaceAll('_', ' ')
}

function DataValue({ value }) {
  return (
    <pre className="whitespace-pre-wrap break-all text-xs leading-5 text-slate-300">
      {formatValue(value)}
    </pre>
  )
}

function Records({ items, emptyMessage, renderItem }) {
  if (!Array.isArray(items)) {
    return (
      <p className="text-xs text-slate-400">
        Data not provided.
      </p>
    )
  }

  if (items.length === 0) {
    return (
      <p className="text-xs text-slate-400">
        {emptyMessage}
      </p>
    )
  }

  return (
    <div className="space-y-2">
      {items.map((item, index) => (
        <div
          key={index}
          className="rounded-lg border border-line bg-ink/60 p-3"
        >
          {renderItem(item)}
        </div>
      ))}
    </div>
  )
}

function Evidence({ evidence }) {
  return (
    <details className="mt-2">
      <summary className="cursor-pointer text-xs text-sky-300">
        Supporting evidence
      </summary>
      <div className="mt-2">
        <DataValue value={evidence} />
      </div>
    </details>
  )
}

function IndicatorGroup({ title, data }) {
  return (
    <div className="space-y-3">
      <h4 className="text-xs font-semibold text-slate-200">
        {title}
      </h4>

      <Records
        items={data?.indicators}
        emptyMessage="No indicators reported."
        renderItem={item => (
          <>
            <div className="text-xs font-semibold text-sky-300">
              {formatLabel(item?.category)}
            </div>

            <div className="mt-1 text-xs text-slate-400">
              {formatLabel(item?.indicator_type)}
            </div>

            <DataValue value={item?.value} />

            <div className="mt-2 space-y-1 text-xs text-slate-400">
              <p>Location: {formatValue(item?.location)}</p>
              <p>Source: {formatLabel(item?.provenance)}</p>
              {item?.certainty != null && (
                <p>Certainty: {formatLabel(item.certainty)}</p>
              )}
            </div>

            <Evidence evidence={item?.evidence} />
          </>
        )}
      />
    </div>
  )
}

export default function RiskIndicatorsDetails({ indicators }) {
  if (!indicators) {
    return (
      <section className="space-y-2">
        <h3 className="text-xs font-semibold text-slate-200">
          Risk Indicators
        </h3>
        <p className="text-xs text-slate-400">
          Risk indicators were not included in this report.
        </p>
      </section>
    )
  }

  const graph = indicators.graphFacts

  return (
    <section className="space-y-4">
      <h3 className="text-xs font-semibold text-slate-200">
        Risk Indicators
      </h3>

      <p className="rounded-lg border border-sky-400/20 bg-sky-400/5 p-3 text-xs leading-5 text-slate-300">
        These are descriptive indicators from static analysis.
        They do not establish actual business impact,
        successful exploitation, or a calculated risk score.
      </p>

      <details className="rounded-lg border border-line p-3">
        <summary className="cursor-pointer text-xs font-semibold text-slate-200">
          Graph Facts
        </summary>

        <div className="mt-3 space-y-3">
          <h4 className="text-xs font-semibold text-slate-300">
            Nodes
          </h4>

          <Records
            items={graph?.nodes}
            emptyMessage="No nodes reported."
            renderItem={node => (
              <>
                <p className="text-xs font-semibold text-sky-300">
                  {formatValue(node?.name ?? node?.node_id)}
                </p>
                <p className="text-xs text-slate-400">
                  {formatLabel(node?.node_type)}
                </p>
                <p className="text-xs text-slate-400">
                  ID: {formatValue(node?.node_id)}
                </p>

                <details className="mt-2">
                  <summary className="cursor-pointer text-xs text-slate-400">
                    Attributes
                  </summary>
                  <DataValue value={node?.attributes} />
                </details>

                <Evidence evidence={node?.evidence} />
              </>
            )}
          />

          <h4 className="text-xs font-semibold text-slate-300">
            Relationships
          </h4>

          <Records
            items={graph?.relationships}
            emptyMessage="No relationships reported."
            renderItem={relationship => (
              <>
                <p className="break-all text-xs font-semibold text-sky-300">
                  {formatValue(relationship?.source)}
                  {' -> '}
                  {formatValue(relationship?.target)}
                </p>
                <p className="text-xs text-slate-400">
                  {formatLabel(relationship?.relationship_type)}
                </p>
                <p className="text-xs text-slate-400">
                  Certainty: {formatLabel(relationship?.certainty)}
                </p>

                <details className="mt-2">
                  <summary className="cursor-pointer text-xs text-slate-400">
                    Attributes
                  </summary>
                  <DataValue value={relationship?.attributes} />
                </details>

                <Evidence evidence={relationship?.evidence} />
              </>
            )}
          />
        </div>
      </details>

      <IndicatorGroup
        title="Impact Indicators"
        data={indicators.impactIndicators}
      />

      <IndicatorGroup
        title="Exposure Indicators"
        data={indicators.exposureIndicators}
      />

      <div className="space-y-2 rounded-lg border border-line p-3">
        <h4 className="text-xs font-semibold text-slate-200">
          External Context Requirements
        </h4>

        <p className="text-xs leading-5 text-slate-400">
          These requirements identify external information needed
          for assessment. They do not establish whether the
          corresponding security controls are present or effective.
        </p>

        {indicators.externalContextRequired === null ? (
          <p className="text-xs text-slate-400">
            Requirements not provided.
          </p>
        ) : indicators.externalContextRequired.length === 0 ? (
          <p className="text-xs text-slate-400">
            No requirements listed.
          </p>
        ) : (
          <ul className="list-disc space-y-1 pl-4 text-xs text-slate-300">
            {indicators.externalContextRequired.map((item, index) => (
              <li key={index}>{formatLabel(item)}</li>
            ))}
          </ul>
        )}
      </div>
    </section>
  )
}
