interface MetricsProps {
  metrics: Array<{ label: string; value: number | string }>
}

export function Metrics({ metrics }: MetricsProps) {
  return (
    <div className="metrics" role="region" aria-label="Key metrics">
      {metrics.map((metric, i) => (
        <div key={i} className="metric">
          <b>{metric.value}</b>
          <span>{metric.label}</span>
        </div>
      ))}
    </div>
  )
}