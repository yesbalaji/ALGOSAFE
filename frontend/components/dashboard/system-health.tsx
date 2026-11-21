import { cn } from '@/lib/utils'
import { healthDistribution, type HealthState } from '@/lib/mock-data'
import { SectionCard } from '@/components/dashboard/page-header'

const stateStyles: Record<HealthState, { bar: string; text: string }> = {
  excellent: { bar: 'bg-success', text: 'text-success' },
  good: { bar: 'bg-primary', text: 'text-primary' },
  fair: { bar: 'bg-caution', text: 'text-caution' },
  poor: { bar: 'bg-destructive', text: 'text-destructive' },
}

export function SystemHealth() {
  const total = healthDistribution.reduce((sum, s) => sum + s.count, 0)
  const score = Math.round(
    (healthDistribution.reduce((sum, s) => {
      const weight = { excellent: 1, good: 0.8, fair: 0.45, poor: 0 }[s.state]
      return sum + s.count * weight
    }, 0) /
      total) *
      100,
  )

  return (
    <SectionCard title="System Health" description={`${total.toLocaleString('en-US')} monitored systems`} className="h-full">
      <div className="flex items-baseline gap-2">
        <span className="font-mono text-4xl font-semibold tabular-nums">{score}</span>
        <span className="text-sm text-muted-foreground">/ 100 fleet health score</span>
      </div>

      <div className="mt-4 flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full" role="img" aria-label="Health state distribution">
        {healthDistribution.map((s) => (
          <div key={s.state} className={stateStyles[s.state].bar} style={{ width: `${(s.count / total) * 100}%` }} />
        ))}
      </div>

      <ul className="mt-5 flex flex-col divide-y divide-border">
        {healthDistribution.map((s) => {
          const pct = ((s.count / total) * 100).toFixed(1)
          return (
            <li key={s.state} className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
              <span className={cn('size-2.5 shrink-0 rounded-sm', stateStyles[s.state].bar)} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className={cn('text-sm font-medium capitalize', stateStyles[s.state].text)}>{s.state}</p>
                <p className="truncate text-xs text-muted-foreground">{s.description}</p>
              </div>
              <div className="text-right">
                <p className="font-mono text-sm tabular-nums">{s.count.toLocaleString('en-US')}</p>
                <p className="font-mono text-xs text-muted-foreground tabular-nums">{pct}%</p>
              </div>
            </li>
          )
        })}
      </ul>
    </SectionCard>
  )
}
