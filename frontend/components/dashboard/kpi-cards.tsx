import { Activity, ArrowDownRight, ArrowUpRight, HeartPulse, Radar, ShieldAlert, type LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import { kpis } from '@/lib/mock-data'

interface KpiCardProps {
  label: string
  value: string
  delta: number
  hint: string
  icon: LucideIcon
  positiveIsGood?: boolean
}

export function KpiCard({ label, value, delta, hint, icon: Icon, positiveIsGood = true }: KpiCardProps) {
  const up = delta >= 0
  const good = up === positiveIsGood
  const Arrow = up ? ArrowUpRight : ArrowDownRight

  return (
    <div className="rounded-xl border border-border bg-card p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">{label}</p>
        <div className="flex size-8 items-center justify-center rounded-lg bg-primary/10 text-primary">
          <Icon className="size-4" aria-hidden="true" />
        </div>
      </div>
      <p className="mt-3 font-mono text-3xl font-semibold tracking-tight tabular-nums">{value}</p>
      <div className="mt-2 flex items-center gap-2 text-xs">
        <span
          className={cn(
            'inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 font-medium',
            good ? 'bg-success/12 text-success' : 'bg-destructive/12 text-destructive',
          )}
        >
          <Arrow className="size-3" aria-hidden="true" />
          {Math.abs(delta)}%
          <span className="sr-only">{up ? 'increase' : 'decrease'}</span>
        </span>
        <span className="text-muted-foreground">{hint}</span>
      </div>
    </div>
  )
}

const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 })
const full = new Intl.NumberFormat('en-US')

export function KpiGrid() {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <KpiCard label="Total Collectors" value={full.format(kpis.totalCollectors.value)} delta={kpis.totalCollectors.delta} hint={kpis.totalCollectors.hint} icon={Radar} />
      <KpiCard label="Healthy Systems" value={full.format(kpis.healthySystems.value)} delta={kpis.healthySystems.delta} hint={kpis.healthySystems.hint} icon={HeartPulse} />
      <KpiCard label="Active Incidents" value={full.format(kpis.activeIncidents.value)} delta={kpis.activeIncidents.delta} hint={kpis.activeIncidents.hint} icon={ShieldAlert} positiveIsGood={false} />
      <KpiCard label="Events Received" value={compact.format(kpis.eventsReceived.value)} delta={kpis.eventsReceived.delta} hint={kpis.eventsReceived.hint} icon={Activity} />
    </div>
  )
}
