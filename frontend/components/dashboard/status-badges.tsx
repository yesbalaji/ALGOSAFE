import { cn } from '@/lib/utils'
import type { EventLevel, HealthState, IncidentStatus, Severity } from '@/lib/mock-data'

const toneClasses = {
  danger: 'bg-destructive/12 text-destructive ring-destructive/25',
  warning: 'bg-warning/12 text-warning ring-warning/25',
  caution: 'bg-caution/12 text-caution ring-caution/25',
  success: 'bg-success/12 text-success ring-success/25',
  info: 'bg-primary/12 text-primary ring-primary/25',
  neutral: 'bg-muted text-muted-foreground ring-border',
} as const

type Tone = keyof typeof toneClasses

function Pill({ tone, label, dot = true }: { tone: Tone; label: string; dot?: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset whitespace-nowrap',
        toneClasses[tone],
      )}
    >
      {dot && <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
      {label}
    </span>
  )
}

export const healthTone: Record<HealthState, Tone> = {
  excellent: 'success',
  good: 'info',
  fair: 'caution',
  poor: 'danger',
}

const severityTone: Record<Severity, Tone> = {
  critical: 'danger',
  high: 'warning',
  medium: 'caution',
  low: 'info',
}

const statusTone: Record<IncidentStatus, Tone> = {
  open: 'danger',
  investigating: 'warning',
  contained: 'info',
  resolved: 'success',
}

const levelTone: Record<EventLevel, Tone> = {
  critical: 'danger',
  error: 'warning',
  warning: 'caution',
  info: 'neutral',
}

export function HealthBadge({ state }: { state: HealthState }) {
  return <Pill tone={healthTone[state]} label={state} />
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Pill tone={severityTone[severity]} label={severity} />
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return <Pill tone={statusTone[status]} label={status} dot={false} />
}

export function EventLevelBadge({ level }: { level: EventLevel }) {
  return <Pill tone={levelTone[level]} label={level} />
}
