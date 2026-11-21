import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EventLevelBadge, HealthBadge, IncidentStatusBadge, SeverityBadge } from '@/components/dashboard/status-badges'
import type { Collector, Incident, TelemetryEvent } from '@/lib/mock-data'
import { cn } from '@/lib/utils'

const headClass = 'h-9 text-[11px] font-medium uppercase tracking-wider text-muted-foreground'

export function TelemetryTable({ events, compact = false }: { events: TelemetryEvent[]; compact?: boolean }) {
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={headClass}>Time (UTC)</TableHead>
          <TableHead className={headClass}>Level</TableHead>
          <TableHead className={headClass}>Source</TableHead>
          {!compact && <TableHead className={headClass}>Type</TableHead>}
          <TableHead className={headClass}>Message</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {events.map((e) => (
          <TableRow key={e.id}>
            <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">{e.timestamp.slice(11)}</TableCell>
            <TableCell>
              <EventLevelBadge level={e.level} />
            </TableCell>
            <TableCell className="font-mono text-xs">{e.source}</TableCell>
            {!compact && <TableCell className="text-xs text-muted-foreground">{e.type}</TableCell>}
            <TableCell className={cn('text-sm', compact && 'max-w-xs truncate')} title={e.message}>
              {e.message}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

const severityRail = {
  critical: 'bg-destructive',
  high: 'bg-warning',
  medium: 'bg-caution',
  low: 'bg-primary',
} as const

export function IncidentsTable({ incidents, compact = false }: { incidents: Incident[]; compact?: boolean }) {
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={headClass}>Incident</TableHead>
          <TableHead className={headClass}>Severity</TableHead>
          <TableHead className={headClass}>Status</TableHead>
          {!compact && <TableHead className={headClass}>Asset</TableHead>}
          {!compact && <TableHead className={headClass}>Assignee</TableHead>}
          <TableHead className={cn(headClass, 'text-right')}>Detected</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {incidents.map((i) => (
          <TableRow key={i.id}>
            <TableCell>
              <div className="flex items-center gap-3">
                <span className={cn('h-8 w-1 shrink-0 rounded-full', severityRail[i.severity])} aria-hidden="true" />
                <div className="min-w-0">
                  <p className={cn('text-sm font-medium', compact && 'max-w-[16rem] truncate')}>{i.title}</p>
                  <p className="font-mono text-xs text-muted-foreground">
                    {i.id} · {i.category}
                  </p>
                </div>
              </div>
            </TableCell>
            <TableCell>
              <SeverityBadge severity={i.severity} />
            </TableCell>
            <TableCell>
              <IncidentStatusBadge status={i.status} />
            </TableCell>
            {!compact && <TableCell className="font-mono text-xs">{i.asset}</TableCell>}
            {!compact && (
              <TableCell className={cn('text-sm', i.assignee === 'Unassigned' && 'text-muted-foreground italic')}>
                {i.assignee}
              </TableCell>
            )}
            <TableCell className="text-right text-xs text-muted-foreground whitespace-nowrap">{i.detected}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function UsageBar({ value }: { value: number }) {
  const color = value >= 90 ? 'bg-destructive' : value >= 70 ? 'bg-caution' : 'bg-primary'
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted" role="meter" aria-valuenow={value} aria-valuemin={0} aria-valuemax={100}>
        <div className={cn('h-full rounded-full', color)} style={{ width: `${value}%` }} />
      </div>
      <span className="font-mono text-xs tabular-nums text-muted-foreground">{value}%</span>
    </div>
  )
}

export function CollectorsTable({ collectors }: { collectors: Collector[] }) {
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={headClass}>Collector</TableHead>
          <TableHead className={headClass}>Health</TableHead>
          <TableHead className={headClass}>Region</TableHead>
          <TableHead className={headClass}>CPU</TableHead>
          <TableHead className={headClass}>Memory</TableHead>
          <TableHead className={cn(headClass, 'text-right')}>Events/min</TableHead>
          <TableHead className={headClass}>Agent</TableHead>
          <TableHead className={cn(headClass, 'text-right')}>Last seen</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {collectors.map((c) => (
          <TableRow key={c.id}>
            <TableCell>
              <p className="font-mono text-sm">{c.hostname}</p>
              <p className="text-xs text-muted-foreground">
                {c.ip} · {c.os}
              </p>
            </TableCell>
            <TableCell>
              <HealthBadge state={c.health} />
            </TableCell>
            <TableCell className="font-mono text-xs text-muted-foreground">{c.region}</TableCell>
            <TableCell>
              <UsageBar value={c.cpu} />
            </TableCell>
            <TableCell>
              <UsageBar value={c.memory} />
            </TableCell>
            <TableCell className="text-right font-mono text-sm tabular-nums">{c.eventsPerMin.toLocaleString('en-US')}</TableCell>
            <TableCell className="font-mono text-xs text-muted-foreground">v{c.version}</TableCell>
            <TableCell className="text-right text-xs text-muted-foreground whitespace-nowrap">{c.lastSeen}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
