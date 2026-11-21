'use client'

import { useState } from 'react'
import { TelemetryTable } from '@/components/dashboard/data-tables'
import { FilterTabs } from '@/components/dashboard/filter-tabs'
import { telemetryEvents } from '@/lib/mock-data'

const options = ['all', 'critical', 'error', 'warning', 'info'] as const
type Option = (typeof options)[number]

export function TelemetryExplorer() {
  const [filter, setFilter] = useState<Option>('all')
  const counts = Object.fromEntries(
    options.map((o) => [o, o === 'all' ? telemetryEvents.length : telemetryEvents.filter((e) => e.level === o).length]),
  ) as Record<Option, number>
  const rows = filter === 'all' ? telemetryEvents : telemetryEvents.filter((e) => e.level === filter)

  return (
    <section aria-label="Event stream" className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h2 className="text-sm font-semibold">Event stream</h2>
        <FilterTabs label="Filter by level" options={options} value={filter} onChange={setFilter} counts={counts} />
      </div>
      <div className="rounded-xl border border-border bg-card px-2">
        <TelemetryTable events={rows} />
      </div>
    </section>
  )
}
