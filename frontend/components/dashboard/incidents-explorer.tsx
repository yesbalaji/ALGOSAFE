'use client'

import { useState } from 'react'
import { IncidentsTable } from '@/components/dashboard/data-tables'
import { FilterTabs } from '@/components/dashboard/filter-tabs'
import { incidents } from '@/lib/mock-data'

const options = ['all', 'critical', 'high', 'medium', 'low'] as const
type Option = (typeof options)[number]

export function IncidentsExplorer() {
  const [filter, setFilter] = useState<Option>('all')
  const counts = Object.fromEntries(
    options.map((o) => [o, o === 'all' ? incidents.length : incidents.filter((i) => i.severity === o).length]),
  ) as Record<Option, number>
  const rows = filter === 'all' ? incidents : incidents.filter((i) => i.severity === filter)

  return (
    <section aria-label="Incident queue" className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h2 className="text-sm font-semibold">Incident queue</h2>
        <FilterTabs label="Filter by severity" options={options} value={filter} onChange={setFilter} counts={counts} />
      </div>
      <div className="rounded-xl border border-border bg-card px-2">
        <IncidentsTable incidents={rows} />
      </div>
    </section>
  )
}
