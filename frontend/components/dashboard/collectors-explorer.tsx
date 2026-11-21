'use client'

import { useState } from 'react'
import { CollectorsTable } from '@/components/dashboard/data-tables'
import { FilterTabs } from '@/components/dashboard/filter-tabs'
import { collectors, type HealthState } from '@/lib/mock-data'

const options = ['all', 'excellent', 'good', 'fair', 'poor'] as const
type Option = (typeof options)[number]

export function CollectorsExplorer() {
  const [filter, setFilter] = useState<Option>('all')
  const counts = Object.fromEntries(
    options.map((o) => [o, o === 'all' ? collectors.length : collectors.filter((c) => c.health === (o as HealthState)).length]),
  ) as Record<Option, number>
  const rows = filter === 'all' ? collectors : collectors.filter((c) => c.health === filter)

  return (
    <div className="flex flex-col gap-4">
      <FilterTabs label="Filter by health" options={options} value={filter} onChange={setFilter} counts={counts} />
      <div className="rounded-xl border border-border bg-card px-2">
        <CollectorsTable collectors={rows} />
      </div>
    </div>
  )
}
