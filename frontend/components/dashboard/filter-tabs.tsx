'use client'

import { cn } from '@/lib/utils'

export function FilterTabs<T extends string>({
  label,
  options,
  value,
  onChange,
  counts,
}: {
  label: string
  options: readonly T[]
  value: T
  onChange: (value: T) => void
  counts?: Partial<Record<T, number>>
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex flex-wrap gap-1 rounded-lg border border-border bg-card p-1">
      {options.map((option) => {
        const selected = option === value
        return (
          <button
            key={option}
            type="button"
            role="radio"
            aria-checked={selected}
            onClick={() => onChange(option)}
            className={cn(
              'rounded-md px-3 py-1.5 text-xs font-medium capitalize transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
              selected ? 'bg-primary/15 text-primary' : 'text-muted-foreground hover:bg-muted hover:text-foreground',
            )}
          >
            {option}
            {counts?.[option] !== undefined && (
              <span className="ml-1.5 font-mono text-[11px] opacity-70">{counts[option]}</span>
            )}
          </button>
        )
      })}
    </div>
  )
}
