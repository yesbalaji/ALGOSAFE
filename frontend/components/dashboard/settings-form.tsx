'use client'

import { useState } from 'react'
import { Check } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

const fieldClass =
  'h-9 w-full rounded-lg border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50'

function Toggle({ id, label, description, defaultChecked }: { id: string; label: string; description: string; defaultChecked?: boolean }) {
  const [on, setOn] = useState(!!defaultChecked)
  return (
    <div className="flex items-start justify-between gap-4 py-3">
      <div>
        <p id={`${id}-label`} className="text-sm font-medium">{label}</p>
        <p className="text-xs text-muted-foreground">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-labelledby={`${id}-label`}
        onClick={() => setOn((v) => !v)}
        className={cn(
          'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
          on ? 'bg-primary' : 'bg-muted',
        )}
      >
        <span className={cn('inline-block size-4 rounded-full bg-foreground shadow transition-transform', on ? 'translate-x-4.5' : 'translate-x-0.5')} />
      </button>
    </div>
  )
}

export function SettingsForm() {
  const [saved, setSaved] = useState(false)

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        setSaved(true)
        setTimeout(() => setSaved(false), 2000)
      }}
      className="flex flex-col gap-6"
    >
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <label htmlFor="cpu-threshold" className="text-sm font-medium">CPU alert threshold (%)</label>
          <input id="cpu-threshold" type="number" min={1} max={100} defaultValue={85} className={fieldClass} />
        </div>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="heartbeat" className="text-sm font-medium">Heartbeat timeout (seconds)</label>
          <input id="heartbeat" type="number" min={10} defaultValue={120} className={fieldClass} />
        </div>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="retention" className="text-sm font-medium">Telemetry retention</label>
          <select id="retention" defaultValue="90" className={fieldClass}>
            <option value="30">30 days</option>
            <option value="90">90 days</option>
            <option value="180">180 days</option>
            <option value="365">1 year</option>
          </select>
        </div>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="alert-email" className="text-sm font-medium">Alert email</label>
          <input id="alert-email" type="email" defaultValue="soc@algosafe.io" className={fieldClass} />
        </div>
      </div>

      <div className="divide-y divide-border border-y border-border">
        <Toggle id="notify-critical" label="Page on critical incidents" description="Send immediate notifications for critical severity." defaultChecked />
        <Toggle id="notify-offline" label="Collector offline alerts" description="Alert when a collector misses its heartbeat." defaultChecked />
        <Toggle id="digest" label="Daily digest" description="Email a summary of events and incidents at 08:00 UTC." />
      </div>

      <div className="flex items-center justify-end gap-3">
        <span role="status" className="text-xs text-success">
          {saved && (
            <span className="inline-flex items-center gap-1">
              <Check className="size-3.5" aria-hidden="true" /> Settings saved
            </span>
          )}
        </span>
        <Button type="submit">Save changes</Button>
      </div>
    </form>
  )
}
