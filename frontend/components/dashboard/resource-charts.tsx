'use client'

import { Area, AreaChart, Bar, BarChart, CartesianGrid, XAxis, YAxis } from 'recharts'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { diskUsage, resourceUsage } from '@/lib/mock-data'

function ChartPanel({
  title,
  value,
  unit,
  caption,
  children,
}: {
  title: string
  value: string
  unit: string
  caption: string
  children: React.ReactNode
}) {
  return (
    <section className="rounded-xl border border-border bg-card p-5" aria-label={`${title} chart`}>
      <div className="flex items-start justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold">{title}</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{caption}</p>
        </div>
        <p className="font-mono text-xl font-semibold tabular-nums">
          {value}
          <span className="ml-0.5 text-xs font-normal text-muted-foreground">{unit}</span>
        </p>
      </div>
      <div className="mt-4">{children}</div>
    </section>
  )
}

const axisProps = {
  tickLine: false,
  axisLine: false,
  tickMargin: 8,
  fontSize: 11,
} as const

function UsageAreaChart({ dataKey, color, label }: { dataKey: 'cpu' | 'memory'; color: string; label: string }) {
  const config = { [dataKey]: { label, color } } satisfies ChartConfig
  return (
    <ChartContainer config={config} className="aspect-auto h-44 w-full">
      <AreaChart data={resourceUsage} margin={{ left: -20, right: 4, top: 4 }}>
        <defs>
          <linearGradient id={`fill-${dataKey}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor={`var(--color-${dataKey})`} stopOpacity={0.35} />
            <stop offset="95%" stopColor={`var(--color-${dataKey})`} stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid vertical={false} strokeDasharray="3 3" />
        <XAxis dataKey="time" {...axisProps} interval={5} />
        <YAxis {...axisProps} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tickFormatter={(v) => `${v}%`} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" />} />
        <Area dataKey={dataKey} type="monotone" stroke={`var(--color-${dataKey})`} strokeWidth={2} fill={`url(#fill-${dataKey})`} />
      </AreaChart>
    </ChartContainer>
  )
}

const networkConfig = {
  inbound: { label: 'Inbound (Mbps)', color: 'var(--chart-1)' },
  outbound: { label: 'Outbound (Mbps)', color: 'var(--chart-2)' },
} satisfies ChartConfig

function NetworkChart() {
  return (
    <ChartContainer config={networkConfig} className="aspect-auto h-44 w-full">
      <AreaChart data={resourceUsage} margin={{ left: -12, right: 4, top: 4 }}>
        <defs>
          {(['inbound', 'outbound'] as const).map((k) => (
            <linearGradient key={k} id={`fill-${k}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={`var(--color-${k})`} stopOpacity={0.3} />
              <stop offset="95%" stopColor={`var(--color-${k})`} stopOpacity={0} />
            </linearGradient>
          ))}
        </defs>
        <CartesianGrid vertical={false} strokeDasharray="3 3" />
        <XAxis dataKey="time" {...axisProps} interval={5} />
        <YAxis {...axisProps} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" />} />
        <Area dataKey="outbound" type="monotone" stroke="var(--color-outbound)" strokeWidth={2} fill="url(#fill-outbound)" />
        <Area dataKey="inbound" type="monotone" stroke="var(--color-inbound)" strokeWidth={2} fill="url(#fill-inbound)" />
      </AreaChart>
    </ChartContainer>
  )
}

const diskConfig = { used: { label: 'Used', color: 'var(--chart-4)' } } satisfies ChartConfig

function DiskChart() {
  return (
    <ChartContainer config={diskConfig} className="aspect-auto h-44 w-full">
      <BarChart data={diskUsage} layout="vertical" margin={{ left: 0, right: 8 }}>
        <CartesianGrid horizontal={false} strokeDasharray="3 3" />
        <XAxis type="number" domain={[0, 100]} {...axisProps} tickFormatter={(v) => `${v}%`} />
        <YAxis type="category" dataKey="volume" {...axisProps} width={64} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
        <Bar dataKey="used" fill="var(--color-used)" radius={4} barSize={14} />
      </BarChart>
    </ChartContainer>
  )
}

export function ResourceCharts() {
  const latest = resourceUsage[resourceUsage.length - 1]
  const avgDisk = Math.round(diskUsage.reduce((s, d) => s + d.used, 0) / diskUsage.length)

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      <ChartPanel title="CPU Usage" value={String(latest.cpu)} unit="%" caption="Fleet average · last 24h">
        <UsageAreaChart dataKey="cpu" color="var(--chart-1)" label="CPU" />
      </ChartPanel>
      <ChartPanel title="Memory Usage" value={String(latest.memory)} unit="%" caption="Fleet average · last 24h">
        <UsageAreaChart dataKey="memory" color="var(--chart-5)" label="Memory" />
      </ChartPanel>
      <ChartPanel title="Network Throughput" value={String(Math.round(latest.inbound))} unit="Mbps in" caption="Inbound vs outbound · last 24h">
        <NetworkChart />
      </ChartPanel>
      <ChartPanel title="Disk Usage" value={String(avgDisk)} unit="% avg" caption="Utilization by volume">
        <DiskChart />
      </ChartPanel>
    </div>
  )
}
