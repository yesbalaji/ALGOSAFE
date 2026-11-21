import type { Metadata } from 'next'
import { PageHeader } from '@/components/dashboard/page-header'
import { ResourceCharts } from '@/components/dashboard/resource-charts'
import { TelemetryExplorer } from '@/components/dashboard/telemetry-explorer'

export const metadata: Metadata = { title: 'Telemetry' }

export default function TelemetryPage() {
  return (
    <div className="mx-auto flex max-w-[1400px] flex-col gap-6">
      <PageHeader title="Telemetry" description="Resource metrics and the live event stream from every collector." />
      <ResourceCharts />
      <TelemetryExplorer />
    </div>
  )
}
