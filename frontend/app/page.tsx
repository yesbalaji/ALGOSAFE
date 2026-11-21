import Link from 'next/link'
import { ArrowRight, Download } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { PageHeader, SectionCard } from '@/components/dashboard/page-header'
import { KpiGrid } from '@/components/dashboard/kpi-cards'
import { SystemHealth } from '@/components/dashboard/system-health'
import { ResourceCharts } from '@/components/dashboard/resource-charts'
import { IncidentsTable, TelemetryTable } from '@/components/dashboard/data-tables'
import { incidents, telemetryEvents } from '@/lib/mock-data'

function ViewAll({ href }: { href: string }) {
  return (
    <Link href={href} className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline">
      View all <ArrowRight className="size-3" aria-hidden="true" />
    </Link>
  )
}

export default function OverviewPage() {
  return (
    <div className="mx-auto flex max-w-[1400px] flex-col gap-6">
      <PageHeader
        title="Security Overview"
        description="Real-time posture across all collectors, telemetry pipelines, and open incidents."
        actions={
          <Button variant="outline" size="sm">
            <Download className="size-4" aria-hidden="true" />
            Export report
          </Button>
        }
      />

      <KpiGrid />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="xl:col-span-1">
          <SystemHealth />
        </div>
        <div className="xl:col-span-2">
          <ResourceCharts />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-2">
        <SectionCard title="Recent Incidents" description="Prioritized by severity and detection time" action={<ViewAll href="/incidents" />}>
          <div className="-mx-5 -my-5 px-2">
            <IncidentsTable incidents={incidents.slice(0, 6)} compact />
          </div>
        </SectionCard>
        <SectionCard title="Recent Telemetry Events" description="Latest events from all collectors" action={<ViewAll href="/telemetry" />}>
          <div className="-mx-5 -my-5 px-2">
            <TelemetryTable events={telemetryEvents.slice(0, 7)} compact />
          </div>
        </SectionCard>
      </div>
    </div>
  )
}
