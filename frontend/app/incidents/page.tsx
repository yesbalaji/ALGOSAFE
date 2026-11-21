import type { Metadata } from 'next'
import { PageHeader } from '@/components/dashboard/page-header'
import { KpiCard } from '@/components/dashboard/kpi-cards'
import { IncidentsExplorer } from '@/components/dashboard/incidents-explorer'
import { Clock, ShieldAlert, ShieldCheck, Timer } from 'lucide-react'

export const metadata: Metadata = { title: 'Incidents' }

export default function IncidentsPage() {
  return (
    <div className="mx-auto flex max-w-[1400px] flex-col gap-6">
      <PageHeader title="Incidents" description="Triage, track, and resolve security incidents across your environment." />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard label="Active Incidents" value="17" delta={-12.5} hint="vs. last week" icon={ShieldAlert} positiveIsGood={false} />
        <KpiCard label="Mean Time to Detect" value="4m 12s" delta={-8.1} hint="Rolling 7 days" icon={Timer} positiveIsGood={false} />
        <KpiCard label="Mean Time to Respond" value="38m" delta={-5.4} hint="Rolling 7 days" icon={Clock} positiveIsGood={false} />
        <KpiCard label="Resolved (7d)" value="64" delta={14.3} hint="vs. prior period" icon={ShieldCheck} />
      </div>
      <IncidentsExplorer />
    </div>
  )
}
