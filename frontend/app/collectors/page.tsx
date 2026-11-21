import type { Metadata } from 'next'
import { PageHeader } from '@/components/dashboard/page-header'
import { CollectorsExplorer } from '@/components/dashboard/collectors-explorer'

export const metadata: Metadata = { title: 'Collectors' }

export default function CollectorsPage() {
  return (
    <div className="mx-auto max-w-[1400px]">
      <PageHeader title="Collectors" description="Agents and log forwarders reporting telemetry to ALGOSAFE." />
      <CollectorsExplorer />
    </div>
  )
}
