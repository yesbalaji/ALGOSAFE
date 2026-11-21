import type { Metadata } from 'next'
import { PageHeader, SectionCard } from '@/components/dashboard/page-header'
import { SettingsForm } from '@/components/dashboard/settings-form'

export const metadata: Metadata = { title: 'Settings' }

export default function SettingsPage() {
  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader title="Settings" description="Configure alerting thresholds, retention, and notification preferences." />
      <SectionCard title="Monitoring preferences" description="Changes apply to all collectors in this workspace.">
        <SettingsForm />
      </SectionCard>
    </div>
  )
}
