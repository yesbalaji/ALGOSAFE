import { Logo } from '@/components/layout/logo'
import { NavLinks } from '@/components/layout/nav-links'
import { MobileNav } from '@/components/layout/mobile-nav'
import { Topbar } from '@/components/layout/topbar'

function SidebarFooter() {
  return (
    <div className="rounded-lg border border-sidebar-border bg-sidebar-accent/40 p-3">
      <div className="flex items-center gap-2">
        <span className="relative flex size-2">
          <span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-60" />
          <span className="relative inline-flex size-2 rounded-full bg-success" />
        </span>
        <span className="text-xs font-medium text-sidebar-foreground">All pipelines operational</span>
      </div>
      <p className="mt-1.5 font-mono text-[11px] text-muted-foreground">Ingest latency 142 ms</p>
    </div>
  )
}

export function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-dvh">
      <aside className="sticky top-0 hidden h-dvh w-64 shrink-0 flex-col gap-8 border-r border-sidebar-border bg-sidebar px-4 py-5 lg:flex">
        <div className="px-1">
          <Logo />
        </div>
        <div className="flex-1">
          <p className="mb-2 px-3 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Monitoring</p>
          <NavLinks />
        </div>
        <SidebarFooter />
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar mobileNav={<MobileNav footer={<SidebarFooter />} />} />
        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">{children}</main>
      </div>
    </div>
  )
}
