import { Bell, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'

export function Topbar({ mobileNav }: { mobileNav: React.ReactNode }) {
  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-background/80 px-4 backdrop-blur-md sm:px-6 lg:px-8">
      {mobileNav}
      <span className="text-sm font-semibold tracking-[0.18em] lg:hidden">ALGOSAFE</span>

      <form role="search" className="relative ml-auto hidden w-full max-w-sm md:block lg:ml-0">
        <label htmlFor="global-search" className="sr-only">
          Search collectors, events, incidents
        </label>
        <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <input
          id="global-search"
          type="search"
          placeholder="Search hosts, IPs, incident IDs…"
          className="h-9 w-full rounded-lg border border-input bg-card/60 pl-9 pr-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        />
      </form>

      <div className="ml-auto flex items-center gap-2">
        <span className="hidden items-center gap-1.5 rounded-md border border-border px-2 py-1 font-mono text-[11px] text-muted-foreground sm:inline-flex">
          <span className="size-1.5 rounded-full bg-success" aria-hidden="true" />
          LIVE · UTC
        </span>
        <Button variant="ghost" size="icon" aria-label="Notifications, 3 unread" className="relative">
          <Bell className="size-4.5" />
          <span className="absolute right-2 top-2 size-1.5 rounded-full bg-destructive" aria-hidden="true" />
        </Button>
        <div
          className="flex size-8 items-center justify-center rounded-full bg-primary/20 text-xs font-semibold text-primary ring-1 ring-primary/30"
          aria-label="Signed in as SOC Analyst"
          role="img"
        >
          SA
        </div>
      </div>
    </header>
  )
}
