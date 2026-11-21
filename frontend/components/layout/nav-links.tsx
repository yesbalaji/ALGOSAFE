'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { Activity, LayoutDashboard, Radar, Settings, ShieldAlert } from 'lucide-react'
import { cn } from '@/lib/utils'

export const navItems = [
  { href: '/', label: 'Overview', icon: LayoutDashboard },
  { href: '/collectors', label: 'Collectors', icon: Radar },
  { href: '/telemetry', label: 'Telemetry', icon: Activity },
  { href: '/incidents', label: 'Incidents', icon: ShieldAlert, badge: 17 },
  { href: '/settings', label: 'Settings', icon: Settings },
]

export function NavLinks({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname()

  return (
    <nav aria-label="Main">
      <ul className="flex flex-col gap-1">
        {navItems.map((item) => {
          const active = item.href === '/' ? pathname === '/' : pathname.startsWith(item.href)
          const Icon = item.icon
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                onClick={onNavigate}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                  active
                    ? 'bg-sidebar-accent text-sidebar-accent-foreground'
                    : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/60 hover:text-sidebar-accent-foreground',
                )}
              >
                {active && (
                  <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-sidebar-primary" aria-hidden="true" />
                )}
                <Icon className={cn('size-4', active ? 'text-sidebar-primary' : 'text-current')} aria-hidden="true" />
                <span className="flex-1">{item.label}</span>
                {item.badge ? (
                  <span className="rounded-md bg-destructive/15 px-1.5 py-0.5 font-mono text-[11px] text-destructive">
                    {item.badge}
                  </span>
                ) : null}
              </Link>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
