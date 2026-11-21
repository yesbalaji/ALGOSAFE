'use client'

import { useState } from 'react'
import { Menu } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from '@/components/ui/sheet'
import { Logo } from '@/components/layout/logo'
import { NavLinks } from '@/components/layout/nav-links'

export function MobileNav({ footer }: { footer: React.ReactNode }) {
  const [open, setOpen] = useState(false)

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger
        render={
          <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open navigation">
            <Menu className="size-5" />
          </Button>
        }
      />
      <SheetContent side="left" className="w-72 gap-8 border-sidebar-border bg-sidebar px-4 py-5">
        <SheetTitle className="sr-only">Navigation</SheetTitle>
        <div className="px-1">
          <Logo />
        </div>
        <div className="flex-1">
          <NavLinks onNavigate={() => setOpen(false)} />
        </div>
        {footer}
      </SheetContent>
    </Sheet>
  )
}
