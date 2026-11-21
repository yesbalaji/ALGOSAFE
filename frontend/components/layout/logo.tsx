import { ShieldCheck } from 'lucide-react'

export function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex size-8 items-center justify-center rounded-lg bg-primary/15 ring-1 ring-primary/30">
        <ShieldCheck className="size-4.5 text-primary" aria-hidden="true" />
      </div>
      <div className="flex flex-col leading-none">
        <span className="text-sm font-semibold tracking-[0.18em] text-foreground">ALGOSAFE</span>
        <span className="mt-1 text-[10px] uppercase tracking-wider text-muted-foreground">Security Operations</span>
      </div>
    </div>
  )
}
