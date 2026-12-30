import { cva, type VariantProps } from "class-variance-authority";
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";
import type { ComponentProps, ReactNode } from "react";

import { ApiError } from "@/lib/api";
import { cn } from "@/lib/utils";

const button = cva(
  "inline-flex items-center justify-center gap-2 rounded-md text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/90",
        outline: "border bg-card hover:bg-muted",
        ghost: "hover:bg-muted",
        destructive: "border border-destructive/40 text-destructive hover:bg-destructive/10",
      },
      size: { default: "h-9 px-4", sm: "h-8 px-3", icon: "size-9" },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

export function Button({
  className,
  variant,
  size,
  type = "button",
  ...props
}: ComponentProps<"button"> & VariantProps<typeof button>) {
  return <button type={type} className={cn(button({ variant, size }), className)} {...props} />;
}

const field = "h-9 w-full rounded-md border bg-background px-3 text-sm disabled:opacity-50";

export function Input({ className, ...props }: ComponentProps<"input">) {
  return <input className={cn(field, className)} {...props} />;
}

export function Select({ className, ...props }: ComponentProps<"select">) {
  return <select className={cn(field, className)} {...props} />;
}

export function Card({ className, ...props }: ComponentProps<"section">) {
  return <section className={cn("rounded-lg border bg-card p-4", className)} {...props} />;
}

export function Badge({ tone = "neutral", children }: { tone?: "neutral" | "good" | "off"; children: ReactNode }) {
  const tones = {
    neutral: "bg-muted text-foreground",
    good: "bg-primary/15 text-primary",
    off: "bg-destructive/10 text-destructive",
  };
  return <span className={cn("inline-block rounded px-2 py-0.5 text-xs font-medium", tones[tone])}>{children}</span>;
}

export function PageHeader({ title, description }: { title: string; description: string }) {
  return (
    <header className="mb-6">
      <h1 className="text-xl font-semibold">{title}</h1>
      <p className="mt-1 text-sm text-muted-foreground">{description}</p>
    </header>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <p role="status" className="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <Loader2 className="size-4 animate-spin" aria-hidden /> {label}…
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <p className="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <Inbox className="size-4" aria-hidden /> {children}
    </p>
  );
}

export function ErrorMessage({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-md border border-destructive/40 p-3 text-sm">
      <AlertTriangle className="size-4 text-destructive" aria-hidden />
      <span>
        {error.message}
        {error instanceof ApiError && error.correlationId && (
          <span className="block text-xs text-muted-foreground">Reference: {error.correlationId}</span>
        )}
      </span>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}
