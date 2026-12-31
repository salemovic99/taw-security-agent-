"use client";

import {
  BookOpen,
  Bug,
  Building2,
  ChevronRight,
  ClipboardCheck,
  FileClock,
  Gauge,
  KeyRound,
  LogOut,
  Monitor,
  MonitorCheck,
  Moon,
  Network,
  PanelLeft,
  Plug,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  UserRound,
  Users,
  Waypoints,
  Wrench,
} from "lucide-react";
import { useTheme } from "next-themes";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";

import { useSession } from "@/components/session";
import { Button, ErrorMessage } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const NAVIGATION = [
  { href: "/", label: "My access", icon: UserRound, permission: null },
  { href: "/assets", label: "Asset inventory", icon: Monitor, permission: "assets:read" },
  { href: "/topology", label: "Network topology", icon: Waypoints, permission: "topology:read" },
  { href: "/zones", label: "Network zones", icon: Network, permission: "network_zones:read" },
  { href: "/findings", label: "Security findings", icon: ShieldAlert, permission: "findings:read" },
  { href: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, permission: "vulnerabilities:read" },
  { href: "/compliance", label: "Endpoint compliance", icon: MonitorCheck, permission: "compliance:read" },
  { href: "/policies", label: "Security policies", icon: ScrollText, permission: "policies:read" },
  { href: "/evaluations", label: "Security evaluations", icon: ClipboardCheck, permission: "evaluations:read" },
  { href: "/risk", label: "Risk management", icon: Gauge, permission: "risk:read" },
  { href: "/exceptions", label: "Risk exceptions", icon: FileClock, permission: "risk_exceptions:read" },
  { href: "/remediation", label: "Remediation tasks", icon: Wrench, permission: "remediation:read" },
  { href: "/analyst", label: "AI security analyst", icon: Sparkles, permission: "ai:use" },
  { href: "/knowledge", label: "Knowledge base", icon: BookOpen, permission: "knowledge:read" },
  { href: "/integrations", label: "Integrations", icon: Plug, permission: "integrations:read" },
  { href: "/sites", label: "Sites", icon: Building2, permission: "sites:read" },
  { href: "/users", label: "Users", icon: Users, permission: "users:read" },
  { href: "/roles", label: "Roles and permissions", icon: KeyRound, permission: "roles:read" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { me, canSomewhere } = useSession();
  const pathname = usePathname();
  const { resolvedTheme, setTheme } = useTheme();
  const [open, setOpen] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  // Detail pages such as /assets/123 belong to the entry of their list.
  const isCurrent = (href: string) => pathname === href || (href !== "/" && pathname.startsWith(`${href}/`));
  const current = NAVIGATION.find((item) => isCurrent(item.href));

  async function signOut() {
    try {
      const { redirect_url } = await api<{ redirect_url: string }>("/auth/logout", "POST");
      window.location.assign(redirect_url);
    } catch (reason) {
      setError(reason as Error);
    }
  }

  return (
    <div className="flex min-h-screen">
      <aside className={cn("shrink-0 border-r bg-card transition-[width]", open ? "w-14 md:w-60" : "w-14")}>
        <div className="flex h-14 items-center gap-2 overflow-hidden whitespace-nowrap border-b px-4 font-semibold">
          <ShieldCheck className="size-5 shrink-0 text-primary" aria-hidden />
          {open && <span className="hidden md:inline">TAW Guardian AI</span>}
        </div>
        <nav aria-label="Main" className="space-y-1 p-2">
          {NAVIGATION.filter((item) => !item.permission || canSomewhere(item.permission)).map((item) => (
            <Link
              key={item.href}
              href={item.href}
              aria-label={item.label}
              title={item.label}
              aria-current={isCurrent(item.href) ? "page" : undefined}
              className={cn(
                "flex h-9 items-center gap-3 overflow-hidden whitespace-nowrap rounded-md px-3 text-sm hover:bg-muted",
                isCurrent(item.href) && "bg-muted font-medium",
              )}
            >
              <item.icon className="size-4 shrink-0" aria-hidden />
              {open && <span className="hidden md:inline">{item.label}</span>}
            </Link>
          ))}
        </nav>
      </aside>

      <div className="min-w-0 flex-1">
        <header className="flex h-14 items-center gap-2 border-b bg-card px-4">
          <Button
            variant="ghost"
            size="icon"
            className="hidden md:inline-flex"
            aria-label={open ? "Collapse the menu" : "Expand the menu"}
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            <PanelLeft />
          </Button>
          <nav aria-label="Breadcrumb" className="hidden items-center gap-1 text-sm text-muted-foreground sm:flex">
            <Link href="/" className="hover:underline">
              Home
            </Link>
            {current && current.href !== "/" && (
              <>
                <ChevronRight className="size-3.5" aria-hidden />
                <Link href={current.href} className="text-foreground hover:underline">
                  {current.label}
                </Link>
              </>
            )}
          </nav>
          <span className="ml-auto truncate text-sm">{me.user.display_name ?? me.user.email}</span>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Switch between light and dark mode"
            onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}
          >
            {/* Chosen with CSS: the server does not know the theme. */}
            <Sun className="hidden dark:block" />
            <Moon className="dark:hidden" />
          </Button>
          <Button variant="ghost" size="icon" aria-label="Sign out" onClick={signOut}>
            <LogOut />
          </Button>
        </header>
        <main className="p-4 md:p-6">
          {error && <ErrorMessage error={error} />}
          {children}
        </main>
      </div>
    </div>
  );
}
