import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Bell, Boxes, Building2, Check, ChevronDown, CreditCard, FileBarChart, FileSearch, FolderKanban, Gauge, LogOut, Menu, Network, Plug, Radar, Search, Settings, Shield, ShieldCheck, Sparkles, type LucideIcon, Users, X } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { cn, formatDate, relativeTime, titleCase } from "@/lib/utils";
import type { Notification, Page } from "@/lib/types";
import { Button, Input } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  permission?: string;
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: "Overview",
    items: [
      { to: "/", label: "Dashboard", icon: Gauge },
      { to: "/analytics", label: "Analytics", icon: Activity, permission: "analytics:read" },
      { to: "/graph", label: "Security graph", icon: Network, permission: "graph:read" },
    ],
  },
  {
    title: "Security",
    items: [
      { to: "/assets", label: "Assets", icon: Boxes, permission: "assets:read" },
      { to: "/assessments", label: "Assessments", icon: Radar, permission: "assessments:read" },
      { to: "/findings", label: "Vulnerabilities", icon: FileSearch, permission: "findings:read" },
      { to: "/assistant", label: "AI assistant", icon: Sparkles, permission: "ai:use" },
    ],
  },
  {
    title: "Manage",
    items: [
      { to: "/projects", label: "Projects", icon: FolderKanban, permission: "projects:read" },
      { to: "/reports", label: "Reports", icon: FileBarChart, permission: "reports:read" },
      { to: "/team", label: "Team", icon: Users, permission: "members:read" },
      { to: "/audit", label: "Audit log", icon: ShieldCheck, permission: "audit:read" },
      { to: "/billing", label: "Billing", icon: CreditCard, permission: "billing:read" },
    ],
  },
];

function Brand() {
  return (
    <Link to="/" className="flex items-center gap-2.5 px-2 no-underline">
      <span className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-primary/30 bg-primary/10 text-primary">
        <Shield className="h-5 w-5" aria-hidden />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-emerald-400" aria-hidden />
      </span>
      <span>
        <span className="block text-sm font-semibold tracking-wide">VulnX</span>
        <span className="block text-[10px] uppercase tracking-[0.16em] text-muted-foreground">Security intelligence</span>
      </span>
    </Link>
  );
}

function NavContent({ onNavigate, showAdmin }: { onNavigate?: () => void; showAdmin: boolean }) {
  const { can, user } = useAuth();
  return (
    <nav className="flex flex-1 flex-col gap-5 overflow-y-auto px-2 py-4 scrollbar-thin">
      {NAV_GROUPS.map((group) => {
        const items = group.items.filter((item) => !item.permission || can(item.permission));
        if (!items.length) return null;
        return (
          <div key={group.title}>
            <p className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground/70">{group.title}</p>
            <div className="space-y-0.5">
              {items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium text-muted transition-colors hover:bg-raised hover:text-foreground",
                      isActive && "bg-primary/10 text-primary hover:bg-primary/10 hover:text-primary",
                    )
                  }
                >
                  <item.icon className="h-4 w-4 shrink-0" aria-hidden />
                  {item.label}
                </NavLink>
              ))}
            </div>
          </div>
        );
      })}
      <div className="mt-auto space-y-0.5">
        <NavLink
          to="/notifications"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn("flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] text-muted hover:bg-raised hover:text-foreground", isActive && "bg-raised text-foreground")
          }
        >
          <Bell className="h-4 w-4" aria-hidden /> Notifications
        </NavLink>
        <NavLink
          to="/settings/integrations"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn("flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] text-muted hover:bg-raised hover:text-foreground", isActive && "bg-raised text-foreground")
          }
        >
          <Plug className="h-4 w-4" aria-hidden /> Integrations
        </NavLink>
        <NavLink
          to="/settings"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn("flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] text-muted hover:bg-raised hover:text-foreground", isActive && "bg-raised text-foreground")
          }
        >
          <Settings className="h-4 w-4" aria-hidden /> Settings
        </NavLink>
        {showAdmin && user?.is_platform_admin ? (
          <NavLink
            to="/admin"
            onClick={onNavigate}
            className={({ isActive }) =>
              cn("flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] text-muted hover:bg-raised hover:text-foreground", isActive && "bg-raised text-foreground")
            }
          >
            <ShieldCheck className="h-4 w-4" aria-hidden /> Platform admin
          </NavLink>
        ) : null}
      </div>
    </nav>
  );
}

function OrgSwitcher() {
  const { memberships, activeMembership, selectOrg } = useAuth();
  if (!activeMembership) return null;
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <button className="flex max-w-[260px] items-center gap-2 rounded-md border border-border bg-surface px-2.5 py-1.5 text-left text-xs hover:bg-raised" aria-label="Switch organization">
          <Building2 className="h-3.5 w-3.5 text-primary" aria-hidden />
          <span className="min-w-0">
            <span className="block truncate text-[12px] font-medium">{activeMembership.organization_name}</span>
            <span className="block text-[10px] uppercase tracking-wide text-muted-foreground">{titleCase(activeMembership.role)} · {activeMembership.plan_code}</span>
          </span>
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" aria-hidden />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content sideOffset={6} align="start" className="z-50 min-w-[260px] rounded-lg border border-border bg-surface p-1 shadow-xl">
          <DropdownMenu.Label className="px-2 py-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">Organizations</DropdownMenu.Label>
          {memberships.map((membership) => (
            <DropdownMenu.Item
              key={membership.organization_id}
              onSelect={() => void selectOrg(membership.organization_id)}
              className="flex cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-2 text-xs outline-none hover:bg-raised focus:bg-raised"
            >
              <span>
                <span className="block font-medium">{membership.organization_name}</span>
                <span className="block text-[10px] text-muted-foreground">{titleCase(membership.role)} · {membership.plan_code}</span>
              </span>
              {membership.organization_id === activeMembership.organization_id ? <Check className="h-3.5 w-3.5 text-primary" aria-hidden /> : null}
            </DropdownMenu.Item>
          ))}
          <DropdownMenu.Separator className="my-1 h-px bg-border" />
          <DropdownMenu.Item asChild>
            <Link to="/team" className="block cursor-pointer rounded-md px-2 py-2 text-xs text-muted no-underline outline-none hover:bg-raised focus:bg-raised">
              Manage team &amp; invitations
            </Link>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

function NotificationsButton() {
  const { activeOrgId } = useAuth();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const unread = useQuery({
    queryKey: ["notifications", activeOrgId, "unread"],
    queryFn: () => api.get<{ unread: number }>("/notifications/unread-count"),
    enabled: Boolean(activeOrgId),
    refetchInterval: 45000,
  });
  const list = useQuery({
    queryKey: ["notifications", activeOrgId, "preview"],
    queryFn: () => api.get<Page<Notification>>("/notifications?size=6"),
    enabled: Boolean(activeOrgId) && open,
  });
  const read = useMutation({
    mutationFn: (id: string) => api.post(`/notifications/${id}/read`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["notifications"] });
    },
  });
  const readAll = useMutation({
    mutationFn: () => api.post("/notifications/read-all"),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["notifications"] });
    },
  });
  const count = unread.data?.unread ?? 0;

  return (
    <DropdownMenu.Root open={open} onOpenChange={setOpen}>
      <DropdownMenu.Trigger asChild>
        <button className="relative rounded-md border border-border bg-surface p-2 hover:bg-raised" aria-label={`Notifications${count ? `, ${count} unread` : ""}`}>
          <Bell className="h-4 w-4" aria-hidden />
          {count > 0 ? (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-destructive px-1 text-[9px] font-bold text-white">
              {count > 99 ? "99+" : count}
            </span>
          ) : null}
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content sideOffset={6} align="end" className="z-50 w-[360px] max-w-[calc(100vw-2rem)] rounded-lg border border-border bg-surface p-1 shadow-xl">
          <div className="flex items-center justify-between px-2 py-1.5">
            <span className="text-[10px] uppercase tracking-wider text-muted-foreground">Notifications</span>
            {count > 0 ? (
              <button className="text-[10px] text-primary hover:underline" onClick={() => readAll.mutate()}>
                Mark all read
              </button>
            ) : null}
          </div>
          {list.isLoading ? <p className="px-2 py-4 text-xs text-muted-foreground">Loading…</p> : null}
          {list.data?.items.length === 0 ? <p className="px-2 py-6 text-center text-xs text-muted-foreground">You are all caught up.</p> : null}
          {list.data?.items.map((notification) => (
            <DropdownMenu.Item
              key={notification.id}
              onSelect={() => {
                if (!notification.read_at) read.mutate(notification.id);
                if (notification.link) navigate(notification.link);
              }}
              className="cursor-pointer rounded-md px-2 py-2 text-xs outline-none hover:bg-raised focus:bg-raised"
            >
              <span className="flex items-start gap-2">
                <span className={cn("mt-1 h-1.5 w-1.5 shrink-0 rounded-full", notification.read_at ? "bg-border" : "bg-primary")} aria-hidden />
                <span className="min-w-0">
                  <span className="block truncate font-medium">{notification.title}</span>
                  <span className="mt-0.5 line-clamp-2 block text-[11px] text-muted-foreground">{notification.body}</span>
                  <span className="mt-1 block text-[10px] text-muted-foreground/70">{relativeTime(notification.created_at)}</span>
                </span>
              </span>
            </DropdownMenu.Item>
          ))}
          <DropdownMenu.Separator className="my-1 h-px bg-border" />
          <DropdownMenu.Item asChild>
            <Link to="/notifications" className="block rounded-md px-2 py-2 text-center text-[11px] text-primary no-underline outline-none hover:bg-raised">
              Open notification centre
            </Link>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

function UserMenu() {
  const { user, activeMembership, logout } = useAuth();
  const navigate = useNavigate();
  if (!user) return null;
  const initials = user.full_name
    .split(" ")
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <button className="flex items-center gap-2 rounded-md border border-border bg-surface p-1 pr-2 hover:bg-raised" aria-label="Account menu">
          <span className="flex h-7 w-7 items-center justify-center rounded bg-primary/15 text-[11px] font-semibold text-primary">{initials}</span>
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" aria-hidden />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content sideOffset={6} align="end" className="z-50 min-w-[220px] rounded-lg border border-border bg-surface p-1 shadow-xl">
          <div className="px-2 py-2">
            <p className="truncate text-xs font-medium">{user.full_name}</p>
            <p className="truncate text-[11px] text-muted-foreground">{user.email}</p>
            <p className="mt-1 text-[10px] uppercase tracking-wide text-muted-foreground">{activeMembership ? titleCase(activeMembership.role) : ""}</p>
          </div>
          <DropdownMenu.Separator className="my-1 h-px bg-border" />
          <DropdownMenu.Item asChild>
            <Link to="/settings" className="block rounded-md px-2 py-2 text-xs text-muted no-underline outline-none hover:bg-raised hover:text-foreground">
              Profile &amp; security
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild>
            <Link to="/notifications" className="block rounded-md px-2 py-2 text-xs text-muted no-underline outline-none hover:bg-raised hover:text-foreground">
              Notification preferences
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Separator className="my-1 h-px bg-border" />
          <DropdownMenu.Item
            onSelect={async () => {
              await logout();
              navigate("/login");
            }}
            className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-2 text-xs text-red-300 outline-none hover:bg-red-500/10 focus:bg-red-500/10"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden /> Sign out
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

function SearchBox() {
  const navigate = useNavigate();
  const [value, setValue] = useState("");
  return (
    <form
      className="relative hidden max-w-sm flex-1 md:block"
      onSubmit={(event) => {
        event.preventDefault();
        navigate(`/findings?q=${encodeURIComponent(value)}`);
      }}
      role="search"
    >
      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden />
      <Input
        value={value}
        onChange={(event) => setValue(event.target.value)}
        placeholder="Search findings, CWEs, locations…"
        className="h-9 pl-8 text-xs"
        aria-label="Search findings"
      />
    </form>
  );
}

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { user, activeMembership } = useAuth();
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-border bg-[#070e1b]/95 lg:flex">
        <div className="flex h-16 items-center border-b border-border px-3">
          <Brand />
        </div>
        <NavContent showAdmin />
        <div className="border-t border-border p-3">
          <div className="rounded-md border border-border bg-surface p-2.5">
            <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Plan</p>
            <p className="mt-0.5 text-xs font-medium">{activeMembership?.plan_code ?? "—"}</p>
            <Link to="/billing" className="mt-1 block text-[10px] text-primary no-underline hover:underline">
              Manage subscription →
            </Link>
          </div>
        </div>
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button className="absolute inset-0 bg-black/70" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />
          <aside className="relative flex h-full w-72 flex-col border-r border-border bg-[#070e1b]">
            <div className="flex h-16 items-center justify-between border-b border-border px-3">
              <Brand />
              <Button variant="ghost" size="icon" onClick={() => setMobileOpen(false)} aria-label="Close menu">
                <X className="h-4 w-4" />
              </Button>
            </div>
            <NavContent onNavigate={() => setMobileOpen(false)} showAdmin />
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-2 border-b border-border bg-background/85 px-3 backdrop-blur sm:px-5">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <Menu className="h-5 w-5" />
          </Button>
          <OrgSwitcher />
          <div className="mx-auto hidden flex-1 justify-center px-4 md:flex">
            <SearchBox />
          </div>
          <div className="ml-auto flex items-center gap-2">
            {user?.is_platform_admin ? (
              <span className="hidden rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-amber-300 sm:block">
                Platform admin
              </span>
            ) : null}
            <NotificationsButton />
            <UserMenu />
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1500px] flex-1 px-3 py-5 sm:px-5 lg:px-7">
          <Outlet />
        </main>
        <footer className="border-t border-border px-5 py-3 text-[10px] text-muted-foreground/70">
          VulnX · Findings reflect the checks that were run, not a guarantee of security. Contextual priority scores are not CVSS.
        </footer>
      </div>
    </div>
  );
}

export function AuthShell({ children, title, subtitle }: { children: ReactNode; title: string; subtitle?: string }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1.05fr_1fr]">
      <div className="relative hidden flex-col justify-between overflow-hidden border-r border-border bg-[#060d18] p-10 lg:flex">
        <div className="grid-lines absolute inset-0 opacity-60" aria-hidden />
        <div className="relative">
          <Brand />
        </div>
        <div className="relative max-w-md">
          <p className="text-[11px] font-semibold uppercase tracking-[0.24em] text-primary">Application security, unified</p>
          <h2 className="mt-4 text-3xl font-semibold leading-tight tracking-tight">
            Find vulnerabilities. Understand risks. Fix them before attackers do.
          </h2>
          <p className="mt-4 text-sm leading-relaxed text-muted">
            Web, API, mobile, source and supply-chain testing in one workspace, with evidence-backed findings and a
            remediation workflow your developers will actually use.
          </p>
          <div className="mt-8 grid grid-cols-2 gap-3 text-xs text-muted">
            {[
              ["Verified scope", "Active tests need an approved authorization"],
              ["Evidence first", "Every finding keeps its redacted evidence"],
              ["AI with guardrails", "Grounded answers, no invented results"],
              ["Tenant isolation", "Organization access checked server-side"],
            ].map(([heading, detail]) => (
              <div key={heading} className="rounded-lg border border-border bg-surface/60 p-3">
                <p className="font-medium text-foreground">{heading}</p>
                <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{detail}</p>
              </div>
            ))}
          </div>
        </div>
        <p className="relative text-[10px] text-muted-foreground">A completed assessment does not guarantee that an application is secure.</p>
      </div>
      <div className="flex items-center justify-center px-4 py-10 sm:px-8">
        <div className="w-full max-w-md">
          <div className="mb-8 lg:hidden">
            <Brand />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {subtitle ? <p className="mt-1.5 text-sm text-muted-foreground">{subtitle}</p> : null}
          <div className="mt-7">{children}</div>
        </div>
      </div>
    </div>
  );
}

export function PageLoader({ message = "Loading workspace" }: { message?: string }) {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-sm text-muted-foreground">
      <span className="h-8 w-8 animate-spin rounded-full border-2 border-border border-t-primary" aria-hidden />
      {message}
    </div>
  );
}

export function PageError({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : "Something went wrong while loading this page.";
  return (
    <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-5">
      <p className="text-sm font-medium text-red-300">Could not load this view</p>
      <p className="mt-1 text-xs text-muted">{message}</p>
    </div>
  );
}

export function LastUpdated({ value }: { value: string | null | undefined }) {
  return <span className="text-[10px] text-muted-foreground">Updated {formatDate(value)}</span>;
}
