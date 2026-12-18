"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { endpoints } from "@/lib/endpoints";
import { roleLabel } from "@/lib/format";
import { SessionProvider, useSession } from "@/lib/session";
import { useApi } from "@/lib/useApi";
import { Badge } from "../ui/Badge";
import { cn } from "../ui/cn";
import { ErrorState, LoadingSkeleton } from "../ui/States";
import { NavIcon, type NavIconName } from "./NavIcon";

const NAV: Array<{ href: string; label: string; icon: NavIconName }> = [
  { href: "/", label: "Overview", icon: "overview" },
  { href: "/identities", label: "Identities", icon: "identities" },
  { href: "/groups", label: "Groups", icon: "groups" },
  { href: "/findings", label: "Risk Findings", icon: "findings" },
  { href: "/assessments", label: "Assessments", icon: "assessments" },
  { href: "/reports", label: "Reports", icon: "reports" },
  { href: "/settings", label: "Settings", icon: "settings" },
];

function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}

export function AppShell({ children }: { children: ReactNode }) {
  const { data: me, error, reload } = useApi("me", (signal) => endpoints.me(signal));

  if (error) {
    return (
      <div className="mx-auto max-w-lg p-8">
        <ErrorState error={error} onRetry={reload} title="Could not load your session" />
      </div>
    );
  }
  if (!me) {
    return (
      <div className="mx-auto max-w-lg p-8">
        <LoadingSkeleton rows={3} label="Loading your session" />
      </div>
    );
  }
  return (
    <SessionProvider me={me}>
      <Shell>{children}</Shell>
    </SessionProvider>
  );
}

function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [navOpen, setNavOpen] = useState(false);
  const [lastPath, setLastPath] = useState(pathname);
  if (lastPath !== pathname) {
    setLastPath(pathname);
    setNavOpen(false);
  }
  const { latestAssessment, inProgressAssessment } = useSession();

  return (
    <div className="min-h-screen lg:pl-60">
      <a href="#main" className="sr-only z-50 rounded bg-white px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2">
        Skip to content
      </a>

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-slate-800 bg-slate-900 text-slate-200 lg:translate-x-0",
          navOpen ? "translate-x-0" : "-translate-x-full",
        )}
        aria-label="Main navigation"
      >
        <div className="flex h-14 items-center gap-2 border-b border-slate-800 px-5">
          <svg aria-hidden="true" viewBox="0 0 24 24" className="h-6 w-6 text-accent-500" fill="currentColor">
            <path d="M12 2 4 5v6.1c0 5 3.4 9.4 8 10.9 4.6-1.5 8-5.9 8-10.9V5l-8-3Zm0 5a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm0 13c-2-.7-3.7-2-4.8-3.8.1-1.6 3.2-2.5 4.8-2.5s4.7.9 4.8 2.5C15.7 18 14 19.3 12 20Z" />
          </svg>
          <span className="text-base font-semibold tracking-tight text-white">IdentityOps</span>
          <button type="button" className="ml-auto rounded p-1 text-slate-400 hover:text-white lg:hidden" aria-label="Close navigation" onClick={() => setNavOpen(false)}>
            <svg aria-hidden="true" viewBox="0 0 16 16" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="m4 4 8 8M12 4l-8 8" strokeLinecap="round" />
            </svg>
          </button>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 py-4">
          <ul className="space-y-1">
            {NAV.map((item) => {
              const active = isActive(pathname, item.href);
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium",
                      active ? "bg-slate-800 text-white" : "text-slate-300 hover:bg-slate-800/60 hover:text-white",
                    )}
                  >
                    <NavIcon name={item.icon} className={cn("h-4 w-4", active ? "text-accent-500" : "text-slate-400")} />
                    {item.label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
        <p className="border-t border-slate-800 px-5 py-3 text-xs leading-relaxed text-slate-400">
          Read-only assessment. IdentityOps never changes Active Directory.
        </p>
      </aside>
      {navOpen ? <div className="fixed inset-0 z-30 bg-slate-900/40 lg:hidden" aria-hidden="true" onClick={() => setNavOpen(false)} /> : null}

      {/* Top bar */}
      <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-slate-200 bg-white/95 px-4 backdrop-blur sm:px-6">
        <button type="button" className="rounded p-1.5 text-slate-600 hover:bg-slate-100 lg:hidden" aria-label="Open navigation" aria-expanded={navOpen} onClick={() => setNavOpen(true)}>
          <svg aria-hidden="true" viewBox="0 0 16 16" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M2 4h12M2 8h12M2 12h12" strokeLinecap="round" />
          </svg>
        </button>
        <TenantLabel />
        <div className="ml-auto">
          <UserMenu />
        </div>
      </header>

      {latestAssessment?.is_synthetic ? <SyntheticBanner /> : null}
      {inProgressAssessment ? (
        <div role="status" className="border-b border-sky-200 bg-sky-50 px-4 py-2 text-sm text-sky-950 sm:px-6">
          <span className="font-semibold">Assessment in progress.</span> &ldquo;{inProgressAssessment.name}&rdquo; is being processed. Pages show the previous completed assessment until it finishes.
        </div>
      ) : null}

      <main id="main" className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        {children}
      </main>
    </div>
  );
}

function TenantLabel() {
  const { me } = useSession();
  return (
    <div className="min-w-0">
      <p className="text-xs text-slate-500">Organisation</p>
      <p className="truncate text-sm font-semibold text-slate-900" title={me.tenant.slug}>
        {me.tenant.name}
      </p>
    </div>
  );
}

export function SyntheticBanner() {
  return (
    <div role="note" className="border-b border-amber-300 bg-amber-50 px-4 py-2 text-sm text-amber-950 sm:px-6">
      <span className="font-semibold">Synthetic demo data.</span> The current assessment was generated by the demo generator. It does not describe a real directory.
    </div>
  );
}

function UserMenu() {
  const { me } = useSession();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const logout = async () => {
    setBusy(true);
    try {
      await endpoints.logout();
    } catch {
      /* session may already be gone; go to login regardless */
    }
    // Full page load on purpose: drops every piece of in-memory client state of the old session.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    window.location.assign("/login");
  };

  const initials = me.full_name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join("");

  return (
    <div ref={rootRef} className="relative">
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Account menu for ${me.full_name}`}
        onClick={() => setOpen((o) => !o)}
        className="flex items-center gap-2 rounded-md px-2 py-1 hover:bg-slate-100"
      >
        <span aria-hidden="true" className="flex h-8 w-8 items-center justify-center rounded-full bg-accent-100 text-xs font-semibold text-accent-800">
          {initials || "?"}
        </span>
        <span className="hidden text-left sm:block">
          <span className="block max-w-48 truncate text-sm font-medium text-slate-900">{me.full_name}</span>
          <span className="block text-xs text-slate-500">{roleLabel(me.role)}</span>
        </span>
      </button>
      {open ? (
        <div role="menu" className="absolute right-0 z-30 mt-2 w-64 rounded-md border border-slate-200 bg-white p-1 shadow-lg">
          <div className="border-b border-slate-100 px-3 py-2">
            <p className="truncate text-sm font-medium text-slate-900">{me.full_name}</p>
            <p className="truncate text-xs text-slate-500">{me.email}</p>
            <Badge tone="accent" className="mt-1.5">
              {roleLabel(me.role)}
            </Badge>
          </div>
          <Link role="menuitem" href="/settings" onClick={() => setOpen(false)} className="block rounded px-3 py-2 text-sm text-slate-700 hover:bg-slate-50">
            Profile &amp; settings
          </Link>
          <button role="menuitem" type="button" onClick={logout} disabled={busy} className="block w-full rounded px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-50 disabled:opacity-50">
            {busy ? "Signing out…" : "Sign out"}
          </button>
        </div>
      ) : null}
    </div>
  );
}
