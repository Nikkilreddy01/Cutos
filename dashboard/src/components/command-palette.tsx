"use client";

import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import {
  Activity,
  Bell,
  Bot,
  Brain,
  Briefcase,
  Database,
  FileSearch,
  FileText,
  Globe,
  LayoutDashboard,
  Moon,
  Radio,
  Search,
  Settings,
  Shield,
  Sun,
  Wrench,
} from "lucide-react";

interface PaletteItem {
  id: string;
  label: string;
  group: "Navigate" | "Actions";
  keywords: string;
  icon: React.ElementType;
  run: () => void;
}

export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const router = useRouter();
  const { theme, setTheme } = useTheme();

  const items = useMemo<PaletteItem[]>(() => {
    const go = (href: string) => () => {
      setOpen(false);
      setQuery("");
      router.push(href);
    };
    return [
      { id: "dashboard", label: "Dashboard", group: "Navigate", keywords: "home overview kpi", icon: LayoutDashboard, run: go("/dashboard") },
      { id: "live-feed", label: "Live Feed", group: "Navigate", keywords: "stream realtime events", icon: Radio, run: go("/live-feed") },
      { id: "alerts", label: "Alerts", group: "Navigate", keywords: "triage queue severity", icon: Bell, run: go("/alerts") },
      { id: "cases", label: "Cases & Routing", group: "Navigate", keywords: "incident sla assignment maintenance", icon: Briefcase, run: go("/cases") },
      { id: "investigations", label: "Investigations", group: "Navigate", keywords: "hunter verifier replay", icon: FileSearch, run: go("/investigations") },
      { id: "search", label: "Event Search", group: "Navigate", keywords: "sql hybrid token query export", icon: Search, run: go("/search") },
      { id: "rules", label: "Detection Rules & Logtest", group: "Navigate", keywords: "sigma override sandbox", icon: Shield, run: go("/rules") },
      { id: "threat-intel", label: "Threat Intelligence", group: "Navigate", keywords: "ioc stix taxii misp", icon: Globe, run: go("/threat-intel") },
      { id: "ai-agents", label: "AI Agents", group: "Navigate", keywords: "triage hunter verifier", icon: Bot, run: go("/ai-agents") },
      { id: "explainability", label: "Explainability", group: "Navigate", keywords: "shap xai model", icon: Brain, run: go("/explainability") },
      { id: "evidence", label: "Chain of Custody", group: "Navigate", keywords: "merkle integrity anchor", icon: Shield, run: go("/evidence") },
      { id: "reports", label: "Reports", group: "Navigate", keywords: "compliance pdf markdown", icon: FileText, run: go("/reports") },
      { id: "platform", label: "Platform Ops & Storage", group: "Navigate", keywords: "clickhouse partitions connectors decoders syslog dlq backup handoff watchlist", icon: Database, run: go("/platform") },
      { id: "studio", label: "Studio & Sensor Integrations", group: "Navigate", keywords: "sql devtools builder users dls fls fim cve yara suricata zeek ja4 merge i18n", icon: Wrench, run: go("/studio") },
      { id: "tools", label: "Tools & Audit", group: "Navigate", keywords: "decoder base64 jwt audit api keys rbac saved searches", icon: Wrench, run: go("/tools") },
      { id: "system", label: "System Health", group: "Navigate", keywords: "redpanda clickhouse vector prometheus", icon: Activity, run: go("/system") },
      { id: "settings", label: "Settings", group: "Navigate", keywords: "config auth oidc", icon: Settings, run: go("/settings") },
      {
        id: "toggle-theme",
        label: theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme",
        group: "Actions",
        keywords: "dark light mode appearance",
        icon: theme === "dark" ? Sun : Moon,
        run: () => {
          setTheme(theme === "dark" ? "light" : "dark");
          setOpen(false);
          setQuery("");
        },
      },
    ];
  }, [router, setTheme, theme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q),
    );
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((prev) => !prev);
      } else if (e.key === "Escape" && open) {
        e.preventDefault();
        setOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 pt-[14vh] backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={() => setOpen(false)}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-lg border border-border bg-card shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-border px-3 py-2.5">
          <Search className="h-4 w-4 text-muted-foreground" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
              } else if (e.key === "Enter" && filtered[activeIndex]) {
                e.preventDefault();
                filtered[activeIndex].run();
              }
            }}
            placeholder="Jump to page or action…"
            className="w-full bg-transparent text-sm text-foreground outline-none placeholder:text-muted-foreground"
            aria-label="Search commands"
          />
          <kbd className="rounded border border-border bg-muted px-1.5 py-0.5 text-2xs text-muted-foreground">
            ESC
          </kbd>
        </div>
        <div className="max-h-80 overflow-y-auto p-1.5" role="listbox">
          {filtered.length === 0 ? (
            <div className="px-3 py-6 text-center text-xs text-muted-foreground">
              No matching pages or actions.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={active}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.run}
                  className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm transition-colors ${
                    active ? "bg-primary/10 text-primary" : "text-foreground hover:bg-muted"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0 opacity-80" />
                  <span className="flex-1 truncate">{item.label}</span>
                  <span className="text-2xs uppercase tracking-wider text-muted-foreground">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
