"use client";

import React, { useState, useRef, useEffect } from "react";
import { useTheme } from "next-themes";
import { usePathname, useRouter } from "next/navigation";
import {
  Search,
  Bell,
  Sun,
  Moon,
  User,
  Command,
  AlertTriangle,
  Clock,
  ExternalLink,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  TooltipProvider,
} from "@/components/ui/tooltip";
import { Badge } from "@/components/ui/badge";
import { usePolling } from "@/hooks/use-polling";
import { timeAgo } from "@/lib/utils";

const PAGE_TITLES: Record<string, string> = {
  "/dashboard": "CLIF Dashboard",
  "/live-feed": "Live Event Feed",
  "/alerts": "Alert Management",
  "/investigations": "Investigations",
  "/search": "Event Search",
  "/threat-intel": "Threat Intelligence",
  "/ai-agents": "AI Systems",
  "/explainability": "Explainability & XAI",
  "/chat": "CLIF AI Chat",
  "/evidence": "Chain of Custody",
  "/reports": "Reports",
  "/system": "System Health",
  "/settings": "Settings",
  "/attack-graph": "Attack Graph",
};

interface AlertSummary {
  id: string;
  title: string;
  severity: number;
  timestamp: string;
}

interface AlertsData {
  alerts: AlertSummary[];
  critical: number;
  high: number;
}

export function TopBar() {
  const { theme, setTheme } = useTheme();
  const pathname = usePathname();
  const router = useRouter();
  const [searchOpen, setSearchOpen] = useState(false);
  const [bellOpen, setBellOpen] = useState(false);
  const bellRef = useRef<HTMLDivElement>(null);
  const { data: alertData } = usePolling<AlertsData>("/api/alerts", 15000);

  const recentAlerts = (alertData?.alerts || []).slice(0, 5);
  const critCount = alertData?.critical || 0;
  const highCount = alertData?.high || 0;
  const bellCount = Math.min(critCount + highCount, 99);

  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (bellRef.current && !bellRef.current.contains(e.target as Node)) {
        setBellOpen(false);
      }
    }
    if (bellOpen) document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [bellOpen]);

  const pageTitle =
    Object.entries(PAGE_TITLES).find(([path]) =>
      pathname.startsWith(path)
    )?.[1] ?? "CLIF NEXUS";

  return (
    <TooltipProvider delayDuration={0}>
      <header className="clif-topbar flex items-center justify-between border-b border-border bg-card/80 px-4 backdrop-blur-sm">
        {/* Left: page title */}
        <div className="flex items-center gap-3">
          <h1 className="text-sm font-semibold text-foreground">{pageTitle}</h1>
          <div className="hidden items-center gap-1 rounded border border-border px-1.5 py-0.5 text-2xs text-muted-foreground sm:flex">
            <div className="status-dot status-dot-online h-1.5 w-1.5" />
            <span>LIVE</span>
          </div>
        </div>

        {/* Right: actions */}
        <div className="flex items-center gap-1">
          {/* Search */}
          {searchOpen ? (
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Search events, investigations..."
                className="h-7 w-64 pl-8 text-xs"
                autoFocus
                onBlur={() => setSearchOpen(false)}
                onKeyDown={(e) => e.key === "Escape" && setSearchOpen(false)}
              />
              <kbd className="absolute right-2 top-1/2 -translate-y-1/2 rounded border border-border bg-muted px-1 text-2xs text-muted-foreground">
                ESC
              </kbd>
            </div>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  onClick={() => setSearchOpen(true)}
                >
                  <Search className="h-3.5 w-3.5" />
                </Button>
              </TooltipTrigger>
              <TooltipContent>
                <div className="flex items-center gap-1">
                  Search <kbd className="rounded border px-1 text-2xs"><Command className="inline h-2.5 w-2.5" />K</kbd>
                </div>
              </TooltipContent>
            </Tooltip>
          )}

          {/* Notifications */}
          <div className="relative" ref={bellRef}>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  className="relative"
                  onClick={() => setBellOpen((v) => !v)}
                >
                  <Bell className="h-3.5 w-3.5" />
                  {bellCount > 0 && (
                    <span className="absolute -right-0.5 -top-0.5 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-destructive text-2xs text-white">
                      {bellCount > 9 ? "9+" : bellCount}
                    </span>
                  )}
                </Button>
              </TooltipTrigger>
              {!bellOpen && <TooltipContent>Notifications</TooltipContent>}
            </Tooltip>

            {bellOpen && (
              <div className="absolute right-0 top-full z-50 mt-1.5 w-80 rounded-lg border border-border bg-card shadow-lg">
                <div className="flex items-center justify-between border-b border-border px-3 py-2">
                  <span className="text-xs font-semibold text-foreground">Recent Alerts</span>
                  <div className="flex gap-1">
                    {critCount > 0 && <Badge variant="critical" className="text-2xs">{critCount} Critical</Badge>}
                    {highCount > 0 && <Badge variant="high" className="text-2xs">{highCount} High</Badge>}
                  </div>
                </div>
                <div className="max-h-72 overflow-y-auto">
                  {recentAlerts.length === 0 ? (
                    <div className="flex h-20 items-center justify-center text-xs text-muted-foreground">
                      No recent alerts
                    </div>
                  ) : (
                    recentAlerts.map((a) => (
                      <button
                        key={a.id}
                        className="flex w-full items-start gap-2.5 px-3 py-2.5 text-left hover:bg-muted/50 transition-colors border-b border-border/50 last:border-0"
                        onClick={() => { setBellOpen(false); router.push("/alerts"); }}
                      >
                        <AlertTriangle className={`h-3.5 w-3.5 mt-0.5 shrink-0 ${a.severity >= 4 ? "text-destructive" : a.severity >= 3 ? "text-orange-500" : "text-amber-500"}`} />
                        <div className="min-w-0 flex-1">
                          <p className="text-xs text-foreground truncate">{a.title}</p>
                          <p className="text-2xs text-muted-foreground mt-0.5 flex items-center gap-1">
                            <Clock className="h-2.5 w-2.5" />
                            {timeAgo(a.timestamp)}
                          </p>
                        </div>
                      </button>
                    ))
                  )}
                </div>
                <button
                  className="flex w-full items-center justify-center gap-1.5 border-t border-border px-3 py-2 text-xs font-medium text-primary hover:bg-muted/50 transition-colors"
                  onClick={() => { setBellOpen(false); router.push("/alerts"); }}
                >
                  View all alerts <ExternalLink className="h-3 w-3" />
                </button>
              </div>
            )}
          </div>

          {/* Theme toggle */}
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              >
                <Sun className="h-3.5 w-3.5 rotate-0 scale-100 transition-all dark:-rotate-90 dark:scale-0" />
                <Moon className="absolute h-3.5 w-3.5 rotate-90 scale-0 transition-all dark:rotate-0 dark:scale-100" />
              </Button>
            </TooltipTrigger>
            <TooltipContent>Toggle theme</TooltipContent>
          </Tooltip>

          {/* User avatar */}
          <Button variant="ghost" size="icon-sm" className="ml-1">
            <div className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-primary">
              <User className="h-3.5 w-3.5" />
            </div>
          </Button>
        </div>
      </header>
    </TooltipProvider>
  );
}
