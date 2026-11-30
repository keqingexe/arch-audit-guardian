import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  Terminal,
  Cpu,
  Network,
  Server,
  LayoutDashboard,
  Copy,
  Check,
  Download,
  Play,
  Activity,
  HardDrive,
  Ban,
  XCircle,
  FileWarning,
  History,
  Globe,
  ChevronDown,
  Sliders,
  Box,
  Bell,
  EyeOff,
  RotateCcw,
  TrendingUp,
  TrendingDown,
} from "lucide-react";
import { translations, languageNames, Lang } from "./i18n";
import { getFullUiTranslations, getLocalizedAuditText, getLocalizedStatus } from "./i18nFull";
import "./App.css";

interface AuditItem {
  id: string;
  category: string;
  title: string;
  status: string;
  status_key: string;
  status_arg?: string | null;
  risk: "SAFE" | "LOW" | "MEDIUM" | "HIGH";
  penalty: number;
  description: string;
  fix_command?: string;
  fix_id?: string;
}

interface PortInfo {
  protocol: string;
  port: string;
  address: string;
  process: string;
  pid?: string;
}

interface SuidBinary {
  path: string;
  perm_type: string;
  mode: string;
  is_unusual: boolean;
}

interface FailedLoginEvent {
  timestamp: string;
  service: string;
  message: string;
}

interface SystemdServiceScore {
  unit: string;
  exposure: number;
  predicate: string;
  is_system_hardware: boolean;
}

interface SystemMetrics {
  hostname: string;
  kernel: string;
  uptime: string;
  memory_used_mb: number;
  memory_total_mb: number;
  total_packages: number;
  active_firewall: string;
}

interface ScanHistoryEntry {
  timestamp: string;
  score: number;
  high_count: number;
  medium_count: number;
  open_ports_count: number;
  cve_status: string;
}

interface IgnoreList {
  ports: string[];
  suid_paths: string[];
  audit_ids: string[];
}

interface SysctlSetting {
  key: string;
  target_value: string;
  current_value: string;
  description: string;
}

interface HardeningProfile {
  id: string;
  name: string;
  description: string;
  settings: SysctlSetting[];
}

interface AuditReport {
  score: number;
  score_delta?: number | null;
  metrics: SystemMetrics;
  items: AuditItem[];
  open_ports: PortInfo[];
  suid_binaries: SuidBinary[];
  failed_logins: FailedLoginEvent[];
  systemd_services: SystemdServiceScore[];
  ignored: IgnoreList;
  history: ScanHistoryEntry[];
  timer_enabled: boolean;
}

type TabType = "overview" | "network" | "kernel" | "suid" | "services" | "hardening" | "history" | "logs";

export default function App() {
  const [report, setReport] = useState<AuditReport | null>(null);
  const [profiles, setProfiles] = useState<HardeningProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [applyingProfile, setApplyingProfile] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabType>("overview");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [closingPort, setClosingPort] = useState<string | null>(null);
  const [lang, setLang] = useState<Lang>("tr");
  const [langMenuOpen, setLangMenuOpen] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [hideSystemHw, setHideSystemHw] = useState(true);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const exportRef = useRef<HTMLDivElement>(null);

  const t = translations[lang];
  const tx = getFullUiTranslations(lang);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  };

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
        setLangMenuOpen(false);
      }
      if (exportRef.current && !exportRef.current.contains(event.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  useEffect(() => {
    let frames = 0;
    const startTime = performance.now();
    let rafId: number;

    const syncRefreshRate = (now: number) => {
      frames++;
      const elapsed = now - startTime;
      if (elapsed >= 500) {
        const detectedHz = Math.round((frames * 1000) / elapsed);
        const targetHz = detectedHz >= 200 ? 300 : detectedHz >= 100 ? 144 : 60;
        const transitionSpeed = targetHz >= 240 ? "110ms" : targetHz >= 120 ? "140ms" : "180ms";
        document.documentElement.style.setProperty("--ui-transition-speed", transitionSpeed);
        return;
      }
      rafId = requestAnimationFrame(syncRefreshRate);
    };

    rafId = requestAnimationFrame(syncRefreshRate);
    return () => cancelAnimationFrame(rafId);
  }, []);

  const runAudit = async () => {
    setLoading(true);
    try {
      const [data, profs] = await Promise.all([
        invoke<AuditReport>("run_system_audit"),
        invoke<HardeningProfile[]>("get_hardening_profiles"),
      ]);
      setReport(data);
      setProfiles(profs);
    } catch (err) {
      console.error(err);
      showToast(`Error: ${err}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runAudit();
  }, []);

  const handleCopy = (id: string, cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedId(id);
    showToast(t.copiedToast);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleFixAction = async (item: AuditItem) => {
    if (!item.fix_id) {
      if (item.fix_command) handleCopy(item.id, item.fix_command);
      return;
    }
    try {
      const res = await invoke<string>("execute_fix_action", { fixId: item.fix_id });
      showToast(res);
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    }
  };

  const handleClosePort = async (p: PortInfo, mode: "ufw" | "kill") => {
    const key = `${p.protocol}-${p.port}-${mode}`;
    setClosingPort(key);
    try {
      const res = await invoke<string>("close_port", {
        port: p.port,
        protocol: p.protocol,
        pid: p.pid ?? null,
        mode,
      });
      showToast(res);
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    } finally {
      setClosingPort(null);
    }
  };

  const handleToggleIgnore = async (kind: "port" | "suid" | "audit", value: string) => {
    try {
      await invoke<IgnoreList>("toggle_ignore", { kind, value });
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    }
  };

  const handleApplyProfile = async (profileId: string) => {
    setApplyingProfile(profileId);
    try {
      const res = await invoke<string>("apply_hardening_profile", { profileId });
      showToast(res);
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    } finally {
      setApplyingProfile(null);
    }
  };

  const handleRollbackSysctl = async () => {
    try {
      const res = await invoke<string>("rollback_hardening_sysctl");
      showToast(res);
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    }
  };

  const handleToggleMonitor = async () => {
    if (!report) return;
    try {
      const res = await invoke<string>("toggle_background_monitor", {
        enable: !report.timer_enabled,
        intervalHours: 6,
      });
      showToast(res);
      await runAudit();
    } catch (err) {
      showToast(`Error: ${err}`);
    }
  };

  const handleExport = async (format: "json" | "markdown" | "html") => {
    if (!report) return;
    setExportMenuOpen(false);
    try {
      const content = await invoke<string>("export_report", { report, format });
      const mime =
        format === "html" ? "text/html" : format === "markdown" ? "text/markdown" : "application/json";
      const ext = format === "markdown" ? "md" : format;
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `arch-audit-${report.metrics.hostname}-${new Date().toISOString().slice(0, 10)}.${ext}`;
      a.click();
      showToast(t.reportToast);
    } catch (err) {
      showToast(`Error: ${err}`);
    }
  };

  const score = report?.score ?? 0;
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const getScoreTheme = (s: number) => {
    if (s >= 80)
      return {
        stroke: "#10b981",
        text: "text-emerald-400",
        glow: "drop-shadow-[0_0_15px_rgba(16,185,129,0.4)]",
        label: t.scoreLabelExcellent,
      };
    if (s >= 50)
      return {
        stroke: "#f59e0b",
        text: "text-amber-400",
        glow: "drop-shadow-[0_0_15px_rgba(245,158,11,0.4)]",
        label: t.scoreLabelMedium,
      };
    return {
      stroke: "#f43f5e",
      text: "text-rose-500",
      glow: "drop-shadow-[0_0_15px_rgba(244,63,94,0.4)]",
      label: t.scoreLabelCritical,
    };
  };

  const theme = getScoreTheme(score);

  const filteredItems =
    report?.items.filter((item) => {
      if (activeTab === "overview") return true;
      if (activeTab === "network") return item.category === "network";
      if (activeTab === "kernel") return item.category === "kernel";
      if (activeTab === "suid") return item.id === "suid_audit";
      return false;
    }) ?? [];

  const getBadgeStyle = (risk: string) => {
    switch (risk) {
      case "SAFE":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/25";
      case "MEDIUM":
        return "bg-amber-500/10 text-amber-400 border-amber-500/25";
      case "HIGH":
        return "bg-rose-500/10 text-rose-400 border-rose-500/25";
      default:
        return "bg-zinc-800/80 text-zinc-400 border-zinc-700";
    }
  };

  const unusualSuidCount =
    report?.suid_binaries.filter((s) => s.is_unusual && !report.ignored.suid_paths.includes(s.path)).length ?? 0;

  return (
    <div className="flex h-screen bg-[#07080a] text-zinc-100 overflow-hidden font-sans selection:bg-cyan-500/30">
      {/* Sol Sidebar */}
      <aside className="w-64 bg-[#0b0d11] border-r border-white/[0.06] flex flex-col justify-between shrink-0 gpu-layer">
        <div className="overflow-y-auto">
          <div className="p-5 border-b border-white/[0.06] flex items-center gap-3">
            <svg className="w-9 h-9 shrink-0 drop-shadow-[0_0_12px_rgba(6,182,212,0.3)]" viewBox="0 0 512 512">
              <defs>
                <linearGradient id="logoGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#06b6d4" />
                  <stop offset="100%" stopColor="#3b82f6" />
                </linearGradient>
              </defs>
              <rect width="512" height="512" rx="112" fill="#0d1323" stroke="rgba(6,182,212,0.3)" strokeWidth="14" />
              <path
                d="M256 76 L404 136 V248 C404 348 340 430 256 460 C172 430 108 348 108 248 V136 Z"
                fill="none"
                stroke="url(#logoGrad)"
                strokeWidth="26"
                strokeLinejoin="round"
              />
              <path d="M256 170 L312 314 H280 L256 246 L232 314 H200 Z" fill="url(#logoGrad)" />
              <circle cx="256" cy="340" r="14" fill="#10b981" />
            </svg>
            <div>
              <h1 className="text-sm font-bold tracking-wide text-white">ARCH GUARDIAN</h1>
              <span className="text-[10px] font-mono uppercase tracking-widest text-cyan-400/80">{t.subtitle}</span>
            </div>
          </div>

          <nav className="p-3 space-y-1">
            {[
              { id: "overview", label: t.navOverview, icon: LayoutDashboard },
              { id: "network", label: t.navNetwork, icon: Network, badge: report?.open_ports.length },
              { id: "kernel", label: t.navKernel, icon: Cpu },
              { id: "hardening", label: tx.navHardening, icon: Sliders },
              { id: "services", label: tx.navServices, icon: Box, badge: report?.systemd_services.filter((s) => !s.is_system_hardware && s.exposure >= 9.0).length },
              { id: "suid", label: t.navSuid, icon: FileWarning, badge: unusualSuidCount },
              { id: "logs", label: t.navLogs, icon: History, badge: report?.failed_logins.length },
              { id: "history", label: tx.navHistory, icon: Bell },
            ].map((nav) => {
              const Icon = nav.icon;
              const active = activeTab === nav.id;
              return (
                <button
                  key={nav.id}
                  onClick={() => setActiveTab(nav.id as TabType)}
                  style={{ transitionDuration: "var(--ui-transition-speed, 120ms)" }}
                  className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-medium transition-all cursor-pointer ${
                    active
                      ? "bg-gradient-to-r from-cyan-500/15 to-transparent text-cyan-300 border border-cyan-500/20 shadow-sm"
                      : "text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03]"
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <Icon className={`w-4 h-4 ${active ? "text-cyan-400" : "text-zinc-500"}`} />
                    <span>{nav.label}</span>
                  </div>
                  {nav.badge !== undefined && nav.badge > 0 && (
                    <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-md bg-amber-500/15 text-amber-400 border border-amber-500/25">
                      {nav.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {report && (
          <div className="p-4 m-3 rounded-xl bg-white/[0.02] border border-white/[0.06] space-y-2.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-zinc-500 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-cyan-500" /> {t.host}
              </span>
              <span className="font-mono text-zinc-300 truncate max-w-[110px]">{report.metrics.hostname}</span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-zinc-500 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-emerald-500" /> {t.uptime}
              </span>
              <span className="font-mono text-zinc-300">{report.metrics.uptime}</span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-zinc-500">{tx.firewallLabel}</span>
              <span className="font-mono text-cyan-400">{report.metrics.active_firewall}</span>
            </div>
            <div>
              <div className="flex items-center justify-between text-[11px] mb-1">
                <span className="text-zinc-500 flex items-center gap-1.5">
                  <HardDrive className="w-3.5 h-3.5 text-purple-400" /> {t.memory}
                </span>
                <span className="font-mono text-zinc-400">
                  {(report.metrics.memory_used_mb / 1024).toFixed(1)} /{" "}
                  {(report.metrics.memory_total_mb / 1024).toFixed(1)} GB
                </span>
              </div>
              <div className="w-full h-1.5 bg-zinc-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-cyan-500 to-purple-500 rounded-full"
                  style={{
                    width: `${Math.min((report.metrics.memory_used_mb / Math.max(report.metrics.memory_total_mb, 1)) * 100, 100)}%`,
                  }}
                />
              </div>
            </div>
          </div>
        )}
      </aside>

      {/* Ana İçerik Alanı */}
      <main className="flex-1 flex flex-col overflow-hidden bg-[radial-gradient(ellipse_at_top_right,_var(--tw-gradient-stops))] from-cyan-950/15 via-[#07080a] to-[#07080a] gpu-layer">
        <header className="h-16 px-6 border-b border-white/[0.06] flex items-center justify-between shrink-0 backdrop-blur-md bg-[#07080a]/70 relative z-30">
          <div className="flex items-center gap-3">
            <span className="px-2.5 py-1 rounded-md bg-white/[0.04] border border-white/[0.08] text-[11px] font-mono text-zinc-300">
              Kernel: {report?.metrics.kernel || "..."}
            </span>
            <span className="px-2.5 py-1 rounded-md bg-white/[0.04] border border-white/[0.08] text-[11px] font-mono text-zinc-400">
              {report?.metrics.total_packages || 0} {t.packagesInstalled}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="relative" ref={dropdownRef}>
              <button
                onClick={() => setLangMenuOpen(!langMenuOpen)}
                className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#11141c] hover:bg-[#161a24] border border-white/[0.08] text-zinc-200 text-xs font-medium transition cursor-pointer"
              >
                <Globe className="w-3.5 h-3.5 text-cyan-400" />
                <span>{languageNames[lang]}</span>
                <span className="text-[10px] font-mono text-zinc-500 uppercase">({lang})</span>
                <ChevronDown className={`w-3.5 h-3.5 text-zinc-400 transition-transform ${langMenuOpen ? "rotate-180" : ""}`} />
              </button>

              {langMenuOpen && (
                <div className="absolute right-0 mt-2 w-44 rounded-xl bg-[#0e1118] border border-white/[0.1] shadow-[0_10px_40px_rgba(0,0,0,0.8)] py-1.5 z-50 backdrop-blur-xl">
                  {(Object.keys(languageNames) as Lang[]).map((code) => (
                    <button
                      key={code}
                      onClick={() => {
                        setLang(code);
                        setLangMenuOpen(false);
                      }}
                      className={`w-full flex items-center justify-between px-3.5 py-2 text-xs transition cursor-pointer ${
                        lang === code
                          ? "bg-cyan-500/15 text-cyan-300 font-semibold"
                          : "text-zinc-300 hover:bg-white/[0.05] hover:text-white"
                      }`}
                    >
                      <span>{languageNames[code]}</span>
                      <span className="text-[10px] font-mono text-zinc-500 uppercase">{code}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="relative" ref={exportRef}>
              <button
                onClick={() => setExportMenuOpen(!exportMenuOpen)}
                className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-zinc-300 text-xs font-medium transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-zinc-400" />
                {t.downloadReport}
                <ChevronDown className="w-3 h-3 text-zinc-400" />
              </button>
              {exportMenuOpen && (
                <div className="absolute right-0 mt-2 w-36 rounded-xl bg-[#0e1118] border border-white/[0.1] shadow-2xl py-1.5 z-50">
                  <button onClick={() => handleExport("json")} className="w-full text-left px-3.5 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] cursor-pointer">
                    {tx.exportJson}
                  </button>
                  <button onClick={() => handleExport("markdown")} className="w-full text-left px-3.5 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] cursor-pointer">
                    {tx.exportMd}
                  </button>
                  <button onClick={() => handleExport("html")} className="w-full text-left px-3.5 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] cursor-pointer">
                    {tx.exportHtml}
                  </button>
                </div>
              )}
            </div>

            <button
              onClick={runAudit}
              disabled={loading}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 text-white text-xs font-semibold shadow-[0_0_20px_rgba(6,182,212,0.25)] transition cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              {loading ? t.scanning : t.scanSystem}
            </button>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-6 space-y-6 gpu-layer">
          {!report && loading && (
            <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-8 flex items-center gap-4">
              <RefreshCw className="w-6 h-6 text-cyan-400 animate-spin shrink-0" />
              <div>
                <h2 className="text-sm font-bold text-white">{tx.loadingTitle}</h2>
                <p className="text-xs text-zinc-400 mt-1">{tx.loadingDesc}</p>
              </div>
            </div>
          )}
          {report && (
            <>
              {/* Üst KPI Kartları */}
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
                <div className="xl:col-span-4 bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex items-center gap-6">
                  <div className="relative w-32 h-32 flex items-center justify-center shrink-0">
                    <svg className={`w-32 h-32 -rotate-90 ${theme.glow}`} viewBox="0 0 128 128">
                      <circle cx="64" cy="64" r={radius} stroke="rgba(255,255,255,0.06)" strokeWidth="9" fill="transparent" />
                      <circle
                        cx="64"
                        cy="64"
                        r={radius}
                        stroke={theme.stroke}
                        strokeWidth="9"
                        fill="transparent"
                        strokeDasharray={circumference}
                        strokeDashoffset={strokeDashoffset}
                        strokeLinecap="round"
                        className="transition-all duration-500 ease-out"
                      />
                    </svg>
                    <div className="absolute inset-0 flex flex-col items-center justify-center">
                      <span className={`text-3xl font-black tracking-tight ${theme.text}`}>{score}</span>
                      <span className="text-[10px] font-mono text-zinc-500">/ 100</span>
                    </div>
                  </div>

                  <div>
                    <div className="flex items-center gap-2">
                      <span className={`text-[10px] font-mono font-bold tracking-widest px-2 py-0.5 rounded bg-white/[0.05] ${theme.text}`}>
                        {theme.label}
                      </span>
                      {report.score_delta !== null && report.score_delta !== undefined && report.score_delta !== 0 && (
                        <span
                          className={`inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded ${
                            report.score_delta > 0 ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"
                          }`}
                        >
                          {report.score_delta > 0 ? <TrendingUp className="w-3 h-3" /> : <TrendingDown className="w-3 h-3" />}
                          {report.score_delta > 0 ? `+${report.score_delta}` : report.score_delta} {tx.scoreTrend}
                        </span>
                      )}
                    </div>
                    <h2 className="text-base font-bold text-white mt-2">{t.securityIndex}</h2>
                    <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                      {report.items.filter((i) => i.risk !== "SAFE" && !report.ignored.audit_ids.includes(i.id)).length}{" "}
                      {t.improvementsFound}
                    </p>
                  </div>
                </div>

                <div className="xl:col-span-8 grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex flex-col justify-between">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-zinc-400 font-medium">{t.openPortsCard}</span>
                      <div className="p-2 rounded-lg bg-amber-500/10 text-amber-400">
                        <Network className="w-4 h-4" />
                      </div>
                    </div>
                    <div className="mt-4">
                      <span className="text-2xl font-bold text-white">{report.open_ports.length}</span>
                      <p className="text-[11px] text-zinc-500 mt-1">{t.openPortsSub}</p>
                    </div>
                  </div>

                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex flex-col justify-between">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-zinc-400 font-medium">{t.suidCard}</span>
                      <div className="p-2 rounded-lg bg-purple-500/10 text-purple-400">
                        <FileWarning className="w-4 h-4" />
                      </div>
                    </div>
                    <div className="mt-4">
                      <span className="text-2xl font-bold text-white">
                        {unusualSuidCount} <span className="text-sm font-normal text-zinc-500">/ {report.suid_binaries.length}</span>
                      </span>
                      <p className="text-[11px] text-zinc-500 mt-1">{t.suidSub}</p>
                    </div>
                  </div>

                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex flex-col justify-between">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-zinc-400 font-medium">{t.failedLoginsCard}</span>
                      <div className="p-2 rounded-lg bg-rose-500/10 text-rose-400">
                        <History className="w-4 h-4" />
                      </div>
                    </div>
                    <div className="mt-4">
                      <span className="text-2xl font-bold text-white">{report.failed_logins.length}</span>
                      <p className="text-[11px] text-zinc-500 mt-1">{t.failedLoginsSub}</p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Denetim Bulguları */}
              {(activeTab === "overview" || activeTab === "network" || activeTab === "kernel" || activeTab === "suid") && (
                <div>
                  <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400 mb-3">
                    {t.findingsHeader} ({filteredItems.length})
                  </h3>
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
                    {filteredItems.map((item) => {
                      const localized = getLocalizedAuditText(
                        lang,
                        item.id,
                        item.status_key,
                        item.title,
                        item.description
                      );
                      const displayTitle = localized.title;
                      const displayDesc = localized.desc;
                      const displayStatus = getLocalizedStatus(lang, item.status_key, item.status_arg, item.status);
                      const isIgnored = report.ignored.audit_ids.includes(item.id);
                      const alertColor =
                        item.risk === "HIGH"
                          ? "text-rose-400"
                          : item.risk === "MEDIUM"
                          ? "text-amber-400"
                          : "text-sky-400";

                      return (
                        <div
                          key={item.id}
                          style={{ transitionDuration: "var(--ui-transition-speed, 120ms)" }}
                          className={`bg-white/[0.02] border border-white/[0.07] hover:border-white/[0.14] rounded-2xl p-4 flex flex-col justify-between transition ${
                            isIgnored ? "opacity-55" : ""
                          }`}
                        >
                          <div>
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex items-center gap-2.5">
                                {item.risk === "SAFE" ? (
                                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                                ) : (
                                  <ShieldAlert className={`w-4 h-4 ${alertColor} shrink-0`} />
                                )}
                                <h4 className="text-sm font-semibold text-zinc-100">{displayTitle}</h4>
                              </div>
                              <div className="flex items-center gap-1.5 shrink-0">
                                {item.risk !== "SAFE" && (
                                  <button
                                    onClick={() => handleToggleIgnore("audit", item.id)}
                                    title={isIgnored ? tx.unignoreBtn : tx.ignoreBtn}
                                    className="p-1 rounded-md bg-white/[0.04] hover:bg-white/[0.1] text-zinc-400 text-[10px] cursor-pointer"
                                  >
                                    <EyeOff className="w-3 h-3" />
                                  </button>
                                )}
                                <span className={`px-2 py-0.5 rounded-md text-[11px] font-medium border ${getBadgeStyle(item.risk)}`}>
                                  {isIgnored ? tx.ignoredBadge : displayStatus}
                                </span>
                              </div>
                            </div>
                            <p className="text-xs text-zinc-400 mt-2 leading-relaxed pl-6">{displayDesc}</p>
                          </div>

                          {item.fix_command && (
                            <div className="mt-3.5 ml-6 bg-black/50 border border-white/[0.06] rounded-xl px-3 py-2 flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 text-xs font-mono text-cyan-300 truncate">
                                <Terminal className="w-3.5 h-3.5 text-zinc-500 shrink-0" />
                                <code className="truncate">{item.fix_command}</code>
                              </div>
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  onClick={() => handleCopy(item.id, item.fix_command!)}
                                  className="p-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-zinc-300 transition cursor-pointer"
                                >
                                  {copiedId === item.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                </button>
                                {item.fix_id && (
                                  <button
                                    onClick={() => handleFixAction(item)}
                                    className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 text-[11px] font-medium transition cursor-pointer"
                                  >
                                    <Play className="w-3 h-3" /> {t.apply}
                                  </button>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Sıkılaştırma Profilleri Sekmesi */}
              {activeTab === "hardening" && (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-white">{tx.profilesHeader}</h3>
                      <p className="text-xs text-zinc-400 mt-1">{tx.profilesDesc}</p>
                    </div>
                    <button
                      onClick={handleRollbackSysctl}
                      className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/25 text-rose-300 text-xs font-medium cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      {tx.rollbackSysctl}
                    </button>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                    {profiles.map((prof) => {
                      const locProf = tx.profileNames[prof.id];
                      return (
                        <div key={prof.id} className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex flex-col justify-between">
                          <div>
                            <h4 className="text-sm font-bold text-cyan-300">{locProf ? locProf.name : prof.name}</h4>
                            <p className="text-xs text-zinc-400 mt-1 leading-relaxed">{locProf ? locProf.desc : prof.description}</p>

                          <div className="mt-4 space-y-1.5 max-h-60 overflow-y-auto pr-1">
                            {prof.settings.map((s) => {
                              const matched = s.current_value === s.target_value;
                              return (
                                <div key={s.key} className="flex items-center justify-between text-[11px] font-mono bg-black/40 rounded-lg px-2.5 py-1.5 border border-white/[0.04]">
                                  <span className="text-zinc-300 truncate max-w-[175px]" title={s.key}>
                                    {s.key}
                                  </span>
                                  <span className={matched ? "text-emerald-400" : "text-amber-400"}>
                                    {s.current_value} → {s.target_value}
                                  </span>
                                </div>
                              );
                            })}
                          </div>
                        </div>

                        <button
                          onClick={() => handleApplyProfile(prof.id)}
                          disabled={applyingProfile === prof.id}
                          className="mt-4 w-full flex items-center justify-center gap-2 px-4 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/30 text-cyan-200 text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                        >
                          <Play className="w-3.5 h-3.5" />
                          {applyingProfile === prof.id ? tx.applying : tx.applyProfile}
                        </button>
                      </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Systemd Servisleri Sekmesi */}
              {activeTab === "services" && (
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                    <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400">
                      {tx.systemdHeader} ({report.systemd_services.filter((s) => !hideSystemHw || !s.is_system_hardware).length})
                    </h3>
                    <label className="flex items-center gap-2 text-xs text-zinc-400 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={hideSystemHw}
                        onChange={(e) => setHideSystemHw(e.target.checked)}
                        className="accent-cyan-500 rounded cursor-pointer"
                      />
                      <span>{tx.hideSystemHw}</span>
                    </label>
                  </div>
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl overflow-hidden max-h-[520px] overflow-y-auto">
                    <table className="w-full text-left border-collapse">
                      <thead className="sticky top-0 bg-[#0d1015] z-10">
                        <tr className="border-b border-white/[0.06] text-[11px] font-mono uppercase text-zinc-500">
                          <th className="py-3 px-4">{tx.colUnit}</th>
                          <th className="py-3 px-4">{tx.colExposure}</th>
                          <th className="py-3 px-4 text-right">{tx.colPredicate}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.04] text-xs">
                        {report.systemd_services
                          .filter((srv) => !hideSystemHw || !srv.is_system_hardware)
                          .map((srv, idx) => (
                            <tr key={idx} className="hover:bg-white/[0.02] transition">
                              <td className="py-2.5 px-4 font-mono text-zinc-200">{srv.unit}</td>
                              <td className="py-2.5 px-4 font-mono text-cyan-300">{srv.exposure.toFixed(1)}</td>
                              <td className="py-2.5 px-4 text-right">
                                {srv.is_system_hardware ? (
                                  <span className="px-2 py-0.5 rounded-md text-[10px] font-mono border bg-zinc-800/80 text-zinc-400 border-zinc-700">
                                    {tx.systemHwBadge}
                                  </span>
                                ) : (
                                  <span
                                    className={`px-2 py-0.5 rounded-md text-[10px] font-mono border ${
                                      srv.exposure >= 9.0
                                        ? "bg-rose-500/15 text-rose-400 border-rose-500/30"
                                        : srv.exposure >= 6.0
                                        ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
                                        : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                                    }`}
                                  >
                                    {srv.predicate}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Geçmiş & Arka Plan İzleme Sekmesi */}
              {activeTab === "history" && (
                <div className="space-y-5">
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-5 flex items-center justify-between gap-4">
                    <div>
                      <h3 className="text-sm font-bold text-white flex items-center gap-2">
                        <Bell className="w-4 h-4 text-cyan-400" />
                        {tx.bgMonitorTitle}
                      </h3>
                      <p className="text-xs text-zinc-400 mt-1">{tx.bgMonitorDesc}</p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span
                        className={`px-2.5 py-1 rounded-md text-[11px] font-mono border ${
                          report.timer_enabled
                            ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                            : "bg-zinc-800 text-zinc-400 border-zinc-700"
                        }`}
                      >
                        {report.timer_enabled ? tx.bgMonitorActive : tx.bgMonitorInactive}
                      </span>
                      <button
                        onClick={handleToggleMonitor}
                        className="px-3.5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/30 text-cyan-200 text-xs font-semibold cursor-pointer"
                      >
                        {report.timer_enabled ? tx.bgMonitorToggleOff : tx.bgMonitorToggleOn}
                      </button>
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400 mb-3">
                      {tx.historyHeader} ({report.history.length})
                    </h3>
                    <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl overflow-hidden max-h-96 overflow-y-auto">
                      <table className="w-full text-left border-collapse">
                        <thead className="sticky top-0 bg-[#0d1015] z-10">
                          <tr className="border-b border-white/[0.06] text-[11px] font-mono uppercase text-zinc-500">
                            <th className="py-3 px-4">{tx.colTimestamp}</th>
                            <th className="py-3 px-4">{tx.colScore}</th>
                            <th className="py-3 px-4">{tx.colHighMedium}</th>
                            <th className="py-3 px-4">{tx.colOpenPorts}</th>
                            <th className="py-3 px-4">{tx.colCveStatus}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.04] text-xs font-mono">
                          {[...report.history].reverse().map((h, idx) => (
                            <tr key={idx} className="hover:bg-white/[0.02]">
                              <td className="py-2.5 px-4 text-zinc-400">{h.timestamp}</td>
                              <td className="py-2.5 px-4 font-bold text-cyan-300">{h.score}/100</td>
                              <td className="py-2.5 px-4 text-zinc-300">
                                <span className="text-rose-400">{h.high_count}</span> /{" "}
                                <span className="text-amber-400">{h.medium_count}</span>
                              </td>
                              <td className="py-2.5 px-4 text-zinc-300">{h.open_ports_count}</td>
                              <td className="py-2.5 px-4 text-zinc-400">{h.cve_status}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {/* Açık Portlar Tablosu */}
              {(activeTab === "overview" || activeTab === "network") && report.open_ports.length > 0 && (
                <div>
                  <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400 mb-3">{t.portsTableHeader}</h3>
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl overflow-hidden">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-white/[0.06] text-[11px] font-mono uppercase text-zinc-500 bg-white/[0.01]">
                          <th className="py-3 px-4">{t.colProto}</th>
                          <th className="py-3 px-4">{t.colPort}</th>
                          <th className="py-3 px-4">{t.colAddr}</th>
                          <th className="py-3 px-4">{t.colProc}</th>
                          <th className="py-3 px-4 text-right">{t.colAction}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.04] text-xs">
                        {report.open_ports.map((p, idx) => {
                          const killKey = `${p.protocol}-${p.port}-kill`;
                          const ufwKey = `${p.protocol}-${p.port}-ufw`;
                          const portId = `${p.protocol}:${p.port}`;
                          return (
                            <tr key={idx} className="hover:bg-white/[0.02] transition">
                              <td className="py-2.5 px-4 font-mono text-cyan-400">{p.protocol}</td>
                              <td className="py-2.5 px-4 font-mono font-bold text-white">{p.port}</td>
                              <td className="py-2.5 px-4 font-mono text-zinc-400">{p.address}</td>
                              <td className="py-2.5 px-4 font-mono text-amber-300">
                                {p.process} {p.pid ? <span className="text-zinc-500">(PID: {p.pid})</span> : ""}
                              </td>
                              <td className="py-2.5 px-4 text-right">
                                <div className="inline-flex items-center gap-2">
                                  <button
                                    onClick={() => handleToggleIgnore("port", portId)}
                                    title={tx.ignoreBtn}
                                    className="p-1.5 rounded-lg bg-white/[0.04] hover:bg-white/[0.1] text-zinc-400 cursor-pointer"
                                  >
                                    <EyeOff className="w-3 h-3" />
                                  </button>
                                  <button
                                    onClick={() => handleClosePort(p, "ufw")}
                                    disabled={closingPort === ufwKey}
                                    className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/25 text-amber-300 text-[11px] font-medium transition cursor-pointer disabled:opacity-50"
                                  >
                                    <Ban className="w-3 h-3" />
                                    {closingPort === ufwKey ? t.blocking : t.blockPort}
                                  </button>

                                  {p.pid && (
                                    <button
                                      onClick={() => handleClosePort(p, "kill")}
                                      disabled={closingPort === killKey}
                                      className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/25 text-rose-400 text-[11px] font-medium transition cursor-pointer disabled:opacity-50"
                                    >
                                      <XCircle className="w-3 h-3" />
                                      {closingPort === killKey ? t.killing : t.killProc}
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* SUID / SGID Denetim Tablosu */}
              {(activeTab === "overview" || activeTab === "suid") && report.suid_binaries.length > 0 && (
                <div>
                  <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400 mb-3">
                    {t.suidHeader} ({report.suid_binaries.length})
                  </h3>
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl overflow-hidden max-h-80 overflow-y-auto">
                    <table className="w-full text-left border-collapse">
                      <thead className="sticky top-0 bg-[#0d1015] z-10">
                        <tr className="border-b border-white/[0.06] text-[11px] font-mono uppercase text-zinc-500">
                          <th className="py-3 px-4">{t.colPath}</th>
                          <th className="py-3 px-4">{t.colType}</th>
                          <th className="py-3 px-4">{t.colMode}</th>
                          <th className="py-3 px-4 text-right">{t.colStatus}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.04] text-xs">
                        {report.suid_binaries.map((bin, idx) => {
                          const isIgnored = report.ignored.suid_paths.includes(bin.path);
                          return (
                            <tr key={idx} className={`hover:bg-white/[0.02] transition ${isIgnored ? "opacity-50" : ""}`}>
                              <td className="py-2.5 px-4 font-mono text-zinc-200">{bin.path}</td>
                              <td className="py-2.5 px-4 font-mono text-purple-400">{bin.perm_type}</td>
                              <td className="py-2.5 px-4 font-mono text-zinc-400">{bin.mode}</td>
                              <td className="py-2.5 px-4 text-right">
                                <div className="inline-flex items-center gap-2">
                                  {bin.is_unusual && (
                                    <button
                                      onClick={() => handleToggleIgnore("suid", bin.path)}
                                      title={isIgnored ? tx.unignoreBtn : tx.ignoreBtn}
                                      className="p-1 rounded bg-white/[0.04] hover:bg-white/[0.1] text-zinc-400 cursor-pointer"
                                    >
                                      <EyeOff className="w-3 h-3" />
                                    </button>
                                  )}
                                  {isIgnored ? (
                                    <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-zinc-800/80 text-zinc-400">
                                      {tx.ignoredBadge}
                                    </span>
                                  ) : bin.is_unusual ? (
                                    <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-rose-500/15 text-rose-400 border border-rose-500/30">
                                      {t.unusualBadge}
                                    </span>
                                  ) : (
                                    <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-zinc-800/80 text-zinc-400">
                                      {t.standardBadge}
                                    </span>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Başarısız Girişler (24 Saat journalctl Akışı) */}
              {(activeTab === "overview" || activeTab === "logs") && (
                <div>
                  <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400 mb-3">
                    {t.logsHeader} ({report.failed_logins.length})
                  </h3>
                  <div className="bg-white/[0.02] border border-white/[0.07] rounded-2xl p-4 space-y-2 max-h-72 overflow-y-auto">
                    {report.failed_logins.length === 0 ? (
                      <div className="text-xs text-zinc-500 flex items-center gap-2 py-2">
                        <ShieldCheck className="w-4 h-4 text-emerald-500" />
                        <span>{t.noFailedLogins}</span>
                      </div>
                    ) : (
                      report.failed_logins.map((ev, idx) => (
                        <div
                          key={idx}
                          className="flex items-start gap-3 text-xs font-mono bg-black/40 border border-white/[0.04] rounded-xl px-3 py-2"
                        >
                          <span className="text-zinc-500 shrink-0">{ev.timestamp}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                              ev.service === "SSHD"
                                ? "bg-rose-500/15 text-rose-400 border border-rose-500/25"
                                : "bg-amber-500/15 text-amber-400 border border-amber-500/25"
                            }`}
                          >
                            {ev.service}
                          </span>
                          <span className="text-zinc-300 break-all">{ev.message}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </main>

      {toast && (
        <div className="fixed bottom-5 right-5 bg-zinc-900 border border-cyan-500/30 text-zinc-100 px-4 py-2.5 rounded-xl shadow-2xl text-xs flex items-center gap-2 z-50">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
