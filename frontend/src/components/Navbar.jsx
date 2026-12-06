import React, { useState, useEffect } from "react";
import {
  Menu,
  RefreshCw,
  Bell,
  BellOff,
  ShieldCheck,
  Cpu,
  ExternalLink,
  FlaskConical,
  Radio,
  Settings as SettingsIcon,
  Sparkles,
} from "lucide-react";
import SeverityBadge from "./SeverityBadge";

export default function Navbar({
  pageTitle = "NetGuard AI",
  onMenuClick,
  backendStatus = "standby",
  isModelOnline = true,
  onRefresh,
  isRefreshing = false,
  incidents = [],
  onNavigateTab,
  onSelectIncident,
  operatingMode = "live",
  onSwitchMode,
  activeTab,
  popupNotificationsEnabled = true,
  onTogglePopups,
  onTestPopup,
}) {
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  useEffect(() => {
    const handleDocClick = () => setNotificationsOpen(false);
    if (notificationsOpen) document.addEventListener("click", handleDocClick);
    return () => document.removeEventListener("click", handleDocClick);
  }, [notificationsOpen]);

  const activeIncidents = incidents.filter((i) => i.status !== "Contained" && i.status !== "Closed");
  const recent = activeIncidents.slice(0, 6);

  return (
    <header className="h-16 border-b border-cyan-500/20 bg-[#050810]/95 backdrop-blur-xl sticky top-0 z-30 px-4 sm:px-6 lg:px-8 flex items-center justify-between shadow-lg">
      <div className="flex items-center gap-3">
        <button
          onClick={onMenuClick}
          className="lg:hidden p-2 rounded-xl text-slate-400 hover:text-cyan-400 border border-cyan-500/20 cursor-pointer"
          aria-label="Open menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div>
          <h1 className="text-base sm:text-lg font-bold text-white tracking-wide font-orbitron">
            {pageTitle}
          </h1>
          <p className="text-[11px] text-slate-400 hidden sm:block">
            Detect suspicious activity, see why it matters, and stop threats safely
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-2.5">
        {onSwitchMode && (
          <div className="flex items-center rounded-xl bg-[#030508] p-0.5 border border-cyan-500/30 text-xs">
            <button
              onClick={() => onSwitchMode("live")}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg font-semibold transition-all cursor-pointer ${
                operatingMode === "live"
                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Monitor your real Windows device"
            >
              <Radio className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Live Mode</span>
              <span className="sm:hidden">Live</span>
            </button>
            <button
              onClick={() => onSwitchMode("demo")}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg font-semibold transition-all cursor-pointer ${
                operatingMode === "demo"
                  ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
              title="Run safe simulated attacks to test NetGuard AI"
            >
              <FlaskConical className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Demo Simulator</span>
              <span className="sm:hidden">Demo</span>
            </button>
          </div>
        )}

        <div
          className={`hidden md:flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl border text-xs font-medium ${
            backendStatus === "connected"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
              : "bg-rose-500/10 border-rose-500/30 text-rose-400"
          }`}
          title="Background security engine status"
        >
          <span className={`h-2 w-2 rounded-full ${backendStatus === "connected" ? "bg-emerald-400" : "bg-rose-500"}`} />
          <span>{backendStatus === "connected" ? "Engine Ready" : "Offline"}</span>
        </div>

        <div
          className="hidden lg:flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl bg-purple-500/10 border border-purple-500/30 text-purple-300 text-xs font-medium"
          title="Machine Learning threat detection status"
        >
          <Cpu className="w-3.5 h-3.5 text-purple-400" />
          <span>{isModelOnline ? "AI Active" : "AI Standby"}</span>
        </div>

        {onRefresh && (
          <button
            onClick={onRefresh}
            title="Refresh data"
            className="p-2 rounded-xl text-slate-400 hover:text-cyan-400 border border-cyan-500/20 cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${isRefreshing ? "animate-spin text-cyan-400" : ""}`} />
          </button>
        )}

        {onNavigateTab && (
          <button
            onClick={() => onNavigateTab("settings")}
            title="Settings"
            className={`p-2 rounded-xl border cursor-pointer ${
              activeTab === "settings"
                ? "bg-cyan-500/20 text-cyan-300 border-cyan-400"
                : "text-slate-400 hover:text-cyan-400 border-cyan-500/20"
            }`}
          >
            <SettingsIcon className="w-4 h-4" />
          </button>
        )}

        <div className="relative">
            <button
            onClick={(e) => {
              e.stopPropagation();
              setNotificationsOpen(!notificationsOpen);
            }}
            className="p-2 rounded-xl text-slate-400 hover:text-white border border-cyan-500/20 relative cursor-pointer"
            aria-label="Notifications"
            title={popupNotificationsEnabled ? "Active threats & popup alerts (On)" : "Active threats & popup alerts (Muted)"}
          >
            {popupNotificationsEnabled ? <Bell className="w-4 h-4" /> : <BellOff className="w-4 h-4 text-slate-500" />}
            {activeIncidents.length > 0 && (
              <span className="absolute -top-1 -right-1 flex h-4.5 w-4.5 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white">
                {activeIncidents.length}
              </span>
            )}
          </button>

          {notificationsOpen && (
            <div
              onClick={(e) => e.stopPropagation()}
              className="absolute right-0 mt-2 w-80 bg-[#070a10] border border-cyan-500/40 rounded-2xl shadow-2xl overflow-hidden z-50 text-xs"
            >
              <div className="p-3.5 border-b border-cyan-500/20 bg-[#090e18] flex items-center justify-between gap-2">
                <span className="font-bold text-white">
                  Active Threats ({activeIncidents.length})
                </span>
                <div className="flex items-center gap-1.5">
                  {onTestPopup && (
                    <button
                      type="button"
                      onClick={() => {
                        setNotificationsOpen(false);
                        onTestPopup();
                      }}
                      title="Preview threat popup notification"
                      className="px-2 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/30 text-purple-300 text-[10px] font-semibold flex items-center gap-1 cursor-pointer"
                    >
                      <Sparkles className="w-3 h-3" />
                      Test
                    </button>
                  )}
                  {onTogglePopups && (
                    <button
                      type="button"
                      onClick={onTogglePopups}
                      title={popupNotificationsEnabled ? "Mute automatic threat popups" : "Enable automatic threat popups"}
                      className={`px-2 py-1 rounded-lg border text-[10px] font-semibold cursor-pointer ${
                        popupNotificationsEnabled
                          ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                          : "bg-slate-800 border-slate-700 text-slate-400"
                      }`}
                    >
                      {popupNotificationsEnabled ? "Popups On" : "Popups Off"}
                    </button>
                  )}
                </div>
              </div>

              <div className="max-h-64 overflow-y-auto divide-y divide-slate-800/60">
                {recent.length === 0 ? (
                  <div className="p-6 text-center text-slate-400 space-y-1">
                    <ShieldCheck className="w-7 h-7 text-emerald-400 mx-auto" />
                    <p className="font-bold text-white">Everything looks safe!</p>
                    <p className="text-[11px] text-slate-500">No active threats right now.</p>
                  </div>
                ) : (
                  recent.map((inc) => (
                    <div
                      key={inc.id}
                      onClick={() => {
                        setNotificationsOpen(false);
                        if (onSelectIncident) {
                          onSelectIncident(inc.id);
                        } else if (onNavigateTab) {
                          onNavigateTab("incidents");
                        }
                      }}
                      className="p-3 hover:bg-cyan-500/5 cursor-pointer space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-white truncate">{inc.title}</span>
                        <span className="text-rose-400 font-bold shrink-0">{inc.risk_score}/100</span>
                      </div>
                      <div className="flex items-center gap-2 text-[11px]">
                        <SeverityBadge severity={inc.severity} />
                        <span className={inc.mode === "simulated" ? "text-amber-300" : "text-emerald-300"}>
                          {inc.mode === "simulated" ? "Demo" : "Real"}
                        </span>
                      </div>
                    </div>
                  ))
                )}
              </div>

              <div className="p-2.5 bg-[#05070e] border-t border-cyan-500/15">
                <button
                  onClick={() => {
                    setNotificationsOpen(false);
                    if (onNavigateTab) onNavigateTab("incidents");
                  }}
                  className="w-full py-1.5 rounded-lg bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <span>See All Threats & Risk</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
