import React, { useState, useEffect } from "react";
import {
  Menu,
  RefreshCw,
  Bell,
  Check,
  CheckCheck,
  ShieldCheck,
  Activity,
  Cpu,
  ExternalLink,
} from "lucide-react";
import SeverityBadge from "./SeverityBadge";

export default function Navbar({
  onMenuClick,
  backendStatus = "standby",
  isModelOnline = true,
  onRefresh,
  isRefreshing = false,
  alerts = [],
  onResolveAlert,
  onResolveAll,
  onNavigateTab,
  isMonitoring = false,
}) {
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  useEffect(() => {
    const handleDocClick = () => {
      setNotificationsOpen(false);
    };
    if (notificationsOpen) {
      document.addEventListener("click", handleDocClick);
    }
    return () => document.removeEventListener("click", handleDocClick);
  }, [notificationsOpen]);

  const newAlerts = alerts.filter((a) => a.status !== "Acknowledged" && a.status !== "Resolved");
  const recentAlerts = alerts.slice(0, 6);

  return (
    <header className="h-16 border-b border-cyan-500/20 bg-[#030508]/90 backdrop-blur-2xl sticky top-0 z-30 px-4 sm:px-6 lg:px-8 flex items-center justify-between shadow-[0_4px_30px_rgba(0,0,0,0.8)] font-mono">
      <div className="flex items-center gap-4">
        <button
          onClick={onMenuClick}
          className="lg:hidden p-2 rounded-xl text-slate-400 hover:text-cyan-400 hover:bg-[#070c16] border border-cyan-500/20 transition-colors cursor-pointer"
          aria-label="Toggle navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2.5">
          <img
            src="/logo.png"
            alt="CyberPulse Logo"
            className="w-8 h-8 rounded-none object-cover border border-cyan-400/50 lg:hidden"
          />
          <div>
            <h1 className="text-base sm:text-lg font-black text-white tracking-wider font-orbitron flex items-center gap-2">
              <span>CYBERPULSE</span>
            </h1>
            <p className="text-[10px] text-cyan-400 font-orbitron tracking-widest uppercase font-bold hidden sm:block">
              AI-BASED NETWORK INTRUSION DETECTION SYSTEM
            </p>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-3">
        <div
          className={`hidden md:flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-bold ${
            backendStatus === "connected"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
              : "bg-rose-500/10 border-rose-500/30 text-rose-400"
          }`}
          title="System Online Status"
        >
          <span className="relative flex h-2 w-2">
            <span
              className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                backendStatus === "connected" ? "bg-emerald-400" : "bg-rose-400"
              }`}
            ></span>
            <span
              className={`relative inline-flex rounded-full h-2 w-2 ${
                backendStatus === "connected" ? "bg-emerald-500" : "bg-rose-500"
              }`}
            ></span>
          </span>
          <span>{backendStatus === "connected" ? "System Online" : "System Offline"}</span>
        </div>

        <div
          className={`hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-bold ${
            isMonitoring
              ? "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
              : "bg-slate-800/80 border-slate-700 text-slate-400"
          }`}
          title="Packet Capture Status"
        >
          <Activity className={`w-3.5 h-3.5 ${isMonitoring ? "text-cyan-400" : "text-slate-500"}`} />
          <span>{isMonitoring ? "Packet Capture Active" : "Capture Stopped"}</span>
        </div>

        <div
          className="hidden lg:flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-purple-500/10 border border-purple-500/30 text-purple-300 text-xs font-bold"
          title="AI ONNX Runtime Status"
        >
          <Cpu className="w-3.5 h-3.5 text-purple-400" />
          <span>{isModelOnline ? "AI Model Online" : "Model Standby"}</span>
        </div>

        {onRefresh && (
          <button
            onClick={onRefresh}
            title="Refresh NIDS telemetry"
            className="p-2 rounded-xl text-slate-400 hover:text-cyan-400 hover:bg-[#070c16] border border-cyan-500/20 transition-all cursor-pointer"
          >
            <RefreshCw
              className={`w-4 h-4 ${isRefreshing ? "animate-spin text-cyan-400" : ""}`}
            />
          </button>
        )}

        <div className="relative">
          <button
            onClick={(e) => {
              e.stopPropagation();
              setNotificationsOpen(!notificationsOpen);
            }}
            className={`p-2 rounded-xl transition-all relative cursor-pointer ${
              notificationsOpen
                ? "bg-cyan-500/20 text-cyan-300 border border-cyan-400 shadow-[0_0_12px_rgba(0,240,255,0.3)]"
                : "text-slate-400 hover:text-white hover:bg-[#070c16] border border-cyan-500/20"
            }`}
            title={`${newAlerts.length} new intrusion alerts`}
            aria-label="View notifications"
          >
            <Bell className="w-4 h-4" />
            {newAlerts.length > 0 && (
              <span className="absolute -top-1 -right-1 flex h-4.5 w-4.5 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white shadow-[0_0_10px_#ff0055]">
                {newAlerts.length}
              </span>
            )}
          </button>

          {notificationsOpen && (
            <div
              onClick={(e) => e.stopPropagation()}
              className="absolute right-0 mt-2 w-80 sm:w-96 max-w-[calc(100vw-2rem)] bg-[#070a10]/98 border border-cyan-500/40 rounded-2xl shadow-[0_20px_60px_rgba(0,0,0,0.95)] overflow-hidden z-50 text-xs animate-popIn backdrop-blur-2xl"
            >
              <div className="p-3.5 border-b border-cyan-500/20 bg-[#090e18] flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Bell className="w-4 h-4 text-cyan-400" />
                  <span className="font-bold text-white uppercase tracking-wider">
                    INTRUSION ALERTS
                  </span>
                  {newAlerts.length > 0 && (
                    <span className="px-2 py-0.2 rounded-full bg-rose-500/20 text-rose-400 border border-rose-500/40 text-[10px] font-bold">
                      {newAlerts.length} New
                    </span>
                  )}
                </div>

                {newAlerts.length > 0 && onResolveAll && (
                  <button
                    onClick={() => onResolveAll()}
                    className="flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300 font-bold transition-colors cursor-pointer"
                    title="Acknowledge all alerts"
                  >
                    <CheckCheck className="w-3.5 h-3.5" />
                    <span>Acknowledge All</span>
                  </button>
                )}
              </div>

              <div className="max-h-72 overflow-y-auto divide-y divide-slate-800/60">
                {recentAlerts.length === 0 ? (
                  <div className="p-6 text-center text-slate-400 space-y-2">
                    <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto opacity-80" />
                    <p className="font-bold text-white">No Threats Detected</p>
                    <p className="text-[11px] text-slate-500">
                      All monitored network flows are normal.
                    </p>
                  </div>
                ) : (
                  recentAlerts.map((alert) => (
                    <div
                      key={alert.id}
                      onClick={() => {
                        setNotificationsOpen(false);
                        if (onNavigateTab) onNavigateTab("alerts");
                      }}
                      className="p-3 hover:bg-cyan-500/5 transition-colors cursor-pointer flex items-start justify-between gap-3 group"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2">
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              alert.status === "Acknowledged" || alert.status === "Resolved"
                                ? "bg-emerald-400"
                                : "bg-rose-500 shadow-[0_0_6px_#ff0055]"
                            }`}
                          ></span>
                          <span className="font-bold text-slate-200 group-hover:text-cyan-300 transition-colors truncate">
                            {alert.attack_type}
                          </span>
                        </div>

                        <div className="flex items-center gap-2 text-[10px] text-slate-400">
                          <SeverityBadge severity={alert.severity} />
                          <span className="text-cyan-300 font-mono">
                            {alert.source_ip}
                          </span>
                          <span>•</span>
                          <span>
                            {alert.timestamp
                              ? new Date(alert.timestamp).toLocaleTimeString()
                              : "Recent"}
                          </span>
                        </div>
                      </div>

                      {alert.status !== "Resolved" && onResolveAlert && (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onResolveAlert(alert.id);
                          }}
                          className="p-1 rounded bg-[#0b1322] border border-slate-700 hover:border-emerald-500/40 text-slate-400 hover:text-emerald-300 transition-colors cursor-pointer shrink-0"
                          title="Mark resolved"
                        >
                          <Check className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>

              <div className="p-2.5 bg-[#05070e] border-t border-cyan-500/15 flex items-center justify-between">
                <button
                  onClick={() => {
                    setNotificationsOpen(false);
                    if (onNavigateTab) onNavigateTab("alerts");
                  }}
                  className="w-full py-1.5 rounded-lg bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/25 border border-cyan-500/30 text-center font-bold text-xs transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <span>View All Alerts</span>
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
