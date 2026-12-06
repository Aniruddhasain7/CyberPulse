import React from "react";
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  ShieldCheck,
  FileBarChart,
  Radio,
  Play,
  Square,
  X,
} from "lucide-react";

export default function Sidebar({
  activeTab,
  setActiveTab,
  isMonitoring,
  onToggleMonitoring,
  isTogglingMonitoring = false,
  toggleAction = "",
  isOpen,
  onClose,
  totalEvents = 0,
  incidentCount = 0,
  pendingRemediations = 0,
  operatingMode = "live",
}) {
  const navItems = [
    { id: "dashboard", label: "Overview", icon: LayoutDashboard },
    { id: "events", label: "Activity Log", icon: Activity },
    { id: "incidents", label: "Threats & Risk", icon: ShieldAlert, badge: incidentCount },
    { id: "remediation", label: "Protection & Fix", icon: ShieldCheck, badge: pendingRemediations },
    { id: "reports", label: "Reports", icon: FileBarChart },
  ];

  return (
    <>
      {isOpen && (
        <div
          onClick={onClose}
          className="fixed inset-0 bg-black/80 backdrop-blur-sm z-40 lg:hidden"
        />
      )}

      <aside
        className={`fixed top-0 bottom-0 left-0 z-50 w-64 bg-[#050810] border-r border-cyan-500/20 flex flex-col justify-between transition-transform duration-300 lg:translate-x-0 shadow-2xl ${
          isOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div>
          <div className="h-16 px-4 border-b border-cyan-500/20 flex items-center justify-between">
            <div className="flex items-center gap-2.5 select-none">
              <img
                src="/logo.png"
                alt="NetGuard AI Logo"
                className="w-9 h-9 rounded-lg object-cover border border-cyan-400/50"
              />
              <div className="flex flex-col">
                <span className="font-black tracking-wider text-transparent bg-clip-text bg-linear-to-r from-cyan-400 via-sky-300 to-blue-500 text-sm font-orbitron leading-none">
                  NETGUARD AI
                </span>
                <span className="text-slate-400 text-[10px] font-medium mt-1">
                  Smart PC Security Assistant
                </span>
              </div>
            </div>

            <button
              onClick={onClose}
              className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="p-3 space-y-1.5 mt-2">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setActiveTab(item.id);
                    if (onClose) onClose();
                  }}
                  className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all cursor-pointer ${
                    isActive
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-400/50 font-semibold shadow-[0_0_15px_rgba(0,240,255,0.15)]"
                      : "text-slate-400 hover:text-slate-100 hover:bg-slate-900/70"
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? "text-cyan-400" : "text-slate-500"}`} />
                  <span className="truncate">{item.label}</span>
                  {item.badge > 0 && (
                    <span className="ml-auto px-2 py-0.5 rounded-full bg-rose-500/20 border border-rose-500/40 text-rose-300 text-[11px] font-bold">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-3 border-t border-cyan-500/20">
          <div className="p-3.5 rounded-xl bg-[#070b14] border border-cyan-500/25 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
                <Radio className="w-3.5 h-3.5 text-cyan-400" />
                <span>Live Monitor</span>
              </div>
              <span
                className={`text-[11px] font-bold px-2 py-0.5 rounded-full ${
                  isMonitoring
                    ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                    : "bg-slate-800 text-slate-400 border border-slate-700"
                }`}
              >
                {isMonitoring ? "Watching" : "Paused"}
              </span>
            </div>

            <div className="space-y-1 pt-1 border-t border-slate-800 text-xs">
              <div className="text-slate-400 flex items-center justify-between">
                <span>Current Mode:</span>
                <span className={`font-semibold ${operatingMode === "demo" ? "text-amber-300" : "text-emerald-400"}`}>
                  {operatingMode === "demo" ? "Demo Simulator" : "Live Mode"}
                </span>
              </div>
              <div className="text-slate-400 flex items-center justify-between">
                <span>Events Logged:</span>
                <span className="text-cyan-300 font-semibold">{totalEvents.toLocaleString()}</span>
              </div>
            </div>

            <button
              onClick={onToggleMonitoring}
              disabled={isTogglingMonitoring}
              className={`w-full flex items-center justify-center gap-2 py-2 px-3 rounded-xl text-xs font-bold transition-all cursor-pointer ${
                isTogglingMonitoring
                  ? "bg-slate-700 text-slate-400 cursor-not-allowed"
                  : isMonitoring
                  ? "bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30"
                  : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
              }`}
            >
              {isTogglingMonitoring ? (
                <span>{toggleAction === "stopping" ? "Stopping..." : "Starting..."}</span>
              ) : isMonitoring ? (
                <><Square className="w-3.5 h-3.5 fill-current" /> Pause Monitoring</>
              ) : (
                <><Play className="w-3.5 h-3.5 fill-current" /> Start Monitoring</>
              )}
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
