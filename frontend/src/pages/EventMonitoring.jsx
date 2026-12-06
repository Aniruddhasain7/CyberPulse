import React, { useState } from "react";
import {
  Activity,
  Download,
  RefreshCw,
  Search,
  Trash2,
  Eye,
  X,
  Cpu,
} from "lucide-react";
import SeverityBadge, { ModeLabelBadge } from "../components/SeverityBadge";
import TrafficTable from "../components/TrafficTable";
import { fetchEventDetail, formatFeatureName } from "../services/api";

export default function EventMonitoring({
  events = [],
  trafficFlows = [],
  onRefresh,
  isRefreshing,
  onCollectWindows,
  isCollectingWindows = false,
  onClearEvents,
  onClearTraffic,
}) {
  const [subTab, setSubTab] = useState("normalized");
  const [modeFilter, setModeFilter] = useState("ALL");
  const [sevFilter, setSevFilter] = useState("ALL");
  const [classFilter, setClassFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [showEventFeatures, setShowEventFeatures] = useState(false);

  const openEventDetail = async (ev) => {
    setShowEventFeatures(false);
    setSelectedEvent(ev);
    try {
      const full = await fetchEventDetail(ev.id);
      if (full) setSelectedEvent(full);
    } catch {}
  };

  const uniqueClasses = Array.from(
    new Set(events.map((e) => e.ml_prediction).filter(Boolean))
  ).sort();

  const filteredEvents = events.filter((e) => {
    if (modeFilter !== "ALL" && String(e.mode).toLowerCase() !== modeFilter.toLowerCase()) return false;
    if (sevFilter !== "ALL" && String(e.severity).toLowerCase() !== sevFilter.toLowerCase()) return false;
    if (classFilter === "THREATS") {
      if (String(e.ml_prediction || "Benign").toLowerCase() === "benign") return false;
    } else if (classFilter !== "ALL") {
      if (String(e.ml_prediction || "") !== classFilter) return false;
    }
    if (search) {
      const t = search.toLowerCase();
      return (
        (e.event_type && e.event_type.toLowerCase().includes(t)) ||
        (e.source && e.source.toLowerCase().includes(t)) ||
        (e.source_ip && e.source_ip.toLowerCase().includes(t)) ||
        (e.destination_ip && e.destination_ip.toLowerCase().includes(t)) ||
        (e.ml_prediction && e.ml_prediction.toLowerCase().includes(t)) ||
        (e.details && e.details.toLowerCase().includes(t))
      );
    }
    return true;
  });

  return (
    <div className="space-y-6 text-sm">
      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Activity className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white font-orbitron">Activity Log</h2>
          </div>
          <p className="text-xs sm:text-sm text-slate-300">
            Every Windows log, running program, and network connection inspected by NetGuard AI. Badges show whether an event is <strong>Real Activity</strong> or a <strong>Demo Simulation</strong>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 text-xs">
          {onCollectWindows && (
            <button
              onClick={onCollectWindows}
              disabled={isCollectingWindows}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{isCollectingWindows ? "Scanning..." : "Scan Windows Logs"}</span>
            </button>
          )}

          {onClearEvents && (
            <button
              onClick={() => onClearEvents("simulated")}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 font-semibold cursor-pointer"
              title="Remove demo simulation events while keeping real data"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear Demo Data</span>
            </button>
          )}

          <button
            onClick={onRefresh}
            className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0b1322] hover:bg-[#111c33] border border-cyan-500/30 text-cyan-300 font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="flex items-center gap-2 text-xs">
        <button
          onClick={() => setSubTab("normalized")}
          className={`px-4 py-2 rounded-xl font-semibold border transition-all cursor-pointer ${
            subTab === "normalized"
              ? "bg-cyan-500/20 text-cyan-300 border-cyan-400"
              : "bg-[#070b14] text-slate-400 border-slate-800 hover:text-white"
          }`}
        >
          All Security Events ({events.length})
        </button>
        <button
          onClick={() => setSubTab("flows")}
          className={`px-4 py-2 rounded-xl font-semibold border transition-all cursor-pointer ${
            subTab === "flows"
              ? "bg-cyan-500/20 text-cyan-300 border-cyan-400"
              : "bg-[#070b14] text-slate-400 border-slate-800 hover:text-white"
          }`}
        >
          Network Connections ({trafficFlows.length})
        </button>
      </div>

      {subTab === "normalized" ? (
        <div className="rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 overflow-hidden text-xs">
          <div className="p-4 border-b border-cyan-500/15 flex flex-wrap items-center justify-between gap-3 bg-[#080d16]/60">
            <div className="relative flex-1 min-w-52">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-cyan-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by event, IP address, program, or threat..."
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl pl-9 pr-3 py-1.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/20">
                {[
                  { id: "ALL", label: "All" },
                  { id: "live", label: "Real" },
                  { id: "simulated", label: "Demo" },
                ].map((m) => (
                  <button
                    key={m.id}
                    onClick={() => setModeFilter(m.id)}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      modeFilter === m.id ? "bg-cyan-500 text-slate-950" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>

              <select
                value={classFilter}
                onChange={(e) => setClassFilter(e.target.value)}
                className="bg-[#030508] border border-cyan-500/20 rounded-xl px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-400 cursor-pointer"
                aria-label="Filter by AI Verdict"
              >
                <option value="ALL">All Verdicts</option>
                <option value="THREATS">Threats Only</option>
                {uniqueClasses.map((cls) => (
                  <option key={cls} value={cls}>{cls}</option>
                ))}
              </select>

              <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/20">
                {["ALL", "Critical", "High", "Medium", "Low"].map((sv) => (
                  <button
                    key={sv}
                    onClick={() => setSevFilter(sv)}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      sevFilter === sv ? "bg-cyan-500 text-slate-950" : "text-slate-400 hover:text-white"
                    }`}
                  >
                    {sv === "ALL" ? "Any Severity" : sv}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="bg-[#030508]/80 text-slate-400 border-b border-cyan-500/15">
                  <th className="py-3 px-3.5">Time</th>
                  <th className="py-3 px-3">Where From</th>
                  <th className="py-3 px-3.5">Activity</th>
                  <th className="py-3 px-3">Connection / Host</th>
                  <th className="py-3 px-3">Severity</th>
                  <th className="py-3 px-3">AI Verdict</th>
                  <th className="py-3 px-3">Type</th>
                  <th className="py-3 px-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40 text-slate-300">
                {filteredEvents.length > 0 ? (
                  filteredEvents.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => openEventDetail(ev)}
                      className="hover:bg-cyan-500/5 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 px-3.5 text-slate-400 whitespace-nowrap font-mono">
                        {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "-"}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{ev.source}</td>
                      <td className="py-2.5 px-3.5 font-semibold text-white">
                        <div>{ev.event_type}</div>
                        {ev.process_name && (
                          <div className="text-[11px] text-purple-300">Program: {ev.process_name}</div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-300 whitespace-nowrap font-mono">
                        {ev.source_ip || ev.host}
                        {ev.destination_ip ? ` → ${ev.destination_ip}` : ""}
                        {ev.destination_port ? `:${ev.destination_port}` : ""}
                      </td>
                      <td className="py-2.5 px-3"><SeverityBadge severity={ev.severity} /></td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className={`font-semibold ${String(ev.ml_prediction || "Benign").toLowerCase() !== "benign" ? "text-rose-400" : "text-emerald-400"}`}>
                          {String(ev.ml_prediction || "Benign").toLowerCase() === "benign" ? "Safe / Normal" : ev.ml_prediction} ({Math.round((ev.ml_confidence ?? 0) * 100)}%)
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {ev.is_anomaly ? "Unusual pattern detected" : "Normal pattern"}
                        </div>
                      </td>
                      <td className="py-2.5 px-3"><ModeLabelBadge mode={ev.mode} label={ev.data_label} /></td>
                      <td className="py-2.5 px-3 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            openEventDetail(ev);
                          }}
                          className="p-1.5 rounded-lg text-cyan-400 hover:bg-cyan-500/10 cursor-pointer"
                          title="Inspect event"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={8} className="py-10 text-center text-slate-400">
                      No events recorded yet. Scan Windows logs or run a Demo Simulation on the Overview tab!
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {onClearTraffic && (
            <div className="flex justify-end">
              <button
                onClick={onClearTraffic}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-semibold cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear Network Connections
              </button>
            </div>
          )}
          <TrafficTable flows={trafficFlows} onRefresh={onRefresh} isLoading={isRefreshing} />
        </div>
      )}

      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/85 backdrop-blur-md text-xs">
          <div className="w-full max-w-3xl max-h-[90vh] bg-[#070b14] border border-cyan-500/40 rounded-2xl overflow-hidden flex flex-col">
            <div className="p-4 border-b border-cyan-500/20 bg-[#090e18] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Cpu className="w-5 h-5 text-cyan-400" />
                <div>
                  <h3 className="text-sm font-bold text-white">
                    Event Details — {selectedEvent.event_type}
                  </h3>
                  <div className="flex items-center gap-2 mt-1">
                    <ModeLabelBadge mode={selectedEvent.mode} label={selectedEvent.data_label} />
                    <SeverityBadge severity={selectedEvent.severity} />
                  </div>
                </div>
              </div>
              <button onClick={() => setSelectedEvent(null)} className="p-1.5 text-slate-400 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4">
              <div className="p-4 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
                <div className="text-xs font-bold text-cyan-400">Summary</div>
                <p className="text-slate-200 text-sm">{selectedEvent.details}</p>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-2 text-[11px] text-slate-300">
                  <div><span className="text-slate-500">Device:</span> {selectedEvent.host}</div>
                  <div><span className="text-slate-500">Source:</span> {selectedEvent.source}</div>
                  <div><span className="text-slate-500">Protocol:</span> {selectedEvent.protocol}</div>
                  <div><span className="text-slate-500">From IP:</span> {selectedEvent.source_ip || "-"}</div>
                  <div><span className="text-slate-500">To IP:</span> {selectedEvent.destination_ip || "-"}{selectedEvent.destination_port ? `:${selectedEvent.destination_port}` : ""}</div>
                  <div><span className="text-slate-500">Linked Threat:</span> {selectedEvent.incident_id ? `Threat #${selectedEvent.incident_id}` : "None (Safe)"}</div>
                  <div><span className="text-slate-500">AI Verdict:</span> <strong className={String(selectedEvent.ml_prediction || "Benign").toLowerCase() === "benign" ? "text-emerald-400" : "text-rose-400"}>{selectedEvent.ml_prediction}</strong> ({Math.round((selectedEvent.ml_confidence ?? 0) * 100)}%)</div>
                  <div><span className="text-slate-500">Anomaly Score:</span> <strong className={selectedEvent.is_anomaly ? "text-amber-300" : "text-slate-300"}>{selectedEvent.anomaly_score ?? 0}</strong> ({selectedEvent.is_anomaly ? "Anomalous" : "Normal"})</div>
                </div>
              </div>

              {selectedEvent.features && Object.keys(selectedEvent.features).length > 0 && (
                <div className="rounded-xl bg-[#030508] border border-slate-800 overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setShowEventFeatures(!showEventFeatures)}
                    className="w-full p-3 text-left text-xs font-bold text-cyan-300 flex items-center justify-between hover:bg-cyan-500/5 cursor-pointer"
                  >
                    <span>Extracted Flow Features ({Object.keys(selectedEvent.features).length})</span>
                    <span className="text-[11px] text-slate-400">{showEventFeatures ? "Hide" : "Show"}</span>
                  </button>
                  {showEventFeatures && (
                    <div className="max-h-56 overflow-y-auto border-t border-slate-800 divide-y divide-slate-800/60">
                      {Object.entries(selectedEvent.features).map(([k, v]) => (
                        <div key={k} className="px-3 py-1.5 flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-slate-300 truncate">{formatFeatureName(k)} <span className="text-slate-500">({k})</span></span>
                          <span className="font-mono text-cyan-300 shrink-0">{typeof v === "number" && !Number.isInteger(v) ? v.toFixed(4) : String(v)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {Array.isArray(selectedEvent.shap_explanation) && selectedEvent.shap_explanation.length > 0 && (
                <div className="p-4 rounded-xl bg-[#030508] border border-purple-500/30 space-y-2.5">
                  <div className="text-xs font-bold text-purple-300">
                    Why the AI Made This Decision (Top Clues)
                  </div>
                  <div className="space-y-2">
                    {selectedEvent.shap_explanation.map((item) => (
                      <div key={item.feature} className="flex items-center justify-between gap-3 text-xs">
                        <span className="text-slate-200 w-48 truncate">
                          {formatFeatureName(item.feature)}
                        </span>
                        <div className="flex-1 h-2 bg-slate-900 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${item.contribution >= 0 ? "bg-rose-500" : "bg-emerald-400"}`}
                            style={{ width: `${Math.min(100, Math.abs(item.contribution) * 250)}%` }}
                          />
                        </div>
                        <span className={`w-28 text-right font-semibold ${item.contribution >= 0 ? "text-rose-400" : "text-emerald-400"}`}>
                          {item.contribution >= 0 ? "Raises Risk" : "Looks Normal"}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
