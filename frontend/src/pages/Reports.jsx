import React, { useState } from "react";
import { FileBarChart, Download, History } from "lucide-react";
import ModeLabelBadge from "../components/ModeLabelBadge";
import SeverityBadge from "../components/SeverityBadge";
import { getReportExportUrl } from "../services/api";

export default function Reports({
  incidents = [],
  remediations = [],
  verifications = [],
  auditLogs = [],
}) {
  const [modeFilter, setModeFilter] = useState("ALL");

  const filteredIncidents = incidents.filter((i) =>
    modeFilter === "ALL" ? true : String(i.mode).toLowerCase() === modeFilter.toLowerCase()
  );

  return (
    <div className="space-y-6 text-sm">
      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <FileBarChart className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white font-orbitron">Reports & History</h2>
          </div>
          <p className="text-xs sm:text-sm text-slate-300">
            Download clean summaries of detected threats, applied fixes, verification checks, and everything that happened on your PC.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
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

          <a
            href={getReportExportUrl("html", modeFilter)}
            target="_blank"
            rel="noreferrer"
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-cyan-500 text-slate-950 hover:bg-cyan-400 font-bold"
          >
            <Download className="w-3.5 h-3.5" />
            Printable Report (HTML)
          </a>
          <a
            href={getReportExportUrl("csv", modeFilter)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0b1322] border border-cyan-500/35 text-cyan-300 hover:bg-cyan-500/15 font-semibold"
          >
            <Download className="w-3.5 h-3.5" />
            Spreadsheet (CSV)
          </a>
          <a
            href={getReportExportUrl("json", modeFilter)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0b1322] border border-cyan-500/35 text-cyan-300 hover:bg-cyan-500/15 font-semibold"
          >
            <Download className="w-3.5 h-3.5" />
            Raw Data (JSON)
          </a>
        </div>
      </div>

      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 space-y-3 text-xs">
        <h3 className="text-sm font-bold text-white">Threat History ({filteredIncidents.length})</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="text-slate-400 border-b border-slate-800">
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Threat</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Risk Score</th>
                <th className="py-2 pr-3">Suggested Fix</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/40 text-slate-300">
              {filteredIncidents.length > 0 ? (
                filteredIncidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-cyan-500/5">
                    <td className="py-2.5 pr-3 font-bold text-cyan-400">#{inc.id}</td>
                    <td className="py-2.5 pr-3 text-white font-semibold">{inc.title}</td>
                    <td className="py-2.5 pr-3"><ModeLabelBadge mode={inc.mode} label={inc.data_label} /></td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={inc.severity} /></td>
                    <td className="py-2.5 pr-3 font-bold text-rose-400">{inc.risk_score}/100</td>
                    <td className="py-2.5 pr-3">{inc.recommended_action === "firewall_block" ? "Firewall Block" : "Monitor"}</td>
                    <td className="py-2.5 font-semibold text-emerald-300">{inc.status}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-400">No threat records yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 space-y-3">
          <h3 className="text-sm font-bold text-white">Fix Verification Results ({verifications.length})</h3>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {verifications.length > 0 ? (
              verifications.map((v) => (
                <div key={v.id} className="p-3 rounded-xl bg-[#030508] border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">Threat #{v.incident_id} Check</span>
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${v.criteria_met ? "bg-emerald-500/15 text-emerald-300" : "bg-rose-500/15 text-rose-300"}`}>
                      {v.outcome} • {v.reduction_percent}% reduced
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Before: {v.before_count} allowed → After: {v.after_count} allowed
                  </div>
                </div>
              ))
            ) : (
              <p className="text-slate-400 py-4 text-center">No verification checks run yet.</p>
            )}
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 space-y-3">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white">Activity & Approval Audit Log ({auditLogs.length})</h3>
          </div>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {auditLogs.length > 0 ? (
              auditLogs.map((log) => (
                <div key={log.id} className="p-2.5 rounded-xl bg-[#030508] border border-slate-800 flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-cyan-300">{log.action}</div>
                    <div className="text-[11px] text-slate-300">{log.details}</div>
                  </div>
                  <span className="text-[11px] text-slate-500 shrink-0 font-mono">
                    {log.timestamp ? new Date(log.timestamp).toLocaleTimeString() : ""}
                  </span>
                </div>
              ))
            ) : (
              <p className="text-slate-400 py-4 text-center">No history recorded yet.</p>
            )}
          </div>
        </div>
      </div>

      <div className="p-4 rounded-2xl border border-slate-800 bg-[#070b14]/70 text-xs text-slate-400">
        Total Fix Actions: <strong className="text-white">{remediations.length}</strong> • Verification Checks: <strong className="text-white">{verifications.length}</strong>
      </div>
    </div>
  );
}
