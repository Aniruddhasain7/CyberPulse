import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  Clock,
  Cpu,
  ArrowRight,
  Layers,
  CheckCircle2,
  Gauge,
} from "lucide-react";
import SeverityBadge, { ModeLabelBadge } from "../components/SeverityBadge";
import { formatFeatureName } from "../services/api";

function getFriendlyRiskLevel(score) {
  if (score >= 90) return { label: "Critical Risk — Block & Review Immediately", color: "text-rose-400" };
  if (score >= 80) return { label: "High Risk — Temporary Block Recommended", color: "text-rose-300" };
  if (score >= 60) return { label: "Elevated Risk — Restrict or Watch Closely", color: "text-amber-300" };
  if (score >= 30) return { label: "Moderate Risk — Keep Monitoring", color: "text-yellow-300" };
  return { label: "Low Risk — Safe to Log", color: "text-emerald-300" };
}

export default function IncidentAnalysis({
  incidents = [],
  riskPolicy = null,
  modelInfo = null,
  onNavigateTab,
  focusedIncidentId = null,
  onClearFocusedIncident,
}) {
  const [selectedId, setSelectedId] = useState(null);
  const [modeFilter, setModeFilter] = useState("ALL");
  const [showModelMetrics, setShowModelMetrics] = useState(false);

  useEffect(() => {
    if (focusedIncidentId) {
      setModeFilter("ALL");
      setSelectedId(focusedIncidentId);
      if (onClearFocusedIncident) onClearFocusedIncident();
    }
  }, [focusedIncidentId, onClearFocusedIncident]);

  const filtered = incidents.filter((inc) => {
    if (modeFilter === "ALL") return true;
    return String(inc.mode).toLowerCase() === modeFilter.toLowerCase();
  });

  useEffect(() => {
    if (focusedIncidentId) return;
    if (filtered.length > 0 && !filtered.some((i) => i.id === selectedId)) {
      setSelectedId(filtered[0].id);
    }
  }, [filtered, selectedId, focusedIncidentId]);

  const active = filtered.find((i) => i.id === selectedId) || filtered[0] || null;
  const factors = active?.risk_factors || {};
  const factorList = [
    { name: "How Severe the Threat Is", score: factors.threat_severity?.score ?? 0, max: 30 },
    { name: "How Sure the AI Models Are", score: factors.ai_confidence_and_anomaly?.score ?? 0, max: 25 },
    { name: "How Important This PC Is", score: factors.asset_criticality?.score ?? 0, max: 20 },
    { name: "Repeat Offender History", score: factors.historical_behavior?.score ?? 0, max: 15 },
    { name: "Multi-Step Attack Pattern", score: factors.attack_progression?.score ?? 0, max: 10 },
  ];

  const mlPipeline = modelInfo?.ml_pipeline || {};
  const mlClasses = mlPipeline.classes || modelInfo?.classes || [];
  const mlFeaturesCount = modelInfo?.input_features ?? (mlPipeline.features || []).length ?? 0;
  const riskMeta = active ? getFriendlyRiskLevel(active.risk_score) : null;

  return (
    <div className="space-y-6 text-sm">
      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white font-orbitron">Threats & Risk</h2>
          </div>
          <p className="text-xs sm:text-sm text-slate-300">
            Related security events are grouped into clear incidents, scored from 0–100, and explained in plain English so you know what happened and why.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            onClick={() => setShowModelMetrics(!showModelMetrics)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-purple-500/15 border border-purple-500/35 text-purple-300 font-semibold cursor-pointer"
          >
            <Cpu className="w-3.5 h-3.5" />
            {showModelMetrics ? "Hide Model Info" : "AI Model & Risk Rules"}
          </button>

          <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/25">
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
        </div>
      </div>

      {showModelMetrics && (
        <div className="p-5 rounded-2xl border border-purple-500/30 bg-[#070b14]/90 text-xs space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="p-4 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
              <div className="font-bold text-cyan-300">Threat Classifier (Random Forest)</div>
              <p className="text-[11px] text-slate-400">
                Dataset: <strong className="text-slate-200">{modelInfo?.dataset || mlPipeline.dataset || "CIC-IDS2017"}</strong>
              </p>
              <div className="grid grid-cols-3 gap-2">
                <div><span className="text-slate-500 block">Status</span><strong className="text-emerald-400">{mlPipeline.random_forest_loaded ? "Active" : "Offline"}</strong></div>
                <div><span className="text-slate-500 block">Features</span><strong>{mlFeaturesCount}</strong></div>
                <div><span className="text-slate-500 block">Classes</span><strong>{mlClasses.length}</strong></div>
                <div><span className="text-slate-500 block">Trees</span><strong>{mlPipeline.rf_estimators || "-"}</strong></div>
                <div><span className="text-slate-500 block">Max Depth</span><strong>{mlPipeline.rf_max_depth || "-"}</strong></div>
                <div><span className="text-slate-500 block">Clues</span><strong>TreeSHAP</strong></div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
              <div className="font-bold text-purple-300">Anomaly Detector (Isolation Forest)</div>
              <p className="text-[11px] text-slate-400">Spots unusual flow behavior vs benign baseline:</p>
              <div className="grid grid-cols-3 gap-2">
                <div><span className="text-slate-500 block">Status</span><strong className="text-emerald-400">{mlPipeline.isolation_forest_loaded ? "Active" : "Offline"}</strong></div>
                <div><span className="text-slate-500 block">Features</span><strong>{mlFeaturesCount}</strong></div>
                <div><span className="text-slate-500 block">Trees</span><strong>{mlPipeline.iso_estimators || "-"}</strong></div>
                <div><span className="text-slate-500 block">Contamination</span><strong>{mlPipeline.iso_contamination ?? "-"}</strong></div>
                <div className="col-span-2"><span className="text-slate-500 block">Mode</span><strong>Unsupervised Baseline</strong></div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#030508] border border-slate-800 space-y-1.5">
              <div className="font-bold text-amber-300">How Risk Scores Work (0–100)</div>
              {(riskPolicy?.bands || []).map((b) => (
                <div key={b.range} className="flex justify-between gap-2 text-[11px]">
                  <span className="text-cyan-300 font-bold">{b.range}</span>
                  <span className="text-slate-400 text-right">{b.handling}</span>
                </div>
              ))}
            </div>
          </div>

          {mlClasses.length > 0 && (
            <div className="p-3.5 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
              <div className="text-[11px] font-bold text-slate-300">
                Supported {mlClasses.length} Traffic & Attack Classes ({modelInfo?.dataset || "CIC-IDS2017"})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {mlClasses.map((cls) => (
                  <span
                    key={cls}
                    className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${
                      cls.toLowerCase() === "benign"
                        ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                        : "bg-cyan-500/10 text-cyan-300 border-cyan-500/30"
                    }`}
                  >
                    {cls}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="p-10 rounded-2xl border border-cyan-500/20 bg-[#070b14]/90 text-center space-y-2">
          <ShieldAlert className="w-10 h-10 text-cyan-400/60 mx-auto" />
          <p className="text-base font-bold text-white">No Threats Found</p>
          <p className="text-xs text-slate-400">
            Scan Windows Logs in Live Mode or try a scenario in Demo Simulator on the Overview tab.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="space-y-2.5 max-h-[75vh] overflow-y-auto pr-1">
            {filtered.map((inc) => (
              <div
                key={inc.id}
                onClick={() => setSelectedId(inc.id)}
                className={`p-4 rounded-2xl border transition-all cursor-pointer space-y-2 text-xs ${
                  active && active.id === inc.id
                    ? "bg-cyan-500/10 border-cyan-400 shadow-[0_0_15px_rgba(0,240,255,0.15)]"
                    : "bg-[#070b14]/90 border-cyan-500/20 hover:border-cyan-500/40"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-cyan-400">Threat #{inc.id}</span>
                  <ModeLabelBadge mode={inc.mode} label={inc.data_label} />
                </div>
                <div className="font-semibold text-white">{inc.title}</div>
                <div className="flex items-center justify-between">
                  <SeverityBadge severity={inc.severity} />
                  <span className="font-bold text-rose-400">Risk: {inc.risk_score}/100</span>
                </div>
                <div className="text-[11px] text-slate-400 flex justify-between pt-1 border-t border-slate-800/80">
                  <span>{inc.event_count} events grouped</span>
                  <span className="text-cyan-300 font-semibold">{inc.status}</span>
                </div>
              </div>
            ))}
          </div>

          {active && (
            <div className="lg:col-span-2 space-y-4">
              <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-cyan-500/15 pb-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <ModeLabelBadge mode={active.mode} label={active.data_label} />
                      <SeverityBadge severity={active.severity} />
                      <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-semibold">
                        Status: {active.status}
                      </span>
                    </div>
                    <h3 className="text-base font-bold text-white">{active.title}</h3>
                    <p className="text-xs text-slate-300">{active.evidence_summary}</p>
                  </div>

                  {onNavigateTab && (
                    <button
                      onClick={() => onNavigateTab("remediation")}
                      className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-cyan-500 text-slate-950 text-xs font-bold hover:bg-cyan-400 cursor-pointer shrink-0"
                    >
                      <span>Take Action & Fix</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div className="p-4 rounded-xl bg-[#030508] border border-slate-800 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 text-cyan-400 font-bold">
                        <Gauge className="w-4 h-4" /> Why This Risk Score?
                      </span>
                      <span className="text-base font-extrabold text-rose-400">{active.risk_score}/100</span>
                    </div>
                    {riskMeta && <div className={`font-semibold ${riskMeta.color}`}>{riskMeta.label}</div>}
                    <div className="space-y-2 pt-1">
                      {factorList.map((f) => (
                        <div key={f.name} className="space-y-0.5">
                          <div className="flex justify-between text-[11px] text-slate-300">
                            <span>{f.name}</span>
                            <span className="font-mono">{f.score} / {f.max}</span>
                          </div>
                          <div className="h-1.5 bg-slate-900 rounded-full overflow-hidden">
                            <div className="h-full bg-linear-to-r from-cyan-400 to-rose-500" style={{ width: `${Math.min(100, (f.score / f.max) * 100)}%` }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#030508] border border-purple-500/30 space-y-2.5">
                    <div className="text-purple-300 font-bold flex items-center gap-1.5">
                      <Cpu className="w-4 h-4" /> Top Clues Found by AI
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
                      <span>
                        Classification: <strong className="text-rose-400">{active.ml_prediction}</strong> ({Math.round((active.ml_confidence ?? 0) * 100)}% confident)
                      </span>
                      <span className="text-[11px] text-purple-300 font-mono">
                        Anomaly: {active.anomaly_score ?? 0}
                      </span>
                    </div>
                    <div className="space-y-2 pt-1">
                      {(active.shap_top_features || []).slice(0, 5).map((f) => (
                        <div key={f.feature} className="flex items-center gap-2 text-[11px]" title={`${f.feature}: ${f.value}`}>
                          <span className="w-40 text-slate-200 truncate">
                            {formatFeatureName(f.feature)}
                          </span>
                          <div className="flex-1 h-1.5 bg-slate-900 rounded-full overflow-hidden">
                            <div
                              className={`h-full ${f.contribution >= 0 ? "bg-rose-500" : "bg-emerald-400"}`}
                              style={{ width: `${Math.min(100, Math.abs(f.contribution) * 260)}%` }}
                            />
                          </div>
                          <span className={`w-20 text-right font-semibold ${f.contribution >= 0 ? "text-rose-400" : "text-emerald-400"}`}>
                            {f.contribution >= 0 ? "Risky" : "Normal"}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {Array.isArray(active.progression_stages) && active.progression_stages.length > 0 && (
                  <div className="p-3.5 rounded-xl bg-[#030508] border border-cyan-500/20 space-y-2 text-xs">
                    <div className="flex items-center gap-1.5 text-cyan-400 font-bold">
                      <Layers className="w-4 h-4" /> Step-by-Step Attack Timeline
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {active.progression_stages.map((st, idx) => (
                        <React.Fragment key={st}>
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" /> {st}
                          </span>
                          {idx < active.progression_stages.length - 1 && <ArrowRight className="w-3.5 h-3.5 text-slate-500" />}
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                )}

                <div className="p-3.5 rounded-xl bg-[#030508] border border-slate-800 space-y-2 text-xs">
                  <div className="flex items-center gap-1.5 text-cyan-400 font-bold">
                    <Clock className="w-4 h-4" /> Related Events ({(active.events || []).length})
                  </div>
                  <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
                    {(active.events || []).map((ev) => (
                      <div key={ev.id} className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800/80 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="text-slate-500 font-mono text-[11px]">
                              {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "-"}
                            </span>
                            <span className="text-white font-semibold truncate">{ev.event_type}</span>
                          </div>
                          <p className="text-[11px] text-slate-400 truncate">{ev.details}</p>
                        </div>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
