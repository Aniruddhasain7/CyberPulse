import React, { useState } from "react";
import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  BellRing,
  Radio,
  FlaskConical,
  Download,
  Play,
  Square,
  ArrowRight,
  CheckCircle2,
  Info,
} from "lucide-react";
import { TrafficChart, AttackChart } from "../components/Charts";
import SeverityBadge, { ModeLabelBadge } from "../components/SeverityBadge";
import { runDemoSimulation } from "../services/api";

function StatCard({ title, value, subtitle, icon: Icon, colorScheme = "cyan" }) {
  const colorMap = {
    cyan: "from-cyan-950/30 via-[#070b14] to-[#04060a] border-cyan-500/30 text-cyan-400",
    emerald: "from-emerald-950/30 via-[#070b14] to-[#04060a] border-emerald-500/30 text-emerald-400",
    rose: "from-rose-950/30 via-[#070b14] to-[#04060a] border-rose-500/30 text-rose-400",
    amber: "from-amber-950/30 via-[#070b14] to-[#04060a] border-amber-500/30 text-amber-400",
  };
  const cls = colorMap[colorScheme] || colorMap.cyan;
  return (
    <div className={`rounded-2xl border bg-linear-to-br ${cls} p-5 shadow-lg`}>
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-semibold text-slate-300">{title}</span>
        {Icon && <Icon className="w-4 h-4" />}
      </div>
      <div className="text-3xl font-extrabold font-orbitron text-white mb-1">{value}</div>
      {subtitle && <div className="text-xs text-slate-400">{subtitle}</div>}
    </div>
  );
}

const DEFAULT_SCENARIOS = [
  {
    id: "repeated_auth_failures",
    name: "Repeated Auth Failures",
    description: "Simulates repeated failed logins (Event ID 4625) to test brute-force detection and risk scoring.",
    default_target_ip: "198.51.100.24",
    default_target_port: 3389,
  },
  {
    id: "suspicious_network_communication",
    name: "DDoS / Network C2",
    description: "Simulates high-rate DDoS/C2 traffic to test 70-feature CIC-IDS2017 detection, firewall block, and verification.",
    default_target_ip: "198.51.100.42",
    default_target_port: 4444,
  },
  {
    id: "unusual_process_activity",
    name: "Unusual Process Activity",
    description: "Simulates suspicious PowerShell/script execution (Event ID 4688) to test anomaly scoring and AI clues.",
    default_target_ip: "198.51.100.55",
    default_target_port: 8443,
  },
  {
    id: "combined_incident",
    name: "Combined Multi-Stage Attack",
    description: "Simulates PortScan -> Auth Brute Force -> Unusual Process -> DDoS/C2 in one grouped threat.",
    default_target_ip: "198.51.100.42",
    default_target_port: 4444,
  },
  {
    id: "portscan_probe",
    name: "PortScan Recon",
    description: "Simulates rapid TCP port probing (CIC-IDS2017 PortScan profile) against local services.",
    default_target_ip: "198.51.100.42",
    default_target_port: 22,
  },
  {
    id: "dos_hulk_flood",
    name: "DoS Hulk HTTP Flood",
    description: "Simulates sustained HTTP DoS Hulk traffic with large payload bursts and high anomaly score.",
    default_target_ip: "198.51.100.42",
    default_target_port: 80,
  },
  {
    id: "ssh_patator",
    name: "SSH-Patator Brute Force",
    description: "Simulates automated SSH credential brute-forcing on port 22 (CIC-IDS2017 SSH-Patator profile).",
    default_target_ip: "198.51.100.24",
    default_target_port: 22,
  },
  {
    id: "ftp_patator",
    name: "FTP-Patator Brute Force",
    description: "Simulates automated FTP dictionary attacks on port 21 (CIC-IDS2017 FTP-Patator profile).",
    default_target_ip: "198.51.100.24",
    default_target_port: 21,
  },
];

const FRIENDLY_STEPS = [
  { num: "1", title: "Watch Activity", desc: "Checks Windows logs & network traffic" },
  { num: "2", title: "Spot & Score", desc: "AI finds threats & scores risk 0–100" },
  { num: "3", title: "Ask & Protect", desc: "Blocks threats only with your approval" },
  { num: "4", title: "Double-Check", desc: "Tests again to confirm threat stopped" },
];

export default function Dashboard({
  stats,
  trafficFlows = [],
  incidents = [],
  attackBreakdown = [],
  scenarios = [],
  isMonitoring,
  onToggleMonitoring,
  operatingMode = "live",
  onSwitchMode,
  onCollectWindows,
  isCollectingWindows = false,
  onRefresh,
  onNavigateTab,
  onToast,
}) {
  const [targetIp, setTargetIp] = useState("198.51.100.42");
  const [targetPort, setTargetPort] = useState(4444);
  const [runningScenario, setRunningScenario] = useState("");
  const [justSimulated, setJustSimulated] = useState(null);

  const totalEvents = stats?.total_events ?? 0;
  const totalIncidents = stats?.total_incidents ?? incidents.length;
  const containedIncidents = stats?.contained_incidents ?? incidents.filter((i) => i.status === "Contained").length;
  const pendingRemediations = stats?.pending_remediations ?? 0;
  const recentIncidents = incidents.slice(0, 6);
  const scenarioList = Array.isArray(scenarios) && scenarios.length > 0 ? scenarios : DEFAULT_SCENARIOS;

  const handleRunSim = async (sc) => {
    setRunningScenario(sc.id);
    setJustSimulated(null);
    try {
      const res = await runDemoSimulation({
        scenario: sc.id,
        target_ip: targetIp || sc.default_target_ip,
        target_port: Number(targetPort || sc.default_target_port),
        event_count: 5,
      });
      setJustSimulated(res);
      if (onToast) {
        onToast({
          message: `Demo complete: Created ${res.events_generated} test events and updated threats.`,
          type: "success",
        });
      }
      if (onRefresh) await onRefresh();
    } catch (err) {
      if (onToast) onToast({ message: err.message || "Simulation failed", type: "error" });
    } finally {
      setRunningScenario("");
    }
  };

  return (
    <div className="space-y-6 text-sm">
      <div className="rounded-2xl border border-cyan-500/30 bg-[#070b14]/95 p-5 sm:p-6 shadow-xl space-y-5">
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <ModeLabelBadge mode={operatingMode === "demo" ? "simulated" : "live"} />
              {operatingMode === "live" && (
                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                    isMonitoring
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                      : "bg-slate-800 text-slate-400 border-slate-700"
                  }`}
                >
                  {isMonitoring ? "Live Monitoring On" : "Live Monitoring Paused"}
                </span>
              )}
            </div>

            <h2 className="text-xl sm:text-2xl font-bold text-white font-orbitron">
              Welcome to NetGuard AI
            </h2>
            <p className="text-sm text-slate-300 max-w-2xl">
              Your smart security assistant watches for suspicious activity, explains why something looks risky, and helps you block and verify threats safely.
            </p>
          </div>

          {onSwitchMode && (
            <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/25 shrink-0 text-xs">
              <button
                onClick={() => onSwitchMode("live")}
                className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg font-semibold cursor-pointer ${
                  operatingMode === "live" ? "bg-emerald-500 text-slate-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <Radio className="w-3.5 h-3.5" />
                Live Mode
              </button>
              <button
                onClick={() => onSwitchMode("demo")}
                className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg font-semibold cursor-pointer ${
                  operatingMode === "demo" ? "bg-amber-500 text-slate-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <FlaskConical className="w-3.5 h-3.5" />
                Demo Simulator
              </button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 pt-2">
          {FRIENDLY_STEPS.map((st) => (
            <div key={st.num} className="p-3 rounded-xl bg-[#030508] border border-slate-800/90 flex items-start gap-2.5">
              <span className="w-6 h-6 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 text-xs font-bold flex items-center justify-center shrink-0">
                {st.num}
              </span>
              <div>
                <div className="text-xs font-bold text-white">{st.title}</div>
                <div className="text-[11px] text-slate-400 leading-snug mt-0.5">{st.desc}</div>
              </div>
            </div>
          ))}
        </div>

        {operatingMode === "live" ? (
          <div className="pt-3 border-t border-cyan-500/15 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <Info className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>
                <strong>Live Mode:</strong> Scans real Windows Event Logs, running programs, and network connections on your PC.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onCollectWindows && (
                <button
                  onClick={onCollectWindows}
                  disabled={isCollectingWindows}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-xs font-bold cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isCollectingWindows ? "Scanning..." : "Scan Windows Logs Now"}</span>
                </button>
              )}
              {onToggleMonitoring && (
                <button
                  onClick={onToggleMonitoring}
                  className={`flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold cursor-pointer ${
                    isMonitoring
                      ? "bg-rose-500/20 border border-rose-500/40 text-rose-300"
                      : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
                  }`}
                >
                  {isMonitoring ? <><Square className="w-3.5 h-3.5 fill-current" /> Pause Live Monitor</> : <><Play className="w-3.5 h-3.5 fill-current" /> Start Live Monitor</>}
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="pt-3 border-t border-amber-500/25 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-amber-200">
                <strong>Demo Simulator Mode:</strong> Pick any practice attack below to see how NetGuard AI detects, scores, blocks, and verifies it. <em>(Safe test data — not a real attack.)</em>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-400">Test IP:</span>
                <input
                  type="text"
                  value={targetIp}
                  onChange={(e) => setTargetIp(e.target.value)}
                  className="w-32 bg-[#030508] border border-amber-500/30 rounded-lg px-2 py-1 text-amber-200 font-mono"
                />
                <span className="text-slate-400">Port:</span>
                <input
                  type="number"
                  value={targetPort}
                  onChange={(e) => setTargetPort(Number(e.target.value))}
                  className="w-16 bg-[#030508] border border-amber-500/30 rounded-lg px-2 py-1 text-amber-200 font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {scenarioList.map((sc) => (
                <button
                  key={sc.id}
                  disabled={Boolean(runningScenario)}
                  onClick={() => handleRunSim(sc)}
                  className="p-3.5 rounded-xl bg-[#030508] hover:bg-amber-500/10 border border-amber-500/30 text-left transition-all cursor-pointer flex flex-col justify-between gap-2 disabled:opacity-60"
                >
                  <div>
                    <div className="font-bold text-amber-300 text-xs flex items-center justify-between">
                      <span>{sc.name}</span>
                      <Play className="w-3.5 h-3.5 fill-current shrink-0" />
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{sc.description}</p>
                  </div>
                  <span className="text-[11px] text-cyan-300 font-semibold">
                    {runningScenario === sc.id ? "Running..." : "Click to Simulate →"}
                  </span>
                </button>
              ))}
            </div>

            {justSimulated && (
              <div className="p-3.5 rounded-xl bg-emerald-950/25 border border-emerald-500/40 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 text-emerald-300 font-semibold">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    Simulated <strong>{justSimulated.scenario}</strong> ({justSimulated.events_generated} events). Next, inspect why it was flagged or block it!
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => onNavigateTab && onNavigateTab("incidents")}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 font-semibold cursor-pointer"
                  >
                    1. See Threats & Risk
                  </button>
                  <button
                    onClick={() => onNavigateTab && onNavigateTab("remediation")}
                    className="px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 font-bold cursor-pointer flex items-center gap-1"
                  >
                    <span>2. Block & Verify</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Events Logged"
          value={totalEvents.toLocaleString()}
          subtitle={`Real: ${stats?.live_events ?? 0} • Demo: ${stats?.simulated_events ?? 0}`}
          icon={Activity}
          colorScheme="cyan"
        />
        <StatCard
          title="Threats Found"
          value={totalIncidents.toLocaleString()}
          subtitle={`Active: ${stats?.open_incidents ?? 0} • Needs Review: ${stats?.escalated_incidents ?? 0}`}
          icon={ShieldAlert}
          colorScheme="rose"
        />
        <StatCard
          title="Threats Stopped"
          value={containedIncidents.toLocaleString()}
          subtitle={`${stats?.verifications_count ?? 0} verified fix(es)`}
          icon={ShieldCheck}
          colorScheme="emerald"
        />
        <StatCard
          title="Waiting for Approval"
          value={pendingRemediations.toLocaleString()}
          subtitle="Suggested fixes ready for you"
          icon={BellRing}
          colorScheme="amber"
        />
      </div>

      <TrafficChart isLive={isMonitoring} flows={trafficFlows} />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1">
          <AttackChart data={attackBreakdown} />
        </div>

        <div className="lg:col-span-2 rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/15 pb-3">
            <h3 className="text-sm font-bold text-white">Recent Threats & Incidents</h3>
            {onNavigateTab && (
              <button
                onClick={() => onNavigateTab("incidents")}
                className="text-xs text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer"
              >
                See All ({incidents.length}) →
              </button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="pb-2">What Happened</th>
                  <th className="pb-2">Source Type</th>
                  <th className="pb-2">Severity</th>
                  <th className="pb-2">Risk Score</th>
                  <th className="pb-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40 text-slate-300">
                {recentIncidents.length > 0 ? (
                  recentIncidents.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => onNavigateTab && onNavigateTab("incidents")}
                      className="hover:bg-cyan-500/5 cursor-pointer"
                    >
                      <td className="py-2.5 pr-3">
                        <div className="font-semibold text-white truncate max-w-xs">{inc.title}</div>
                        <div className="text-[11px] text-slate-400">{inc.event_count} related events</div>
                      </td>
                      <td className="py-2.5 pr-3"><ModeLabelBadge mode={inc.mode} label={inc.data_label} /></td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={inc.severity} /></td>
                      <td className="py-2.5 pr-3 font-bold text-rose-400">{inc.risk_score}/100</td>
                      <td className="py-2.5 font-semibold text-cyan-300">{inc.status}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-400">
                      No threats detected yet. Try scanning Windows logs in Live Mode or click a card in Demo Simulator!
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
