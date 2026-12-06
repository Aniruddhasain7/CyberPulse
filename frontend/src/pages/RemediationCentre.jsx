import React, { useState } from "react";
import {
  ShieldCheck,
  Check,
  XCircle,
  Play,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  Search,
  FlaskConical,
} from "lucide-react";
import { ModeLabelBadge } from "../components/SeverityBadge";
import {
  approveRemediation,
  executeRemediation,
  rollbackRemediation,
  checkFirewallRule,
  verifyIncident,
} from "../services/api";

export default function RemediationCentre({
  remediations = [],
  verifications = [],
  windowsAdmin = false,
  onRefresh,
  onToast,
}) {
  const [busyId, setBusyId] = useState(null);
  const [verifyMode, setVerifyMode] = useState("auto");

  const notify = (msg, type = "success") => {
    if (onToast) onToast({ message: msg, type });
  };

  const handleAction = async (id, fn) => {
    setBusyId(id);
    try {
      const res = await fn();
      notify(res?.message || "Done!", "success");
      if (onRefresh) await onRefresh();
    } catch (err) {
      notify(err.message || "Could not complete action.", "error");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6 text-sm">
      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white font-orbitron">Protection & Fix</h2>
          </div>
          <p className="text-xs sm:text-sm text-slate-300">
            NetGuard AI never blocks anything automatically without asking you first. Follow the 3 easy steps below to approve a block, apply it safely, and check that the threat stopped.
          </p>
        </div>

        <span
          className={`px-3 py-1.5 rounded-xl border text-xs font-semibold shrink-0 ${
            windowsAdmin
              ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
              : "bg-cyan-500/15 border-cyan-500/35 text-cyan-300"
          }`}
        >
          {windowsAdmin
            ? "Admin Mode: Direct Windows Firewall Ready"
            : "Standard Mode: Safe Demo Test & Real Firewall (prompts UAC)"}
        </span>
      </div>

      <div className="space-y-4">
        {remediations.length === 0 ? (
          <div className="p-10 rounded-2xl border border-cyan-500/20 bg-[#070b14]/90 text-center space-y-2">
            <ShieldCheck className="w-10 h-10 text-emerald-400/60 mx-auto" />
            <p className="text-base font-bold text-white">No Fixes Needed Right Now</p>
            <p className="text-xs text-slate-400">
              When NetGuard AI finds a high-risk threat, a recommended block action will appear here for your approval.
            </p>
          </div>
        ) : (
          remediations.map((rem) => {
            const incVerifications = verifications.filter(
              (v) => v.remediation_action_id === rem.id || v.incident_id === rem.incident_id
            );
            const latestVer = incVerifications[0] || null;
            const isBusy = busyId === rem.id;

            return (
              <div key={rem.id} className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 space-y-4 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-cyan-500/15 pb-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-cyan-400 font-bold">Suggested Fix #{rem.id} (Threat #{rem.incident_id})</span>
                      <ModeLabelBadge mode={rem.mode} label={rem.data_label} />
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                          rem.approval_status === "Approved"
                            ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                            : rem.approval_status === "Rejected"
                            ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                            : "bg-amber-500/15 text-amber-300 border-amber-500/30"
                        }`}
                      >
                        {rem.approval_status}
                      </span>
                      <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-slate-800 border border-slate-700 text-slate-200">
                        {rem.execution_status}
                      </span>
                    </div>

                    <div className="text-sm font-bold text-white">
                      Block {rem.direction === "in" ? "Incoming" : "Outgoing"} Traffic to {rem.target_ip}
                      {rem.target_port ? ` (Port ${rem.target_port})` : ""}
                    </div>
                    <p className="text-slate-300">{rem.rationale}</p>
                    <p className="text-[11px] text-slate-400">
                      <strong>Safety Check:</strong> {rem.validation_notes} • <strong>Impact:</strong> {rem.operational_impact}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div className="p-3.5 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
                    <div className="font-bold text-cyan-300">Step 1: Approve or Dismiss</div>
                    <p className="text-[11px] text-slate-400">Decide whether to allow NetGuard AI to block this connection.</p>
                    {rem.approval_status === "Pending Approval" ? (
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          disabled={isBusy}
                          onClick={() => handleAction(rem.id, () => approveRemediation(rem.id, true))}
                          className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 font-bold hover:bg-emerald-400 cursor-pointer"
                        >
                          <Check className="w-3.5 h-3.5" /> Approve
                        </button>
                        <button
                          disabled={isBusy}
                          onClick={() => handleAction(rem.id, () => approveRemediation(rem.id, false))}
                          className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-500/20 border border-rose-500/40 text-rose-300 font-semibold cursor-pointer"
                        >
                          <XCircle className="w-3.5 h-3.5" /> Dismiss
                        </button>
                      </div>
                    ) : rem.approval_status === "Approved" ? (
                      <div className="text-emerald-400 font-semibold pt-1">✓ Approved</div>
                    ) : (
                      <div className="text-rose-400 font-semibold pt-1">✕ Dismissed</div>
                    )}
                  </div>

                  <div className="p-3.5 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
                    <div className="font-bold text-cyan-300">Step 2: Apply Block</div>
                    <p className="text-[11px] text-slate-400">Apply safely in Demo Test mode or on the real Windows Firewall.</p>
                    <div className="flex flex-wrap gap-2 pt-1">
                      {rem.approval_status === "Approved" && (
                        <>
                          <button
                            disabled={isBusy}
                            onClick={() => handleAction(rem.id, () => executeRemediation(rem.id, true))}
                            className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-500/40 text-amber-300 font-semibold hover:bg-amber-500/30 cursor-pointer"
                          >
                            <FlaskConical className="w-3.5 h-3.5" /> Safe Demo Test
                          </button>
                          <button
                            disabled={isBusy}
                            onClick={() => handleAction(rem.id, () => executeRemediation(rem.id, false))}
                            title="Applies a real Windows Defender Firewall rule (will show Windows UAC prompt if not already Admin)"
                            className="flex items-center gap-1 px-3 py-1.5 rounded-lg font-bold bg-cyan-500 text-slate-950 hover:bg-cyan-400 cursor-pointer disabled:opacity-60"
                          >
                            <Play className="w-3.5 h-3.5" /> Real Firewall
                          </button>
                        </>
                      )}
                      {(rem.execution_status.startsWith("Executed") || rem.rule_verified_active) && (
                        <button
                          disabled={isBusy}
                          onClick={() => handleAction(rem.id, () => rollbackRemediation(rem.id))}
                          className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/35 text-rose-300 font-semibold cursor-pointer"
                        >
                          <RotateCcw className="w-3.5 h-3.5" /> Undo Block
                        </button>
                      )}
                      <button
                        disabled={isBusy}
                        onClick={() =>
                          handleAction(rem.id, async () => {
                            const r = await checkFirewallRule(rem.id);
                            return { message: `Firewall rule active: ${r.rule_active ? "Yes" : "No"}` };
                          })
                        }
                        className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white cursor-pointer"
                      >
                        <Search className="w-3.5 h-3.5" /> Check Rule
                      </button>
                    </div>
                  </div>

                  <div className="p-3.5 rounded-xl bg-[#030508] border border-slate-800 space-y-2">
                    <div className="font-bold text-purple-300">Step 3: Verify It Worked</div>
                    <p className="text-[11px] text-slate-400">Test traffic before and after blocking to confirm the threat stopped.</p>
                    {rem.approval_status === "Rejected" ? (
                      <div className="text-slate-500 italic pt-1">Skipped — this fix was dismissed.</div>
                    ) : (
                      <div className="flex flex-col gap-2 pt-1">
                        <select
                          value={verifyMode}
                          onChange={(e) => setVerifyMode(e.target.value)}
                          className="bg-[#070b14] border border-purple-500/35 rounded-lg px-2 py-1.5 text-purple-200"
                        >
                          <option value="auto">Automatic Check (Recommended)</option>
                          <option value="reduced">Test Case: Threat Stopped</option>
                          <option value="continuing">Test Case: Threat Still Active</option>
                        </select>
                        <button
                          disabled={isBusy}
                          onClick={() =>
                            handleAction(rem.id, () =>
                              verifyIncident(rem.incident_id, {
                                remediationActionId: rem.id,
                                simulateOutcome: verifyMode,
                              })
                            )
                          }
                          className="flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-500 text-white font-bold hover:bg-purple-400 cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Run Verification Check
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                {rem.execution_output && (
                  <div className="p-3 rounded-xl bg-[#030508] border border-slate-800 text-[11px] text-slate-300 font-mono whitespace-pre-wrap">
                    {rem.execution_output}
                  </div>
                )}

                {latestVer && (
                  <div
                    className={`p-4 rounded-xl border space-y-3 ${
                      latestVer.criteria_met
                        ? "bg-emerald-950/20 border-emerald-500/40"
                        : "bg-rose-950/20 border-rose-500/40"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-bold text-sm">
                        {latestVer.criteria_met ? (
                          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                        ) : (
                          <AlertTriangle className="w-5 h-5 text-rose-400" />
                        )}
                        <span className={latestVer.criteria_met ? "text-emerald-300" : "text-rose-300"}>
                          {latestVer.criteria_met
                            ? `Threat Stopped! (${latestVer.reduction_percent}% blocked)`
                            : `Still Active — Needs Further Review (${latestVer.reduction_percent}% blocked)`}
                        </span>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                      <div className="p-2.5 rounded-lg bg-[#030508]">
                        <span className="text-slate-500 block text-[11px]">Before Fix (Allowed)</span>
                        <strong className="text-rose-400 text-sm">{latestVer.before_successful}</strong>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[#030508]">
                        <span className="text-slate-500 block text-[11px]">After Fix (Blocked)</span>
                        <strong className="text-emerald-400 text-sm">{latestVer.after_blocked}</strong>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[#030508]">
                        <span className="text-slate-500 block text-[11px]">After Fix (Got Through)</span>
                        <strong className={`text-sm ${latestVer.after_successful === 0 ? "text-emerald-400" : "text-rose-400"}`}>
                          {latestVer.after_successful}
                        </strong>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[#030508]">
                        <span className="text-slate-500 block text-[11px]">Rule Active?</span>
                        <strong className="text-white text-sm">{latestVer.rule_active_checked ? "Yes" : "No"}</strong>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300">{latestVer.notes}</p>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
