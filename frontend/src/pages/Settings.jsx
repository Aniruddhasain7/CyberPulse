import React, { useState } from "react";
import {
  Save,
  Cpu,
  Radio,
  CheckCircle2,
  RotateCcw,
  Play,
  Square,
  BellRing,
  Sparkles,
} from "lucide-react";
import {
  getDesktopNotificationPermission,
  requestDesktopNotificationPermission,
} from "../utils/notifications";

export default function Settings({
  operatingMode = "live",
  onChangeOperatingMode,
  captureInterface = "default",
  onChangeInterface,
  promiscuousMode = true,
  confidenceThreshold = 0.80,
  onChangeConfidenceThreshold,
  flowIdleTimeout = 5,
  onChangeFlowIdleTimeout,
  assetCriticality = "High",
  onChangeAssetCriticality,
  collectWindowsLogs = true,
  onToggleWindowsLogs,
  collectNetworkFlows = true,
  onToggleNetworkFlows,
  collectProcessEvents = true,
  onToggleProcessEvents,
  correlationWindowSec = 300,
  onChangeCorrelationWindow,
  verificationThresholdPct = 60,
  onChangeVerificationThreshold,
  popupNotificationsEnabled = true,
  onTogglePopupNotifications,
  desktopNotificationsEnabled = false,
  onChangeDesktopNotifications,
  notificationMinRiskScore = 0,
  onChangeNotificationMinRiskScore,
  popupAutoDismissSec = 8,
  onChangePopupAutoDismissSec,
  soundAlertsEnabled = false,
  onToggleSoundAlerts,
  onTestPopup,
  onSaveSettings,
  onFactoryReset,
  isMonitoring = false,
  onToggleMonitoring,
  isTogglingMonitoring = false,
}) {
  const [isSaved, setIsSaved] = useState(false);
  const [desktopPerm, setDesktopPerm] = useState(() => getDesktopNotificationPermission());

  const handleToggleDesktopNotifications = async () => {
    const next = !desktopNotificationsEnabled;
    if (!next) {
      if (onChangeDesktopNotifications) onChangeDesktopNotifications(false);
      return;
    }
    const perm = await requestDesktopNotificationPermission();
    setDesktopPerm(perm);
    if (onChangeDesktopNotifications) {
      onChangeDesktopNotifications(perm === "granted");
    }
  };

  const handleSave = async (e) => {
    e.preventDefault();
    if (onSaveSettings) {
      await onSaveSettings({
        operatingMode,
        captureInterface,
        promiscuousMode,
        confidenceThreshold,
        flowIdleTimeout: Number(flowIdleTimeout),
        assetCriticality,
        collectWindowsLogs,
        collectNetworkFlows,
        collectProcessEvents,
        correlationWindowSec: Number(correlationWindowSec),
        verificationThresholdPct: Number(verificationThresholdPct),
        popupNotificationsEnabled: Boolean(popupNotificationsEnabled),
        desktopNotificationsEnabled: Boolean(desktopNotificationsEnabled),
        notificationMinRiskScore: Number(notificationMinRiskScore),
        popupAutoDismissSec: Number(popupAutoDismissSec),
        soundAlertsEnabled: Boolean(soundAlertsEnabled),
      });
    }
    setIsSaved(true);
    setTimeout(() => setIsSaved(false), 3000);
  };

  return (
    <div className="max-w-4xl space-y-6 text-xs">
      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90">
        <h2 className="text-xl font-bold text-white font-orbitron">Settings</h2>
        <p className="text-xs sm:text-sm text-slate-300 mt-1">
          Choose which activity sources NetGuard AI watches, how sensitive threat alerts should be, and how important this computer is for risk scoring.
        </p>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        <div className="rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-cyan-500/15">
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white">1. Mode & What to Watch</h3>
            </div>

            {onToggleMonitoring && (
              <button
                type="button"
                onClick={onToggleMonitoring}
                disabled={isTogglingMonitoring}
                className={`inline-flex items-center gap-2 px-4 py-1.5 rounded-xl font-bold cursor-pointer ${
                  isMonitoring
                    ? "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                    : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
                }`}
              >
                {isMonitoring ? <><Square className="w-3.5 h-3.5 fill-current" /> Pause</> : <><Play className="w-3.5 h-3.5 fill-current" /> Start</>}
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Default Mode</label>
              <select
                value={operatingMode}
                onChange={(e) => onChangeOperatingMode && onChangeOperatingMode(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              >
                <option value="live">Live Mode (Real PC Activity)</option>
                <option value="demo">Demo Simulator (Practice)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Network Adapter</label>
              <select
                value={captureInterface}
                onChange={(e) => onChangeInterface && onChangeInterface(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              >
                <option value="default">Automatic (Default)</option>
                <option value="Ethernet">Ethernet</option>
                <option value="Wi-Fi">Wi-Fi</option>
                <option value="Loopback">Localhost (127.0.0.1)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Connection Timeout (sec)</label>
              <input
                type="number"
                value={flowIdleTimeout}
                onChange={(e) => onChangeFlowIdleTimeout && onChangeFlowIdleTimeout(Number(e.target.value))}
                min="1"
                max="120"
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
            <label className="flex items-center gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <input type="checkbox" checked={collectWindowsLogs} onChange={onToggleWindowsLogs} className="accent-cyan-400" />
              <span className="text-slate-200">Windows Event Logs</span>
            </label>
            <label className="flex items-center gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <input type="checkbox" checked={collectNetworkFlows} onChange={onToggleNetworkFlows} className="accent-cyan-400" />
              <span className="text-slate-200">Live Network Traffic</span>
            </label>
            <label className="flex items-center gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <input type="checkbox" checked={collectProcessEvents} onChange={onToggleProcessEvents} className="accent-cyan-400" />
              <span className="text-slate-200">Running Programs</span>
            </label>
          </div>
        </div>

        <div className="rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 p-5 space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-cyan-500/15">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white">2. Risk Scoring & Sensitivity</h3>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Device Importance</label>
              <select
                value={assetCriticality}
                onChange={(e) => onChangeAssetCriticality && onChangeAssetCriticality(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              >
                <option value="Critical">Critical (Server / Primary PC)</option>
                <option value="High">High (Workstation)</option>
                <option value="Medium">Medium (Standard PC)</option>
                <option value="Low">Low (Test Device)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Grouping Window (sec)</label>
              <input
                type="number"
                min="30"
                max="3600"
                value={correlationWindowSec}
                onChange={(e) => onChangeCorrelationWindow && onChangeCorrelationWindow(Number(e.target.value))}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              />
            </div>

            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Required Threat Drop (%)</label>
              <input
                type="number"
                min="10"
                max="100"
                value={verificationThresholdPct}
                onChange={(e) => onChangeVerificationThreshold && onChangeVerificationThreshold(Number(e.target.value))}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              />
            </div>
          </div>

          <div className="max-w-xl pt-2">
            <div className="flex justify-between items-center mb-1.5">
              <label className="text-slate-200 font-semibold">Minimum AI Confidence to Alert</label>
              <span className="text-cyan-400 font-bold">{Math.round(confidenceThreshold * 100)}%</span>
            </div>
            <input
              type="range"
              min="0.50"
              max="0.99"
              step="0.01"
              value={confidenceThreshold}
              onChange={(e) => onChangeConfidenceThreshold && onChangeConfidenceThreshold(Number(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer"
            />
          </div>
        </div>

        <div className="rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-cyan-500/15">
            <div className="flex items-center gap-2">
              <BellRing className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white">3. Popup & Desktop Notifications</h3>
            </div>
            {onTestPopup && (
              <button
                type="button"
                onClick={() =>
                  onTestPopup({
                    popupNotificationsEnabled,
                    desktopNotificationsEnabled,
                    soundAlertsEnabled,
                  })
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/35 text-purple-300 font-semibold cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>Send Test Popup</span>
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="flex items-center justify-between gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <div>
                <div className="text-slate-200 font-semibold">In-App Threat Popups</div>
                <div className="text-[11px] text-slate-400">Floating alert cards when threats appear</div>
              </div>
              <input
                type="checkbox"
                checked={popupNotificationsEnabled}
                onChange={onTogglePopupNotifications}
                className="accent-cyan-400 shrink-0"
              />
            </label>

            <label className="flex items-center justify-between gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <div>
                <div className="text-slate-200 font-semibold">Windows / Browser Popups</div>
                <div className="text-[11px] text-slate-400">
                  {desktopPerm === "granted"
                    ? "Browser permission granted"
                    : desktopPerm === "denied"
                    ? "Blocked in browser settings"
                    : desktopPerm === "unsupported"
                    ? "Unavailable in this browser"
                    : "OS toast even when minimized"}
                </div>
              </div>
              <input
                type="checkbox"
                checked={desktopNotificationsEnabled}
                onChange={handleToggleDesktopNotifications}
                disabled={desktopPerm === "unsupported"}
                className="accent-cyan-400 shrink-0"
              />
            </label>

            <label className="flex items-center justify-between gap-2 p-3 rounded-xl bg-[#030508] border border-slate-800 cursor-pointer">
              <div>
                <div className="text-slate-200 font-semibold">Alert Sound Chime</div>
                <div className="text-[11px] text-slate-400">Play a subtle tone on new alerts</div>
              </div>
              <input
                type="checkbox"
                checked={soundAlertsEnabled}
                onChange={onToggleSoundAlerts}
                className="accent-cyan-400 shrink-0"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Minimum Risk Score to Popup</label>
              <select
                value={notificationMinRiskScore}
                onChange={(e) =>
                  onChangeNotificationMinRiskScore && onChangeNotificationMinRiskScore(Number(e.target.value))
                }
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              >
                <option value={0}>All Threats (0+ / Low & above)</option>
                <option value={30}>Moderate & Above (30+ / 100)</option>
                <option value={60}>Elevated & Above (60+ / 100)</option>
                <option value={80}>High & Critical Only (80+ / 100)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-200 font-semibold mb-1.5">Popup Auto-Dismiss Timing</label>
              <select
                value={popupAutoDismissSec}
                onChange={(e) =>
                  onChangePopupAutoDismissSec && onChangePopupAutoDismissSec(Number(e.target.value))
                }
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white"
              >
                <option value={5}>5 seconds</option>
                <option value={8}>8 seconds (Default)</option>
                <option value={15}>15 seconds</option>
                <option value={0}>Stay until dismissed</option>
              </select>
            </div>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row items-center justify-between gap-4 pt-2">
          {onFactoryReset && (
            <button
              type="button"
              onClick={onFactoryReset}
              className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Everything</span>
            </button>
          )}

          <div className="flex items-center gap-3">
            {isSaved && (
              <span className="text-emerald-400 flex items-center gap-1 font-bold">
                <CheckCircle2 className="w-4 h-4" />
                Saved!
              </span>
            )}
            <button
              type="submit"
              className="flex items-center gap-2 px-6 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold cursor-pointer"
            >
              <Save className="w-4 h-4" />
              <span>Save Settings</span>
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
