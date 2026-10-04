import React, { useState } from 'react';
import {
  Save,
  Cpu,
  Radio,
  CheckCircle2,
  RotateCcw,
  Play,
  Square,
} from 'lucide-react';

export default function Settings({
  captureInterface = 'default',
  onChangeInterface,
  promiscuousMode = true,
  confidenceThreshold = 0.80,
  onChangeConfidenceThreshold,
  flowIdleTimeout = 5,
  onChangeFlowIdleTimeout,
  onSaveSettings,
  onFactoryReset,
  isMonitoring = false,
  onToggleMonitoring,
  isTogglingMonitoring = false,
}) {
  const [isSaved, setIsSaved] = useState(false);

  const handleSave = async (e) => {
    e.preventDefault();
    if (onSaveSettings) {
      await onSaveSettings({
        captureInterface,
        promiscuousMode,
        confidenceThreshold,
        flowIdleTimeout: Number(flowIdleTimeout),
      });
    }
    setIsSaved(true);
    setTimeout(() => setIsSaved(false), 3000);
  };

  return (
    <div className="max-w-4xl space-y-6 font-mono text-xs">

      <div className="p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)]">
        <h2 className="text-xl font-bold text-white tracking-wide font-orbitron">
          NIDS CONFIGURATION & PARAMETERS
        </h2>
        <p className="text-xs sm:text-sm text-slate-400 font-sans mt-1">
          Configure real network interface capture, flow reconstruction timeout, and AI detection confidence threshold. (IDS Only — Non-blocking observation).
        </p>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        <div className="rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 p-5 backdrop-blur-xl shadow-[0_4px_25px_rgba(0,0,0,0.7)] space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-cyan-500/15">
            <div className="flex items-center gap-2.5">
              <Radio className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white uppercase tracking-wider font-orbitron">
                1. NETWORK PACKET CAPTURE
              </h3>
            </div>

            {onToggleMonitoring && (
              <button
                type="button"
                onClick={onToggleMonitoring}
                disabled={isTogglingMonitoring}
                className={`inline-flex items-center gap-2 px-4 py-1.5 rounded-xl font-bold text-xs transition-all ${
                  isTogglingMonitoring
                    ? 'bg-slate-800 text-slate-400'
                    : isMonitoring
                    ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30'
                    : 'bg-cyan-500 text-slate-950 hover:bg-cyan-400 shadow-[0_0_15px_rgba(0,240,255,0.4)]'
                }`}
              >
                {isMonitoring ? (
                  <>
                    <Square className="w-3.5 h-3.5 fill-current" />
                    STOP CAPTURE
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" />
                    START CAPTURE
                  </>
                )}
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-slate-300 font-semibold mb-1.5">
                Capture Interface (NIC)
              </label>
              <select
                value={captureInterface}
                onChange={(e) => onChangeInterface && onChangeInterface(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
              >
                <option value="default">Default Adapter (Auto)</option>
                <option value="Ethernet">Ethernet NIC</option>
                <option value="Wi-Fi">Wi-Fi (Wireless Adapter)</option>
                <option value="Loopback">Loopback (127.0.0.1)</option>
              </select>
              <span className="text-[10px] text-slate-500 mt-1 block">Selected network adapter for Scapy packet sniffing</span>
            </div>

            <div>
              <label className="block text-slate-300 font-semibold mb-1.5">
                Flow Timeout (seconds)
              </label>
              <input
                type="number"
                value={flowIdleTimeout}
                onChange={(e) => onChangeFlowIdleTimeout && onChangeFlowIdleTimeout(Number(e.target.value))}
                min="1"
                max="120"
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
              />
              <span className="text-[10px] text-slate-500 mt-1 block">Idle inactivity duration before completing 5-tuple flow</span>
            </div>
          </div>
        </div>

        <div className="rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 p-5 backdrop-blur-xl shadow-[0_4px_25px_rgba(0,0,0,0.7)] space-y-4">
          <div className="flex items-center gap-2.5 pb-3 border-b border-cyan-500/15">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white uppercase tracking-wider font-orbitron">
              2. DETECTION SETTINGS
            </h3>
          </div>

          <div className="max-w-xl">
            <div className="flex justify-between items-center mb-1.5">
              <label className="text-slate-300 font-semibold">
                Detection Confidence Threshold
              </label>
              <span className="text-cyan-400 font-bold font-mono">
                {Math.round(confidenceThreshold * 100)}%
              </span>
            </div>
            <input
              type="range"
              min="0.50"
              max="0.99"
              step="0.01"
              value={confidenceThreshold}
              onChange={(e) => onChangeConfidenceThreshold && onChangeConfidenceThreshold(Number(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer mt-1"
            />
            <div className="flex justify-between text-[10px] text-slate-500 mt-0.5">
              <span>50% (High Sensitivity)</span>
              <span>99% (Strict Assurance)</span>
            </div>
            <p className="text-[11px] text-slate-400 mt-2 font-sans">
              Flows classified as intrusions with prediction confidence at or above this threshold generate formal intrusion alerts.
            </p>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row items-center justify-between gap-4 pt-2">
          {onFactoryReset && (
            <button
              type="button"
              onClick={onFactoryReset}
              className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold transition-all cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Defaults</span>
            </button>
          )}

          <div className="flex items-center gap-3">
            {isSaved && (
              <span className="text-emerald-400 flex items-center gap-1 font-bold">
                <CheckCircle2 className="w-4 h-4" />
                Settings saved!
              </span>
            )}
            <button
              type="submit"
              className="flex items-center gap-2 px-6 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-black tracking-wider shadow-[0_0_20px_rgba(0,240,255,0.4)] transition-all active:scale-95 cursor-pointer"
            >
              <Save className="w-4 h-4 stroke-[2.5]" />
              <span>SAVE CONFIGURATION</span>
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
