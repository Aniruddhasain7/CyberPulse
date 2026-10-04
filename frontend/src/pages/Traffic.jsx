import React from 'react';
import {
  RefreshCw,
  Network,
  Trash2,
} from 'lucide-react';
import TrafficTable from '../components/TrafficTable';
import { TrafficChart } from '../components/Charts';

export default function Traffic({
  trafficFlows = [],
  onRefresh,
  isRefreshing,
  isMonitoring,
  onClearTraffic,
  captureInterface = 'default',
  onChangeInterface,
}) {
  return (
    <div className="space-y-6 font-mono text-xs">

      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 p-5 rounded-2xl border border-cyan-500/25 bg-[#070b14]/90 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)]">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <h2 className="text-xl font-bold text-white tracking-wide font-orbitron">
              LIVE NETWORK TRAFFIC FLOWS
            </h2>
            {isMonitoring && <span className="w-2 h-2 rounded-full bg-cyan-400 cyber-pulse-dot"></span>}
          </div>
          <p className="text-xs sm:text-sm text-slate-400 font-sans">
            Real bidirectional network flows reconstructed from raw Scapy socket capture. Click any flow to view detailed telemetry, TCP flags, and all 77 model features.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#0b1322] border border-cyan-500/30">
            <Network className="w-3.5 h-3.5 text-cyan-400" />
            <span className="text-slate-400 text-[11px]">NIC:</span>
            <select
              value={captureInterface}
              onChange={(e) => onChangeInterface && onChangeInterface(e.target.value)}
              className="bg-transparent text-cyan-300 font-bold focus:outline-none cursor-pointer text-xs"
            >
              <option value="default" className="bg-[#070b14] text-white">Default Adapter</option>
              <option value="Ethernet" className="bg-[#070b14] text-white">Ethernet</option>
              <option value="Wi-Fi" className="bg-[#070b14] text-white">Wi-Fi</option>
              <option value="Loopback" className="bg-[#070b14] text-white">Loopback (127.0.0.1)</option>
            </select>
          </div>


          {onClearTraffic && (
            <button
              onClick={onClearTraffic}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#0b1322] hover:bg-rose-500/20 text-slate-400 hover:text-rose-300 border border-slate-700 hover:border-rose-500/40 transition-all cursor-pointer font-bold"
              title="Clear traffic flows and reset flow counters"
            >
              <Trash2 className="w-3.5 h-3.5 text-rose-400" />
              <span>Clear Flows</span>
            </button>
          )}

          <button
            onClick={onRefresh}
            className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#0b1322] hover:bg-[#111c33] text-cyan-300 border border-cyan-500/30 font-semibold transition-all cursor-pointer"
            title="Refresh Flow Buffer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>
      </div>

      <TrafficChart isLive={isMonitoring} flows={trafficFlows} />

      <TrafficTable
        flows={trafficFlows}
        onRefresh={onRefresh}
        isLoading={isRefreshing}
      />
    </div>
  );
}
