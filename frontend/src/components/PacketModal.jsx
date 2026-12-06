import React, { useState, useEffect } from 'react';
import {
  X,
  Terminal,
  Activity,
  Cpu,
  Layers,
  ChevronDown,
  ChevronUp,
  Clock,
  ShieldCheck,
  ShieldAlert,
  Search,
} from 'lucide-react';
import { fetchFlowDetail, formatFeatureName } from '../services/api';

export default function PacketModal({ flow, onClose }) {
  const [detailedFlow, setDetailedFlow] = useState(flow);
  const [showFeatures, setShowFeatures] = useState(false);
  const [featureSearch, setFeatureSearch] = useState('');

  useEffect(() => {
    if (flow?.id) {
      setDetailedFlow(flow);
      fetchFlowDetail(flow.id)
        .then((data) => {
          if (data && !data.error) {
            setDetailedFlow(data);
          }
        })
        .catch(() => {});
    }
  }, [flow]);

  if (!detailedFlow) return null;

  const current = detailedFlow;
  const isIntrusion = current.is_intrusion || (current.prediction && current.prediction.toLowerCase() !== 'benign');
  const features = current.features || {};
  const featureEntries = Object.entries(features);

  const filteredFeatures = featureEntries.filter(([k]) =>
    k.toLowerCase().includes(featureSearch.toLowerCase())
  );

  const formatBytes = (b) => {
    if (b === undefined || b === null) return '0 B';
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  };

  const tcpFlags = current.tcp_flags || {
    syn: current.syn_count || 0,
    ack: current.ack_count || 0,
    fin: current.fin_count || 0,
    rst: current.rst_count || 0,
    psh: current.psh_count || 0,
    urg: current.urg_count || 0,
    cwe: current.cwe_count || 0,
    ece: current.ece_count || 0,
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-black/85 backdrop-blur-md animate-fadeIn">
      <div className="relative w-full max-w-3xl bg-[#070b14] border border-cyan-500/40 rounded-2xl shadow-[0_0_60px_rgba(0,240,255,0.25)] overflow-hidden flex flex-col max-h-[90vh] font-mono text-xs">
        <div className="p-4 sm:p-5 border-b border-cyan-500/20 bg-[#090e18] flex items-center justify-between">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`p-2.5 rounded-xl border shrink-0 ${
                isIntrusion
                  ? 'bg-rose-500/10 border-rose-500/30 text-rose-400 shadow-[0_0_12px_rgba(244,63,94,0.3)]'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 shadow-[0_0_12px_rgba(16,185,129,0.3)]'
              }`}
            >
              {isIntrusion ? <ShieldAlert className="w-5 h-5" /> : <ShieldCheck className="w-5 h-5" />}
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="text-base font-bold text-white tracking-wide font-orbitron truncate">
                  Connection Details #{current.id || 'LIVE'}
                </h3>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider ${
                    isIntrusion
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40 shadow-[0_0_8px_rgba(244,63,94,0.3)]'
                      : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-[0_0_8px_rgba(16,185,129,0.3)]'
                  }`}
                >
                  {isIntrusion ? current.prediction : 'Normal Traffic'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 flex items-center gap-1.5 mt-0.5">
                <Clock className="w-3 h-3 text-cyan-400" />
                <span>
                  {current.timestamp ? new Date(current.timestamp).toLocaleString() : 'Active session'}
                </span>
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer shrink-0 ml-2"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-4 sm:p-6 overflow-y-auto space-y-5">
          <div className="p-4 rounded-xl bg-[#030508] border border-cyan-500/25 space-y-3">
            <span className="text-[10px] uppercase font-bold text-cyan-400 tracking-wider flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" />
              1. Source & Destination
            </span>
            <div className="grid grid-cols-2 sm:grid-cols-6 gap-3 pt-1">
              <div className="col-span-2">
                <span className="text-[10px] text-slate-500 block">SOURCE IP : PORT</span>
                <span className="text-cyan-300 font-bold text-xs break-all">
                  {current.source_ip}:{current.source_port || 'ANY'}
                </span>
              </div>
              <div className="col-span-2">
                <span className="text-[10px] text-slate-500 block">DESTINATION IP : PORT</span>
                <span className="text-slate-200 font-bold text-xs break-all">
                  {current.destination_ip}:{current.destination_port || 'ANY'}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">PROTOCOL</span>
                <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-bold text-[11px] inline-block mt-0.5">
                  {current.protocol || 'TCP'}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block">DURATION</span>
                <span className="text-slate-300 font-bold text-xs block mt-0.5">
                  {(current.flow_duration ?? current.duration ?? 0).toFixed(4)}s
                </span>
              </div>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#030508] border border-cyan-500/25 space-y-3">
            <span className="text-[10px] uppercase font-bold text-cyan-400 tracking-wider flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5" />
              2. Flow Traffic Telemetry
            </span>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">FORWARD PACKETS</span>
                <span className="text-white font-bold text-sm">
                  {(current.fwd_packets ?? current.packet_count ?? 1).toLocaleString()}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">BACKWARD PACKETS</span>
                <span className="text-white font-bold text-sm">
                  {(current.bwd_packets ?? 0).toLocaleString()}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">FORWARD BYTES</span>
                <span className="text-cyan-300 font-bold text-sm">
                  {formatBytes(current.fwd_bytes ?? current.source_bytes)}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">BACKWARD BYTES</span>
                <span className="text-cyan-300 font-bold text-sm">
                  {formatBytes(current.bwd_bytes ?? current.destination_bytes)}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">PACKETS / SEC</span>
                <span className="text-emerald-400 font-bold text-sm">
                  {(current.packet_rate || 0).toLocaleString()}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">BYTES / SEC</span>
                <span className="text-purple-400 font-bold text-sm">
                  {(current.byte_rate || 0).toLocaleString()}
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-[#070b14] border border-slate-800 col-span-2">
                <span className="text-[10px] text-slate-500 block">AVERAGE PACKET LENGTH</span>
                <span className="text-white font-bold text-sm">
                  {current.avg_packet_length || (current.packet_count ? Math.round(current.byte_count / current.packet_count) : 0)} Bytes
                </span>
              </div>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#030508] border border-cyan-500/25 space-y-3">
            <span className="text-[10px] uppercase font-bold text-cyan-400 tracking-wider flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              3. TCP Control Flags
            </span>
            <div className="grid grid-cols-4 sm:grid-cols-8 gap-2 pt-1">
              {[
                { name: 'SYN', count: tcpFlags.syn },
                { name: 'ACK', count: tcpFlags.ack },
                { name: 'FIN', count: tcpFlags.fin },
                { name: 'RST', count: tcpFlags.rst },
                { name: 'PSH', count: tcpFlags.psh },
                { name: 'URG', count: tcpFlags.urg || 0 },
                { name: 'CWE', count: tcpFlags.cwe || 0 },
                { name: 'ECE', count: tcpFlags.ece || 0 },
              ].map((flag) => (
                <div
                  key={flag.name}
                  className={`p-2.5 rounded-xl border text-center transition-all ${
                    flag.count > 0
                      ? 'bg-cyan-500/15 border-cyan-400 text-cyan-300 shadow-[0_0_8px_rgba(0,240,255,0.2)]'
                      : 'bg-[#070b14] border-slate-800 text-slate-500'
                  }`}
                >
                  <span className="text-[10px] block font-bold">{flag.name}</span>
                  <span className="text-xs font-black mt-0.5 block">{flag.count}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#030508] border border-cyan-500/25 space-y-3">
            <span className="text-[10px] uppercase font-bold text-cyan-400 tracking-wider flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" />
              4. AI Model Inference
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
              <div className="p-3 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">PREDICTION / CLASS</span>
                <span
                  className={`text-sm font-bold block mt-1 ${
                    isIntrusion ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {current.prediction || 'Benign'}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">AI CONFIDENCE SCORE</span>
                <span className="text-white font-bold text-sm block mt-1">
                  {Math.round((current.confidence ?? 0.95) * 1000) / 10}%
                </span>
              </div>
              <div className="p-3 rounded-lg bg-[#070b14] border border-slate-800">
                <span className="text-[10px] text-slate-500 block">DETECTION TIME</span>
                <span className="text-slate-300 font-bold text-xs block mt-1 truncate">
                  {current.timestamp ? new Date(current.timestamp).toLocaleTimeString() : 'Current'}
                </span>
              </div>
            </div>
          </div>

          <div className="border border-cyan-500/20 rounded-xl overflow-hidden bg-[#030508]">
            <button
              type="button"
              onClick={() => setShowFeatures(!showFeatures)}
              className="w-full p-3.5 flex items-center justify-between text-left hover:bg-cyan-500/5 transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span className="text-xs font-bold text-white tracking-wide">
                  VIEW AI MODEL CLUES
                </span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                  {featureEntries.length} Features
                </span>
              </div>
              {showFeatures ? (
                <ChevronUp className="w-4 h-4 text-cyan-400" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" />
              )}
            </button>

            {showFeatures && (
              <div className="p-4 border-t border-cyan-500/15 space-y-3 bg-[#050810]">
                <div className="flex items-center justify-between gap-3">
                  <p className="text-[11px] text-slate-400 font-sans">
                    Connection statistics evaluated by Isolation Forest and Random Forest.
                  </p>
                  <div className="relative w-48 shrink-0">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-cyan-400" />
                    <input
                      type="text"
                      placeholder="Filter features..."
                      value={featureSearch}
                      onChange={(e) => setFeatureSearch(e.target.value)}
                      className="w-full bg-[#030508] border border-cyan-500/30 rounded-lg pl-8 pr-2 py-1 text-[11px] text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>

                {filteredFeatures.length > 0 ? (
                  <div className="max-h-60 overflow-y-auto rounded-lg border border-slate-800 divide-y divide-slate-800/60 bg-[#030508]">
                    <table className="w-full text-left text-[11px]">
                      <thead>
                        <tr className="bg-[#070b14] text-cyan-400 sticky top-0 border-b border-slate-800">
                          <th className="py-2 px-3 font-semibold">#</th>
                          <th className="py-2 px-3 font-semibold">FEATURE NAME</th>
                          <th className="py-2 px-3 font-semibold text-right">VALUE</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/40 text-slate-300">
                        {filteredFeatures.map(([featKey, featVal], idx) => (
                          <tr key={featKey} className="hover:bg-cyan-500/5">
                            <td className="py-1.5 px-3 text-slate-500 w-10">{idx + 1}</td>
                            <td className="py-1.5 px-3 text-slate-300 font-medium">
                              <div>{formatFeatureName(featKey)}</div>
                              {formatFeatureName(featKey) !== featKey && (
                                <div className="text-[10px] text-slate-500">{featKey}</div>
                              )}
                            </td>
                            <td className="py-1.5 px-3 text-right font-bold text-cyan-300">
                              {typeof featVal === 'number' ? (
                                Number.isInteger(featVal) ? featVal : featVal.toFixed(4)
                              ) : (
                                String(featVal)
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="py-6 text-center text-slate-500">
                    No features match filter.
                  </div>
                )}
              </div>
            )}
          </div>

        </div>

        <div className="p-4 bg-[#050810] border-t border-cyan-500/20 flex items-center justify-between">
          <span className="text-[11px] text-slate-500 font-sans">
            NetGuard AI Connection Inspector
          </span>
          <button
            onClick={onClose}
            className="px-5 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 font-bold transition-colors cursor-pointer"
          >
            Close Flow
          </button>
        </div>
      </div>
    </div>
  );
}
