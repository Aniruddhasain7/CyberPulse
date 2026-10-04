import React, { useState } from 'react';
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  Network,
  TrendingUp,
  Eye,
} from 'lucide-react';
import { TrafficChart, AttackChart } from '../components/Charts';
import PacketModal from '../components/PacketModal';

function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  colorScheme = 'cyan',
}) {
  const colorMap = {
    cyan: {
      gradient: 'from-cyan-950/30 via-[#070b14] to-[#04060a]',
      border: 'border-cyan-500/30 hover:border-cyan-400 hover:shadow-[0_0_20px_rgba(0,240,255,0.25)]',
      iconBg: 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-[0_0_10px_rgba(0,240,255,0.2)]',
    },
    emerald: {
      gradient: 'from-emerald-950/30 via-[#070b14] to-[#04060a]',
      border: 'border-emerald-500/30 hover:border-emerald-400 hover:shadow-[0_0_20px_rgba(168,85,247,0.25)]',
      iconBg: 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 shadow-[0_0_10px_rgba(16,185,129,0.2)]',
    },
    rose: {
      gradient: 'from-rose-950/30 via-[#070b14] to-[#04060a]',
      border: 'border-rose-500/30 hover:border-rose-400 hover:shadow-[0_0_20px_rgba(244,63,94,0.25)]',
      iconBg: 'bg-rose-500/10 text-rose-400 border border-rose-500/30 shadow-[0_0_10px_rgba(244,63,94,0.2)]',
    },
    purple: {
      gradient: 'from-purple-950/30 via-[#070b14] to-[#04060a]',
      border: 'border-purple-500/30 hover:border-purple-400 hover:shadow-[0_0_20px_rgba(168,85,247,0.25)]',
      iconBg: 'bg-purple-500/10 text-purple-400 border border-purple-500/30 shadow-[0_0_10px_rgba(168,85,247,0.2)]',
    },
  };

  const scheme = colorMap[colorScheme] || colorMap.cyan;

  return (
    <div
      className={`relative overflow-hidden rounded-2xl border ${scheme.border} bg-linear-to-br ${scheme.gradient} p-5 backdrop-blur-xl transition-all duration-300 hover:-translate-y-0.5 shadow-[0_10px_30px_rgba(0,0,0,0.8)]`}
    >
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-orbitron">
          {title}
        </span>
        {Icon && (
          <div className={`p-2.5 rounded-xl ${scheme.iconBg}`}>
            <Icon className="w-4 h-4 stroke-[2.2]" />
          </div>
        )}
      </div>

      <div className="text-3xl font-extrabold font-orbitron tracking-tight text-white mb-1.5 drop-shadow-[0_0_12px_rgba(255,255,255,0.2)]">
        {value}
      </div>

      {subtitle && (
        <div className="text-xs font-medium text-slate-400 flex items-center gap-1.5 font-mono">
          <span>{subtitle}</span>
        </div>
      )}
    </div>
  );
}

export default function Dashboard({
  stats,
  trafficFlows = [],
  alerts = [],
  attackBreakdown = [],
  isMonitoring,
  isTogglingMonitoring = false,
  toggleAction = '',
  onNavigateTab,
  captureInterface = 'default',
  onChangeInterface,
}) {
  const [selectedFlow, setSelectedFlow] = useState(null);

  const totalFlows = stats?.total_flows ?? trafficFlows.length;
  const normalFlows = stats?.normal_flows ?? trafficFlows.filter((f) => f.prediction && f.prediction.toLowerCase().includes('benign')).length;
  const intrusionsDetected = stats?.intrusions_detected ?? alerts.length;
  const detectionRate = totalFlows > 0 ? (stats?.detection_rate ?? (intrusionsDetected / totalFlows * 100).toFixed(1)) : '0.0';

  const recentDetections = alerts.slice(0, 7);

  return (
    <div className="space-y-6 font-mono text-xs">
      <div className="relative overflow-hidden rounded-2xl border border-cyan-500/30 bg-[#070b14]/90 p-5 sm:p-6 backdrop-blur-2xl shadow-[0_10px_40px_rgba(0,0,0,0.9)]">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full font-bold uppercase tracking-wider transition-colors ${
                  isTogglingMonitoring
                    ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40 shadow-[0_0_10px_rgba(245,158,11,0.3)]'
                    : isMonitoring
                    ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 shadow-[0_0_10px_rgba(0,255,157,0.3)]'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {isTogglingMonitoring ? (
                  <span className="w-2 h-2 rounded-full bg-amber-400 animate-ping"></span>
                ) : isMonitoring ? (
                  <span className="w-2 h-2 rounded-full bg-emerald-400 cyber-pulse-dot"></span>
                ) : null}
                {isTogglingMonitoring
                  ? toggleAction === 'stopping' ? 'STOPPING CAPTURE...' : 'STARTING CAPTURE...'
                  : isMonitoring ? 'PACKET CAPTURE ACTIVE' : 'PACKET CAPTURE STOPPED'}
              </span>

              <span className="px-2.5 py-1 rounded-full bg-[#030508] border border-cyan-500/25 text-cyan-300 text-[11px]">
                NIDS MODE: OBSERVE & ANALYZE (IDS ONLY)
              </span>
            </div>

            <h2 className="text-xl sm:text-2xl font-black text-white tracking-wide font-orbitron">
              AI NETWORK INTRUSION DETECTION SYSTEM
            </h2>
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[#030508] border border-cyan-500/30 text-xs font-mono">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-slate-400">NIC:</span>
              <select
                value={captureInterface}
                onChange={(e) => onChangeInterface && onChangeInterface(e.target.value)}
                className="bg-transparent text-cyan-300 font-bold focus:outline-none cursor-pointer"
              >
                <option value="default" className="bg-[#070b14] text-white">Default Adapter</option>
                <option value="Ethernet" className="bg-[#070b14] text-white">Ethernet</option>
                <option value="Wi-Fi" className="bg-[#070b14] text-white">Wi-Fi</option>
                <option value="Loopback" className="bg-[#070b14] text-white">Loopback (127.0.0.1)</option>
              </select>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-5">
        <StatCard
          title="Total Flows"
          value={totalFlows.toLocaleString()}
          subtitle="Reconstructed 5-tuple flows"
          icon={Activity}
          colorScheme="cyan"
        />

        <StatCard
          title="Normal Flows"
          value={normalFlows.toLocaleString()}
          subtitle="Benign legitimate network activity"
          icon={ShieldCheck}
          colorScheme="emerald"
        />

        <StatCard
          title="Intrusions Detected"
          value={intrusionsDetected.toLocaleString()}
          subtitle="AI-classified security threats"
          icon={ShieldAlert}
          colorScheme="rose"
        />

        <StatCard
          title="Detection Rate"
          value={`${detectionRate}%`}
          subtitle="Threat ratio across traffic"
          icon={TrendingUp}
          colorScheme="purple"
        />
      </div>

      <div>
        <TrafficChart isLive={isMonitoring} flows={trafficFlows} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1">
          <AttackChart data={attackBreakdown} />
        </div>

        <div className="lg:col-span-2 rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)] p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-cyan-500/15 pb-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <h3 className="text-sm font-bold text-white tracking-wide">
                RECENT INTRUSION DETECTIONS
              </h3>
            </div>
            {onNavigateTab && (
              <button
                onClick={() => onNavigateTab('alerts')}
                className="text-cyan-400 hover:text-cyan-300 text-xs font-bold transition-colors cursor-pointer"
              >
                View All Alerts ({alerts.length}) →
              </button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-cyan-400/80 border-b border-slate-800 text-[11px]">
                  <th className="pb-2 font-semibold">TIME</th>
                  <th className="pb-2 font-semibold">SOURCE IP</th>
                  <th className="pb-2 font-semibold">DESTINATION IP</th>
                  <th className="pb-2 font-semibold">PROTOCOL</th>
                  <th className="pb-2 font-semibold">ATTACK TYPE</th>
                  <th className="pb-2 font-semibold">CONFIDENCE</th>
                  <th className="pb-2 text-right font-semibold">DETAILS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40 text-slate-300">
                {recentDetections.length > 0 ? (
                  recentDetections.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => {
                        if (alert.flow_id || alert.traffic_flow_id) {
                          setSelectedFlow({
                            id: alert.flow_id || alert.traffic_flow_id,
                            source_ip: alert.source_ip,
                            destination_ip: alert.destination_ip,
                            protocol: alert.protocol || 'TCP',
                            prediction: alert.attack_type,
                            confidence: alert.confidence,
                            timestamp: alert.timestamp,
                            is_intrusion: true,
                          });
                        }
                      }}
                      className="hover:bg-rose-500/5 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 text-slate-400 whitespace-nowrap">
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : 'Recent'}
                      </td>
                      <td className="py-2.5 font-bold text-cyan-300 whitespace-nowrap">
                        {alert.source_ip}
                      </td>
                      <td className="py-2.5 text-slate-300 whitespace-nowrap">
                        {alert.destination_ip || '10.0.0.1'}
                      </td>
                      <td className="py-2.5 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                          {alert.protocol || 'TCP'}
                        </span>
                      </td>
                      <td className="py-2.5 whitespace-nowrap">
                        <span className="font-bold text-rose-400">
                          {alert.attack_type}
                        </span>
                      </td>
                      <td className="py-2.5 font-bold text-slate-200 whitespace-nowrap">
                        {Math.round((alert.confidence || 0.85) * 100)}%
                      </td>
                      <td className="py-2.5 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedFlow({
                              id: alert.flow_id || alert.traffic_flow_id,
                              source_ip: alert.source_ip,
                              destination_ip: alert.destination_ip,
                              protocol: alert.protocol || 'TCP',
                              prediction: alert.attack_type,
                              confidence: alert.confidence,
                              timestamp: alert.timestamp,
                              is_intrusion: true,
                            });
                          }}
                          className="p-1 rounded text-cyan-400 hover:text-white hover:bg-cyan-500/10 cursor-pointer"
                          title="Inspect Flow"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-slate-500 font-sans">
                      No intrusion threats detected yet. Network traffic is normal.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {selectedFlow && (
        <PacketModal
          flow={selectedFlow}
          onClose={() => setSelectedFlow(null)}
        />
      )}
    </div>
  );
}
