import React, { useState } from 'react';
import {
  Search,
  ShieldAlert,
  Check,
  Clock,
  CheckCheck,
  Trash2,
  Download,
  Eye,
} from 'lucide-react';
import SeverityBadge from './SeverityBadge';
import PacketModal from './PacketModal';

export default function AlertTable({
  alerts = [],
  onResolve,
  onResolveAll,
  onUpdateAlertStatus,
  onDeleteAlert,
  onClearResolved,
  onClearAll,
  isLoading = false,
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selectedFlow, setSelectedFlow] = useState(null);

  const filteredAlerts = alerts.filter((alert) => {
    const isAck = alert.status === 'Acknowledged' || alert.status === 'Resolved';
    const matchesStatus =
      statusFilter === 'ALL' ||
      (statusFilter === 'NEW' && !isAck) ||
      (statusFilter === 'ACKNOWLEDGED' && isAck);

    const term = searchTerm.toLowerCase();
    const matchesSearch =
      !searchTerm ||
      (alert.attack_type && alert.attack_type.toLowerCase().includes(term)) ||
      (alert.source_ip && alert.source_ip.toLowerCase().includes(term)) ||
      (alert.destination_ip && alert.destination_ip.toLowerCase().includes(term)) ||
      (alert.severity && alert.severity.toLowerCase().includes(term));

    return matchesStatus && matchesSearch;
  });

  const newCount = alerts.filter((a) => a.status !== 'Acknowledged' && a.status !== 'Resolved').length;
  const ackCount = alerts.filter((a) => a.status === 'Acknowledged' || a.status === 'Resolved').length;

  const handleExportCsv = () => {
    const headers = ['ID', 'Attack_Type', 'Severity', 'Confidence', 'Source_IP', 'Destination_IP', 'Status', 'Timestamp', 'Description'];
    const rows = filteredAlerts.map((a) => [
      a.id,
      `"${a.attack_type}"`,
      a.severity,
      a.confidence || 0,
      a.source_ip,
      a.destination_ip,
      a.status,
      a.timestamp,
      `"${a.description || ''}"`,
    ]);
    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const encoded = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encoded);
    link.setAttribute('download', `cyberpulse_alerts_${Date.now()}.csv`);
    link.click();
  };

  return (
    <>
      <div className="rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)] overflow-hidden flex flex-col font-mono text-xs">
        <div className="p-4 sm:p-5 border-b border-cyan-500/15 flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 bg-[#080d16]/50">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-rose-500/10 text-rose-400 border border-rose-500/30 shadow-[0_0_10px_rgba(255,0,85,0.25)]">
              <ShieldAlert className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-bold text-white tracking-wide">
                  AI INTRUSION ALERTS ({filteredAlerts.length})
                </h3>
                {newCount > 0 && (
                  <span className="px-2 py-0.2 rounded-full bg-rose-500/20 text-rose-400 border border-rose-500/30 text-[10px] font-bold">
                    {newCount} New
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 font-sans">
                True positive intrusions classified by deep learning model. IDS observation only.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {newCount > 0 && onResolveAll && (
              <button
                onClick={onResolveAll}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/25 text-xs font-bold transition-all cursor-pointer"
                title="Acknowledge all new alerts"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                Acknowledge All
              </button>
            )}

            {ackCount > 0 && onClearResolved && (
              <button
                onClick={onClearResolved}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#0b1322] border border-slate-700 text-slate-400 hover:text-rose-400 text-xs font-bold transition-all cursor-pointer"
                title="Clear acknowledged alerts"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear Acknowledged
              </button>
            )}

            {alerts.length > 0 && onClearAll && (
              <button
                onClick={onClearAll}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#0b1322] border border-rose-500/30 text-rose-300 hover:bg-rose-500/20 text-xs font-bold transition-all cursor-pointer"
                title="Clear all alerts"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear All
              </button>
            )}

            <button
              onClick={handleExportCsv}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#0b1322] border border-cyan-500/30 text-cyan-300 hover:text-white text-xs font-bold transition-all cursor-pointer"
              title="Export alerts as CSV"
            >
              <Download className="w-3.5 h-3.5" />
              CSV
            </button>

            <div className="relative flex-1 sm:w-44">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-cyan-400" />
              <input
                type="text"
                placeholder="Search threat, IP..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl pl-9 pr-3 py-1.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400 text-xs"
              />
            </div>

            <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/20 text-xs">
              {['ALL', 'NEW', 'ACKNOWLEDGED'].map((status) => (
                <button
                  key={status}
                  onClick={() => setStatusFilter(status)}
                  className={`px-2.5 py-1 rounded-lg transition-all cursor-pointer ${
                    statusFilter === status
                      ? 'bg-cyan-500 text-slate-950 font-bold shadow-[0_0_8px_#00f0ff]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {status}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#030508]/80 text-cyan-400/80 border-b border-cyan-500/15">
                <th className="py-3 px-4 font-semibold">ATTACK SIGNATURE</th>
                <th className="py-3 px-3 font-semibold">SEVERITY</th>
                <th className="py-3 px-3 font-semibold">CONF</th>
                <th className="py-3 px-4 font-semibold">SOURCE IP</th>
                <th className="py-3 px-4 font-semibold">DESTINATION IP</th>
                <th className="py-3 px-3 font-semibold">STATUS</th>
                <th className="py-3 px-4 font-semibold">TIMESTAMP</th>
                <th className="py-3 px-4 font-semibold text-right">DETAILS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/40 text-slate-300">
              {filteredAlerts.length > 0 ? (
                filteredAlerts.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => {
                      if (alert.flow_id || alert.traffic_flow_id) {
                        setSelectedFlow({
                          id: alert.flow_id || alert.traffic_flow_id,
                          source_ip: alert.source_ip,
                          destination_ip: alert.destination_ip,
                          prediction: alert.attack_type,
                          confidence: alert.confidence,
                          timestamp: alert.timestamp,
                          is_intrusion: true,
                        });
                      }
                    }}
                    className="hover:bg-rose-500/5 transition-colors group cursor-pointer"
                  >
                    <td className="py-3 px-4 font-semibold text-white whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <span className="w-2 h-2 rounded-full bg-rose-500 shadow-[0_0_6px_#ff0055]"></span>
                        <span className="group-hover:text-rose-300 transition-colors font-bold">
                          {alert.attack_type}
                        </span>
                      </div>
                      {alert.description && (
                        <p className="text-[10px] text-slate-400 font-sans mt-0.5 truncate max-w-xs">
                          {alert.description}
                        </p>
                      )}
                    </td>

                    <td className="py-3 px-3 whitespace-nowrap">
                      <SeverityBadge severity={alert.severity} />
                    </td>

                    <td className="py-3 px-3 text-slate-300 whitespace-nowrap font-bold">
                      {Math.round((alert.confidence || 0.85) * 100)}%
                    </td>

                    <td className="py-3 px-4 text-cyan-300 whitespace-nowrap font-bold">
                      {alert.source_ip}
                    </td>

                    <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                      {alert.destination_ip || 'Local Network'}
                    </td>

                    <td className="py-3 px-3 whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      {(() => {
                        const isAcknowledged = alert.status === 'Acknowledged' || alert.status === 'Resolved';
                        return (
                          <button
                            onClick={() => onUpdateAlertStatus && onUpdateAlertStatus(alert.id, isAcknowledged ? 'New' : 'Acknowledged')}
                            className={`px-2.5 py-1 rounded-lg border text-[11px] font-bold transition-all cursor-pointer ${
                              isAcknowledged
                                ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/25'
                                : 'bg-rose-500/15 text-rose-400 border-rose-500/30 hover:bg-rose-500/25'
                            }`}
                          >
                            {isAcknowledged ? 'Acknowledged' : 'New'}
                          </button>
                        );
                      })()}
                    </td>

                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <Clock className="w-3 h-3 text-slate-500" />
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : 'Recent'}
                      </div>
                    </td>

                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5" onClick={(e) => e.stopPropagation()}>
                      {(alert.flow_id || alert.traffic_flow_id) && (
                        <button
                          onClick={() => {
                            setSelectedFlow({
                              id: alert.flow_id || alert.traffic_flow_id,
                              source_ip: alert.source_ip,
                              destination_ip: alert.destination_ip,
                              prediction: alert.attack_type,
                              confidence: alert.confidence,
                              timestamp: alert.timestamp,
                              is_intrusion: true,
                            });
                          }}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-400 hover:bg-cyan-500/10 transition-colors cursor-pointer"
                          title="View Flow Details"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                      )}

                      {alert.status !== 'Acknowledged' && alert.status !== 'Resolved' && onResolve && (
                        <button
                          onClick={() => onResolve(alert.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/30 text-[11px] font-bold transition-all cursor-pointer active:scale-95"
                          title="Acknowledge Alert"
                        >
                          <Check className="w-3 h-3" />
                          Acknowledge
                        </button>
                      )}

                      {onDeleteAlert && (
                        <button
                          onClick={() => onDeleteAlert(alert.id)}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer"
                          title="Delete Alert Record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500 font-sans">
                    {isLoading ? 'Checking for intrusion alerts...' : 'No intrusion alerts detected.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="p-3 bg-[#030508]/80 border-t border-cyan-500/15 text-xs text-slate-400 flex items-center justify-between">
          <span>Active alerts: {filteredAlerts.length} entries</span>
        </div>
      </div>

      {selectedFlow && (
        <PacketModal
          flow={selectedFlow}
          onClose={() => setSelectedFlow(null)}
        />
      )}
    </>
  );
}
