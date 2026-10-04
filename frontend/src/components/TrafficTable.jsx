import React, { useState } from 'react';
import { Search, Network, Download, Eye } from 'lucide-react';
import PacketModal from './PacketModal';

export default function TrafficTable({
  flows = [],
  onRefresh,
  isLoading = false,
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedProto, setSelectedProto] = useState('ALL');
  const [selectedStatus, setSelectedStatus] = useState('ALL');
  const [selectedFlow, setSelectedFlow] = useState(null);

  const filteredFlows = flows.filter((flow) => {
    const matchesProto =
      selectedProto === 'ALL' ||
      (flow.protocol && flow.protocol.toUpperCase() === selectedProto);

    const isNormal = flow.prediction && flow.prediction.toLowerCase().includes('benign');
    const matchesStatus =
      selectedStatus === 'ALL' ||
      (selectedStatus === 'NORMAL' && isNormal) ||
      (selectedStatus === 'INTRUSION' && !isNormal);

    const term = searchTerm.toLowerCase();
    const matchesSearch =
      !searchTerm ||
      (flow.source_ip && flow.source_ip.toLowerCase().includes(term)) ||
      (flow.destination_ip && flow.destination_ip.toLowerCase().includes(term)) ||
      String(flow.source_port).includes(term) ||
      String(flow.destination_port).includes(term) ||
      (flow.protocol && flow.protocol.toLowerCase().includes(term)) ||
      (flow.prediction && flow.prediction.toLowerCase().includes(term));

    return matchesProto && matchesStatus && matchesSearch;
  });

  const formatBytes = (bytes) => {
    if (!bytes && bytes !== 0) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const handleExportCSV = () => {
    const headers = [
      'ID',
      'Timestamp',
      'Protocol',
      'Source_IP',
      'Source_Port',
      'Destination_IP',
      'Destination_Port',
      'Duration_Sec',
      'Packets',
      'Bytes',
      'Prediction',
      'Confidence',
      'Status',
    ];
    const rows = filteredFlows.map((f) => [
      f.id,
      f.timestamp,
      f.protocol,
      f.source_ip,
      f.source_port,
      f.destination_ip,
      f.destination_port,
      f.duration || f.flow_duration || 0,
      f.packet_count,
      f.byte_count,
      `"${f.prediction || 'Benign'}"`,
      f.confidence || 0,
      f.prediction && f.prediction.toLowerCase().includes('benign') ? 'Normal' : 'Intrusion',
    ]);
    const csvContent =
      'data:text/csv;charset=utf-8,' +
      [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `cyberpulse_flows_${Date.now()}.csv`);
    link.click();
  };

  return (
    <>
      <div className="rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)] overflow-hidden flex flex-col font-mono text-xs">
        <div className="p-4 sm:p-5 border-b border-cyan-500/15 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-[#080d16]/50">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-[0_0_10px_rgba(0,240,255,0.2)]">
              <Network className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white tracking-wide">
                CAPTURED NETWORK FLOWS ({filteredFlows.length})
              </h3>
              <p className="text-[11px] text-slate-400 font-sans">
                Real-time 5-tuple reconstructed flows. Click any flow to view detailed telemetry and 77 features.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 sm:w-48">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-cyan-400" />
              <input
                type="text"
                placeholder="Search IP, port, attack..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-[#030508] border border-cyan-500/30 rounded-xl pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400 transition-all font-mono"
              />
            </div>

            <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/20 text-xs">
              {['ALL', 'NORMAL', 'INTRUSION'].map((st) => (
                <button
                  key={st}
                  onClick={() => setSelectedStatus(st)}
                  className={`px-2.5 py-1 rounded-lg transition-all cursor-pointer ${
                    selectedStatus === st
                      ? st === 'INTRUSION'
                        ? 'bg-rose-500 text-white font-bold shadow-[0_0_8px_#ff0055]'
                        : 'bg-cyan-500 text-slate-950 font-bold shadow-[0_0_8px_#00f0ff]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>

            <div className="inline-flex rounded-xl bg-[#030508] p-1 border border-cyan-500/20 text-xs">
              {['ALL', 'TCP', 'UDP', 'ICMP'].map((proto) => (
                <button
                  key={proto}
                  onClick={() => setSelectedProto(proto)}
                  className={`px-2.5 py-1 rounded-lg transition-all cursor-pointer ${
                    selectedProto === proto
                      ? 'bg-cyan-500 text-slate-950 font-bold shadow-[0_0_8px_#00f0ff]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>

            <button
              onClick={handleExportCSV}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#0b1322] border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/10 hover:border-cyan-400 text-xs font-semibold transition-all cursor-pointer"
              title="Export flows as CSV"
            >
              <Download className="w-3.5 h-3.5" />
              CSV
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#030508]/80 text-cyan-400/80 border-b border-cyan-500/15">
                <th className="py-3 px-3.5 font-semibold">SOURCE IP</th>
                <th className="py-3 px-3.5 font-semibold">DESTINATION IP</th>
                <th className="py-3 px-2.5 font-semibold">SRC PORT</th>
                <th className="py-3 px-2.5 font-semibold">DST PORT</th>
                <th className="py-3 px-2.5 font-semibold">PROTOCOL</th>
                <th className="py-3 px-3 font-semibold">FLOW DURATION</th>
                <th className="py-3 px-2.5 font-semibold">PACKETS</th>
                <th className="py-3 px-3 font-semibold">BYTES</th>
                <th className="py-3 px-3.5 font-semibold">PREDICTION</th>
                <th className="py-3 px-2.5 font-semibold">CONFIDENCE</th>
                <th className="py-3 px-2.5 text-center font-semibold">DETAILS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/40 text-slate-300">
              {filteredFlows.length > 0 ? (
                filteredFlows.map((flow, idx) => {
                  const isNormal = flow.prediction && flow.prediction.toLowerCase().includes('benign');
                  const durationSec = (flow.duration !== undefined ? flow.duration : (flow.flow_duration || 0));

                  return (
                    <tr
                      key={flow.id || idx}
                      onClick={() => setSelectedFlow(flow)}
                      className="hover:bg-cyan-500/5 transition-colors group cursor-pointer"
                    >
                      <td className="py-3 px-3.5 font-semibold text-cyan-200 whitespace-nowrap group-hover:text-cyan-400 transition-colors">
                        {flow.source_ip}
                      </td>

                      <td className="py-3 px-3.5 font-medium text-slate-300 whitespace-nowrap">
                        {flow.destination_ip}
                      </td>

                      <td className="py-3 px-2.5 font-mono text-slate-400 whitespace-nowrap">
                        {flow.source_port || '-'}
                      </td>

                      <td className="py-3 px-2.5 font-mono text-slate-400 whitespace-nowrap">
                        {flow.destination_port || '-'}
                      </td>

                      <td className="py-3 px-2.5 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                            flow.protocol === 'TCP'
                              ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                              : flow.protocol === 'UDP'
                              ? 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                              : 'bg-purple-500/15 text-purple-400 border border-purple-500/30'
                          }`}
                        >
                          {flow.protocol || 'TCP'}
                        </span>
                      </td>

                      <td className="py-3 px-3 text-slate-300 font-mono whitespace-nowrap">
                        {Number(durationSec).toFixed(3)}s
                      </td>

                      <td className="py-3 px-2.5 text-slate-300 whitespace-nowrap">
                        {(flow.packet_count || 1).toLocaleString()}
                      </td>

                      <td className="py-3 px-3 text-slate-300 whitespace-nowrap">
                        {formatBytes(flow.byte_count)}
                      </td>

                      <td className="py-3 px-3.5 whitespace-nowrap">
                        <span
                          className={`font-semibold ${
                            isNormal ? 'text-slate-300' : 'text-rose-400 font-bold'
                          }`}
                        >
                          {flow.prediction || 'Benign'}
                        </span>
                      </td>

                      <td className="py-3 px-2.5 text-slate-300 font-mono whitespace-nowrap">
                        {Math.round((flow.confidence || 0.95) * 100)}%
                      </td>

                      <td className="py-3 px-2.5 text-center whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedFlow(flow);
                          }}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-400 hover:bg-cyan-500/10 transition-colors cursor-pointer"
                          title="Inspect Flow Telemetry"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={11} className="py-8 text-center text-slate-500 font-sans">
                    {isLoading ? 'Loading network flow records...' : 'No network flows captured yet.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="p-3 bg-[#030508]/80 border-t border-cyan-500/15 text-xs text-slate-400 flex items-center justify-between">
          <span>Active flows: {filteredFlows.length} entries</span>
          {onRefresh && (
            <button
              onClick={onRefresh}
              className="text-cyan-400 hover:text-cyan-300 transition-colors underline underline-offset-2 cursor-pointer"
            >
              Refresh Flows
            </button>
          )}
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
