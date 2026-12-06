import React, { useState, useEffect } from 'react';
import { Activity, ShieldAlert, Cpu, ShieldCheck } from 'lucide-react';

export function TrafficChart({ isLive = true, flows = [] }) {
  const [metric, setMetric] = useState('packets');
  const [hoveredPoint, setHoveredPoint] = useState(null);

  const buildPointsFromFlows = () => {
    const count = 20;
    const now = Date.now();
    const intervalMs = 2000;
    const pts = [];

    const recent = Array.isArray(flows) && flows.length > 0 ? [...flows].slice(0, count).reverse() : [];

    for (let i = count - 1; i >= 0; i--) {
      const t = new Date(now - i * intervalMs);
      const timeStr = `${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}:${String(t.getSeconds()).padStart(2, '0')}`;
      
      const flowIndex = count - 1 - i;
      const matching = recent[flowIndex];

      if (matching) {
        const isNormal = matching.prediction ? (matching.prediction.toLowerCase().includes('benign') || matching.prediction.toLowerCase().includes('normal')) : true;
        const pkts = matching.packet_count || 1;
        pts.push({
          time: matching.timestamp ? new Date(matching.timestamp).toLocaleTimeString() : timeStr,
          normal_packets: isNormal ? pkts : 0,
          suspicious_packets: isNormal ? 0 : pkts,
          normal_flows: isNormal ? 1 : 0,
          suspicious_flows: isNormal ? 0 : 1,
          total_packets: pkts,
        });
      } else {
        pts.push({
          time: timeStr,
          normal_packets: 0,
          suspicious_packets: 0,
          normal_flows: 0,
          suspicious_flows: 0,
          total_packets: 0,
        });
      }
    }
    return pts;
  };

  const [dataPoints, setDataPoints] = useState(buildPointsFromFlows);

  useEffect(() => {
    setDataPoints(buildPointsFromFlows());
  }, [flows]);

  const width = 760;
  const height = 210;
  const paddingLeft = 50;
  const paddingRight = 25;
  const paddingTop = 25;
  const paddingBottom = 35;

  const graphWidth = width - paddingLeft - paddingRight;
  const graphHeight = height - paddingTop - paddingBottom;

  const normalValues = dataPoints.map((d) => (metric === 'packets' ? d.normal_packets : d.normal_flows));
  const suspiciousValues = dataPoints.map((d) => (metric === 'packets' ? d.suspicious_packets : d.suspicious_flows));
  const maxNormal = Math.max(...normalValues, 0);
  const maxSuspicious = Math.max(...suspiciousValues, 0);
  const rawMax = Math.max(maxNormal, maxSuspicious, 1);

  const getNiceMax = (val) => {
    if (val <= 5) return 10;
    if (val <= 15) return 20;
    if (val <= 40) return 50;
    if (val <= 80) return 100;
    if (val <= 200) return 250;
    return Math.ceil((val * 1.25) / 50) * 50;
  };

  const maxValue = getNiceMax(rawMax);

  const getPoints = (values) => {
    return dataPoints.map((d, index) => {
      const x = paddingLeft + (index / Math.max(dataPoints.length - 1, 1)) * graphWidth;
      const val = values[index] || 0;
      const y = height - paddingBottom - (val / maxValue) * graphHeight;
      return { x, y, val, time: d.time, normal_val: normalValues[index], suspicious_val: suspiciousValues[index] };
    });
  };

  const normalPoints = getPoints(normalValues);
  const suspiciousPoints = getPoints(suspiciousValues);

  const getCubicBezierPath = (pts) => {
    if (pts.length === 0) return '';
    if (pts.length === 1) return `M ${pts[0].x} ${pts[0].y}`;

    let path = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = i > 0 ? pts[i - 1] : pts[i];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = i < pts.length - 2 ? pts[i + 2] : p2;

      const cp1x = p1.x + (p2.x - p0.x) / 6;
      const cp1y = p1.y + (p2.y - p0.y) / 6;
      const cp2x = p2.x - (p3.x - p1.x) / 6;
      const cp2y = p2.y - (p3.y - p1.y) / 6;

      path += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
    }
    return path;
  };

  const normalLinePath = getCubicBezierPath(normalPoints);
  const suspiciousLinePath = getCubicBezierPath(suspiciousPoints);

  const normalAreaPath = normalPoints.length > 1
    ? `${normalLinePath} L ${normalPoints[normalPoints.length - 1].x.toFixed(1)} ${height - paddingBottom} L ${normalPoints[0].x.toFixed(1)} ${height - paddingBottom} Z`
    : '';

  const totalNormal = normalValues.reduce((a, b) => a + b, 0);
  const totalSuspicious = suspiciousValues.reduce((a, b) => a + b, 0);

  return (
    <div className="rounded-2xl border border-cyan-500/25 bg-[#070a10]/95 p-5 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)] transition-all font-mono text-xs">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-[0_0_12px_rgba(0,240,255,0.25)]">
            <Activity className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-bold text-white tracking-wide">
                Live Network Activity
              </h3>
              {isLive ? (
                <span className="flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-[10px] font-bold">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping"></span>
                  LIVE CAPTURE
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 text-[10px]">
                  STANDBY
                </span>
              )}
            </div>
            <div className="flex items-center gap-3 text-xs text-slate-400 mt-0.5">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 shadow-[0_0_6px_#00f0ff]"></span>
                <span>Normal: <strong className="text-cyan-300 font-bold">{totalNormal}</strong> {metric === 'packets' ? 'pkts' : 'flows'}</span>
              </span>
              <span className="text-slate-600">•</span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500 shadow-[0_0_6px_#ff0055]"></span>
                <span>Intrusions: <strong className="text-rose-400 font-bold">{totalSuspicious}</strong> {metric === 'packets' ? 'pkts' : 'flows'}</span>
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-xl bg-[#030508] p-1 border border-slate-800">
            <button
              onClick={() => setMetric('packets')}
              className={`px-3 py-1 text-xs font-bold rounded-lg transition-all cursor-pointer ${
                metric === 'packets'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-[0_0_8px_rgba(0,240,255,0.25)]'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Packets
            </button>
            <button
              onClick={() => setMetric('flows')}
              className={`px-3 py-1 text-xs font-bold rounded-lg transition-all cursor-pointer ${
                metric === 'flows'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-[0_0_8px_rgba(0,240,255,0.25)]'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Flows Count
            </button>
          </div>
        </div>
      </div>

      <div className="relative w-full overflow-hidden py-1">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-48 sm:h-52 overflow-visible select-none"
        >
          <defs>
            <linearGradient id="normalAreaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#00f0ff" stopOpacity="0.25" />
              <stop offset="70%" stopColor="#00f0ff" stopOpacity="0.04" />
              <stop offset="100%" stopColor="#00f0ff" stopOpacity="0.0" />
            </linearGradient>

            <filter id="cyberGlow" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="2.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {[0, 0.25, 0.5, 0.75, 1].map((ratio, i) => {
            const y = height - paddingBottom - ratio * graphHeight;
            const labelVal = Math.round(ratio * maxValue);
            return (
              <g key={i}>
                <line
                  x1={paddingLeft}
                  y1={y}
                  x2={width - paddingRight}
                  y2={y}
                  stroke={ratio === 0 ? '#334155' : '#1e293b'}
                  strokeDasharray={ratio === 0 ? 'none' : '3 4'}
                  strokeWidth={ratio === 0 ? '1.5' : '1'}
                />
                <text
                  x={paddingLeft - 8}
                  y={y + 3.5}
                  textAnchor="end"
                  fill="#64748b"
                  fontSize="9.5"
                  fontWeight="600"
                >
                  {labelVal}
                </text>
              </g>
            );
          })}

          {normalAreaPath && <path d={normalAreaPath} fill="url(#normalAreaGrad)" />}
          {normalLinePath && (
            <path
              d={normalLinePath}
              fill="none"
              stroke="#00f0ff"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              filter="url(#cyberGlow)"
            />
          )}

          {suspiciousLinePath && (
            <path
              d={suspiciousLinePath}
              fill="none"
              stroke="#ff0055"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              filter="url(#cyberGlow)"
            />
          )}

          {hoveredPoint && (
            <line
              x1={hoveredPoint.x}
              y1={paddingTop}
              x2={hoveredPoint.x}
              y2={height - paddingBottom}
              stroke="#00f0ff"
              strokeDasharray="2 2"
              strokeWidth="1.2"
              opacity="0.75"
            />
          )}

          {normalPoints.map((p, i) => {
            const isHovered = hoveredPoint && hoveredPoint.x === p.x;
            const isLast = i === normalPoints.length - 1;
            const showXLabel = i % 4 === 0 || isLast;
            const suspPt = suspiciousPoints[i];

            return (
              <g key={i} className="group cursor-pointer">
                <rect
                  x={p.x - (graphWidth / normalPoints.length) / 2}
                  y={paddingTop}
                  width={graphWidth / normalPoints.length}
                  height={graphHeight}
                  fill="transparent"
                  onMouseEnter={() => setHoveredPoint(p)}
                  onMouseLeave={() => setHoveredPoint(null)}
                />

                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isHovered ? 5.5 : 2.5}
                  fill="#030508"
                  stroke="#00f0ff"
                  strokeWidth="2"
                  className="transition-all duration-150"
                />

                {suspPt && suspPt.val > 0 && (
                  <circle
                    cx={suspPt.x}
                    cy={suspPt.y}
                    r={isHovered ? 6 : 3.5}
                    fill="#ff0055"
                    stroke="#ffffff"
                    strokeWidth="1.5"
                    filter="url(#cyberGlow)"
                  />
                )}

                {showXLabel && (
                  <text
                    x={p.x}
                    y={height - 12}
                    textAnchor={isLast ? 'end' : i === 0 ? 'start' : 'middle'}
                    fill="#64748b"
                    fontSize="9"
                    fontWeight="500"
                  >
                    {p.time}
                  </text>
                )}
              </g>
            );
          })}
        </svg>

        {hoveredPoint && (
          <div
            className="absolute z-30 px-3.5 py-2 rounded-xl bg-[#070b14]/95 border border-cyan-400 text-xs shadow-[0_0_25px_rgba(0,240,255,0.4)] pointer-events-none transition-all duration-75 whitespace-nowrap backdrop-blur-md"
            style={{
              left: `${Math.min(Math.max((hoveredPoint.x / width) * 100, 15), 85)}%`,
              top: `${Math.max(10, Math.min((hoveredPoint.y / height) * 100, 75))}%`,
              transform: hoveredPoint.y < 70
                ? 'translate(-50%, 14px)'
                : 'translate(-50%, calc(-100% - 14px))',
            }}
          >
            <div className="flex items-center justify-between gap-3 border-b border-cyan-500/20 pb-1 mb-1.5">
              <span className="text-cyan-300 font-bold text-[10px] tracking-wider">
                TIME
              </span>
              <span className="text-slate-300 text-[10px]">{hoveredPoint.time}</span>
            </div>
            <div className="space-y-1">
              <div className="text-white font-extrabold text-xs flex items-center justify-between gap-3">
                <span className="text-cyan-300 font-medium">Normal Traffic:</span>
                <span className="text-cyan-400">{hoveredPoint.normal_val} {metric}</span>
              </div>
              <div className="text-white font-extrabold text-xs flex items-center justify-between gap-3">
                <span className="text-rose-400 font-medium">Suspicious:</span>
                <span className="text-rose-400">{hoveredPoint.suspicious_val} {metric}</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

const PALETTE = [
  { color: '#ff0055', glow: '#ff0055', text: 'text-rose-400' },
  { color: '#f59e0b', glow: '#f59e0b', text: 'text-amber-400' },
  { color: '#eab308', glow: '#eab308', text: 'text-yellow-400' },
  { color: '#00f0ff', glow: '#00f0ff', text: 'text-cyan-400' },
  { color: '#a855f7', glow: '#a855f7', text: 'text-purple-400' },
  { color: '#22c55e', glow: '#22c55e', text: 'text-emerald-400' },
  { color: '#f97316', glow: '#f97316', text: 'text-orange-400' },
  { color: '#3b82f6', glow: '#3b82f6', text: 'text-blue-400' },
  { color: '#ec4899', glow: '#ec4899', text: 'text-pink-400' },
  { color: '#14b8a6', glow: '#14b8a6', text: 'text-teal-400' },
  { color: '#8b5cf6', glow: '#8b5cf6', text: 'text-violet-400' },
  { color: '#ef4444', glow: '#ef4444', text: 'text-red-400' },
];

export function AttackChart({ data = [], onFilterAttack }) {
  const hasData = Array.isArray(data) && data.length > 0;
  const total = hasData ? data.reduce((sum, a) => sum + (a.count || 0), 0) : 0;

  const attacks = hasData
    ? data.map((item, i) => ({
        name: item.name,
        count: item.count || 0,
        percentage: total > 0 ? Math.round(((item.count || 0) / total) * 100) : 0,
        ...PALETTE[i % PALETTE.length],
      }))
    : [];

  return (
    <div className="rounded-2xl border border-cyan-500/25 bg-[#070a10]/90 p-5 backdrop-blur-xl shadow-[0_10px_35px_rgba(0,0,0,0.85)] flex flex-col justify-between font-mono text-xs">
      <div>
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5">
            <div className="p-2.5 rounded-xl bg-rose-500/10 text-rose-400 border border-rose-500/30 shadow-[0_0_12px_rgba(255,0,85,0.25)]">
              <ShieldAlert className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white tracking-wide">
                Threat Breakdown
              </h3>
              <p className="text-[11px] text-slate-400">
                {total > 0 ? 'Types of threats spotted' : 'Summary by threat category'}
              </p>
            </div>
          </div>

          <span className="px-2.5 py-1 rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/30 text-xs font-bold shadow-[0_0_8px_rgba(255,0,85,0.3)]">
            {total} DETECTIONS
          </span>
        </div>

        {total === 0 ? (
          <div className="py-10 text-center text-slate-500 space-y-2">
            <ShieldCheck className="w-8 h-8 mx-auto text-emerald-400/60" />
            <p className="text-xs font-bold text-emerald-400">No Threats Found</p>
            <p className="text-[10px] text-slate-500 font-sans">All network activity looks safe so far.</p>
          </div>
        ) : (
          <>
            <div className="w-full h-3 rounded-full bg-[#030508] p-0.5 border border-slate-800 overflow-hidden flex mb-5">
              {attacks.map((item, idx) => (
                <div
                  key={idx}
                  style={{ width: `${item.percentage}%`, backgroundColor: item.color }}
                  className="h-full transition-all duration-500 hover:brightness-125"
                  title={`${item.name}: ${item.percentage}%`}
                />
              ))}
            </div>

            <div className="space-y-2.5">
              {attacks.map((attack, i) => (
                <div
                  key={i}
                  onClick={() => onFilterAttack && onFilterAttack(attack.name)}
                  className="flex items-center justify-between p-2.5 rounded-xl bg-[#030508]/80 hover:bg-[#0c121e] border border-slate-800/80 hover:border-cyan-500/40 transition-all cursor-pointer group"
                >
                  <div className="flex items-center gap-3">
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: attack.color, boxShadow: `0 0 8px ${attack.glow}` }}
                    />
                    <span className="text-xs font-medium text-slate-200 group-hover:text-cyan-300 truncate max-w-35">
                      {attack.name}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-xs font-bold text-slate-300 group-hover:text-white">
                      {attack.count}
                    </span>
                    <span className="text-[11px] text-slate-500 min-w-8.5 text-right">
                      {attack.percentage}%
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      <div className="mt-5 pt-3.5 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
        <span className="flex items-center gap-1 text-emerald-400 font-semibold">
          <Cpu className="w-3 h-3" />
          AI Threat Engine: Active
        </span>
      </div>
    </div>
  );
}

export default { TrafficChart, AttackChart };
