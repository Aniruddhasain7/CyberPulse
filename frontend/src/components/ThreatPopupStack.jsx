import React, { useEffect, useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  X,
  ArrowRight,
  BellRing,
  Sparkles,
  TrendingUp,
} from "lucide-react";
import SeverityBadge, { ModeLabelBadge } from "./SeverityBadge";

const SEVERITY_ACCENTS = {
  critical: {
    border: "border-rose-500/60",
    glow: "shadow-[0_12px_36px_rgba(244,63,94,0.28)]",
    bar: "bg-rose-500",
    score: "text-rose-300 bg-rose-500/15 border-rose-500/40",
  },
  high: {
    border: "border-amber-500/55",
    glow: "shadow-[0_12px_36px_rgba(245,158,11,0.22)]",
    bar: "bg-amber-400",
    score: "text-amber-300 bg-amber-500/15 border-amber-500/40",
  },
  medium: {
    border: "border-cyan-500/50",
    glow: "shadow-[0_12px_36px_rgba(6,182,212,0.22)]",
    bar: "bg-cyan-400",
    score: "text-cyan-300 bg-cyan-500/15 border-cyan-500/40",
  },
  low: {
    border: "border-blue-500/45",
    glow: "shadow-[0_12px_32px_rgba(59,130,246,0.18)]",
    bar: "bg-blue-400",
    score: "text-blue-300 bg-blue-500/15 border-blue-500/40",
  },
};

function PopupCard({
  popup,
  autoDismissSec = 8,
  onDismiss,
  onInspect,
  onRemediate,
}) {
  const [hovered, setHovered] = useState(false);
  const [progressStarted, setProgressStarted] = useState(false);
  const sevKey = String(popup.severity || "Medium").toLowerCase();
  const accent = SEVERITY_ACCENTS[sevKey] || SEVERITY_ACCENTS.medium;
  const durationMs = autoDismissSec > 0 ? autoDismissSec * 1000 : 0;

  useEffect(() => {
    if (!durationMs || hovered) {
      setProgressStarted(false);
      return undefined;
    }
    const raf = requestAnimationFrame(() => setProgressStarted(true));
    const timer = setTimeout(() => {
      onDismiss(popup.key);
    }, durationMs);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
    };
  }, [durationMs, hovered, onDismiss, popup.key]);

  const confidencePct = popup.ml_confidence
    ? Math.round(Number(popup.ml_confidence) * 100)
    : null;

  return (
    <div
      role="alert"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className={`animate-fadeIn relative overflow-hidden rounded-2xl border ${accent.border} ${accent.glow} bg-[#070b14]/95 backdrop-blur-xl text-xs transition-all`}
    >
      <div className="p-3.5 space-y-2.5">
        <div className="flex items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 min-w-0">
            <SeverityBadge severity={popup.severity || "Medium"} />
            <ModeLabelBadge mode={popup.mode || "live"} label={popup.data_label || ""} />
            {popup.escalated && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                <TrendingUp className="w-3 h-3" />
                Escalated
              </span>
            )}
            {popup.isTest && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-purple-500/20 text-purple-300 border border-purple-500/40">
                <Sparkles className="w-3 h-3" />
                Test Popup
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <span className={`px-2 py-0.5 rounded-lg border font-mono font-bold text-[11px] ${accent.score}`}>
              {Math.round(Number(popup.risk_score ?? 0))}/100
            </span>
            <button
              type="button"
              onClick={() => onDismiss(popup.key)}
              aria-label="Dismiss notification"
              className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/80 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div className="font-bold text-white text-xs sm:text-[13px] leading-snug">
              {popup.title}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-300 pl-6">
            {popup.source_ip && (
              <span>
                Source: <code className="text-cyan-300">{popup.source_ip}</code>
              </span>
            )}
            {popup.ml_prediction && (
              <span>
                AI: <strong className="text-slate-100">{popup.ml_prediction}</strong>
                {confidencePct !== null ? ` (${confidencePct}%)` : ""}
              </span>
            )}
            {popup.event_count > 0 && (
              <span className="text-slate-400">{popup.event_count} event(s)</span>
            )}
          </div>

          {popup.summary && (
            <p className="text-[11px] text-slate-400 leading-relaxed pl-6 line-clamp-2">
              {popup.summary}
            </p>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 pt-1 pl-6">
          {!popup.isTest && onInspect && (
            <button
              type="button"
              onClick={() => onInspect(popup)}
              className="px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 font-semibold flex items-center gap-1 cursor-pointer"
            >
              <span>Inspect Threat</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          )}
          {!popup.isTest && popup.hasAction && onRemediate && (
            <button
              type="button"
              onClick={() => onRemediate(popup)}
              className="px-2.5 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 font-semibold flex items-center gap-1 cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Block & Verify</span>
            </button>
          )}
        </div>
      </div>

      {durationMs > 0 && (
        <div className="h-0.5 w-full bg-slate-800/80 overflow-hidden">
          <div
            className={`h-full ${accent.bar} transition-all ${hovered ? "opacity-40" : "opacity-85"}`}
            style={{
              width: hovered || !progressStarted ? "100%" : "0%",
              transitionDuration: hovered || !progressStarted ? "150ms" : `${durationMs}ms`,
              transitionTimingFunction: "linear",
            }}
          />
        </div>
      )}
    </div>
  );
}

export default function ThreatPopupStack({
  popups = [],
  autoDismissSec = 8,
  onDismiss,
  onDismissAll,
  onInspect,
  onRemediate,
}) {
  if (!popups || popups.length === 0) return null;

  const visible = popups.slice(0, 3);
  const hiddenCount = Math.max(0, popups.length - visible.length);

  return (
    <div
      aria-live="polite"
      aria-label="Threat popup notifications"
      className="fixed top-20 right-4 sm:right-6 z-50 w-96 max-w-[calc(100vw-2rem)] space-y-2.5 pointer-events-none"
    >
      {popups.length > 1 && (
        <div className="pointer-events-auto flex items-center justify-between px-3 py-1.5 rounded-xl bg-[#050810]/95 border border-cyan-500/30 text-[11px] shadow-lg backdrop-blur-md">
          <span className="flex items-center gap-1.5 text-cyan-300 font-semibold">
            <BellRing className="w-3.5 h-3.5" />
            {popups.length} active alert popup(s)
          </span>
          <button
            type="button"
            onClick={onDismissAll}
            className="text-slate-300 hover:text-white font-semibold cursor-pointer"
          >
            Dismiss all
          </button>
        </div>
      )}

      <div className="space-y-2.5 pointer-events-auto">
        {visible.map((popup) => (
          <PopupCard
            key={popup.key}
            popup={popup}
            autoDismissSec={autoDismissSec}
            onDismiss={onDismiss}
            onInspect={onInspect}
            onRemediate={onRemediate}
          />
        ))}
      </div>

      {hiddenCount > 0 && (
        <div className="pointer-events-auto text-center text-[11px] text-slate-300 bg-[#070b14]/90 border border-cyan-500/25 rounded-xl py-1 px-3">
          +{hiddenCount} more threat alert(s) queued
        </div>
      )}
    </div>
  );
}
