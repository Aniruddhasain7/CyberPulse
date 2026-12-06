export function getDesktopNotificationPermission() {
  if (typeof window === "undefined" || typeof Notification === "undefined") {
    return "unsupported";
  }
  return Notification.permission || "default";
}

export async function requestDesktopNotificationPermission() {
  if (typeof window === "undefined" || typeof Notification === "undefined") {
    return "unsupported";
  }
  if (Notification.permission === "granted") {
    return "granted";
  }
  try {
    return await Notification.requestPermission();
  } catch {
    return Notification.permission || "denied";
  }
}

export function sendDesktopNotification(popup, onClick) {
  if (typeof window === "undefined" || typeof Notification === "undefined") {
    return null;
  }
  if (Notification.permission !== "granted") {
    return null;
  }

  const score = Math.round(Number(popup.risk_score ?? 0));
  const severity = popup.severity || "Medium";
  const prefix = popup.isTest ? "[Test Alert]" : `[${severity} • ${score}/100]`;
  const title = `${prefix} ${popup.title || "Security Threat Detected"}`;

  const parts = [];
  if (popup.source_ip) parts.push(`Source: ${popup.source_ip}`);
  if (popup.ml_prediction) {
    const pct = popup.ml_confidence ? ` (${Math.round(Number(popup.ml_confidence) * 100)}%)` : "";
    parts.push(`AI: ${popup.ml_prediction}${pct}`);
  }
  parts.push(popup.mode === "simulated" ? "Demo Simulation" : "Real Activity");

  try {
    const notification = new Notification(title, {
      body: parts.join(" • "),
      icon: "/logo.png",
      tag: popup.isTest ? "netguard-ai-test-alert" : `netguard-ai-incident-${popup.incidentId}`,
      renotify: true,
    });

    notification.onclick = () => {
      try {
        window.focus();
      } catch {}
      if (onClick) onClick(popup);
      notification.close();
    };
    return notification;
  } catch {
    return null;
  }
}

let sharedAudioCtx = null;

export function playAlertChime(severity = "Medium") {
  if (typeof window === "undefined") return;
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return;

  try {
    if (!sharedAudioCtx) {
      sharedAudioCtx = new AudioCtx();
    }
    if (sharedAudioCtx.state === "suspended") {
      sharedAudioCtx.resume().catch(() => {});
    }

    const now = sharedAudioCtx.currentTime;
    const isUrgent = ["critical", "high"].includes(String(severity).toLowerCase());
    const freqs = isUrgent ? [784, 1046.5] : [587.33, 784];

    freqs.forEach((freq, idx) => {
      const osc = sharedAudioCtx.createOscillator();
      const gain = sharedAudioCtx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(freq, now + idx * 0.11);

      gain.gain.setValueAtTime(0.001, now + idx * 0.11);
      gain.gain.exponentialRampToValueAtTime(0.06, now + idx * 0.11 + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.11 + 0.18);

      osc.connect(gain);
      gain.connect(sharedAudioCtx.destination);
      osc.start(now + idx * 0.11);
      osc.stop(now + idx * 0.11 + 0.2);
    });
  } catch {}
}
