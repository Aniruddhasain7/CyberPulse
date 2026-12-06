const API_BASE = "/api";

async function requestJson(url, options = {}) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 20000);
  let res;
  try {
    res = await fetch(url, { signal: controller.signal, ...options });
  } catch (err) {
    clearTimeout(timeoutId);
    if (err.name === "AbortError") throw new Error("Request timed out.");
    throw new Error("Backend server is offline or unreachable.");
  }
  clearTimeout(timeoutId);

  let data = null;
  try {
    data = await res.json();
  } catch {}

  if (!res.ok) {
    const errorMsg =
      data?.detail || data?.error || data?.message || `Server returned HTTP ${res.status}`;
    const error = new Error(errorMsg);
    error.status = res.status;
    throw error;
  }
  return data;
}

export async function checkBackendHealth() {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(`${API_BASE}/health`, { signal: controller.signal });
    clearTimeout(timeoutId);
    if (!res.ok) return { online: false };
    return { online: true, ...(await res.json()) };
  } catch {
    return { online: false };
  }
}

export async function fetchStatistics() {
  return await requestJson(`${API_BASE}/statistics`);
}

export async function fetchTraffic(limit = 100) {
  const data = await requestJson(`${API_BASE}/traffic?limit=${limit}`);
  return Array.isArray(data) ? data : data?.flows || [];
}

export async function fetchFlowDetail(id) {
  return await requestJson(`${API_BASE}/flows/${id}`);
}

export async function clearTraffic() {
  return await requestJson(`${API_BASE}/traffic`, { method: "DELETE" });
}

export async function fetchModelInfo() {
  return await requestJson(`${API_BASE}/model`);
}

export async function fetchSettings() {
  const data = await requestJson(`${API_BASE}/settings`);
  return data?.settings || data;
}

export async function apiSaveSettings(settings) {
  return await requestJson(`${API_BASE}/settings`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(settings),
  });
}

export async function apiResetSettings() {
  return await requestJson(`${API_BASE}/settings/reset`, { method: "POST" });
}

export async function startMonitoring(interfaceName = "default", mode = null) {
  return await requestJson(`${API_BASE}/sniffer/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: interfaceName, mode }),
  });
}

export async function stopMonitoring() {
  return await requestJson(`${API_BASE}/sniffer/stop`, { method: "POST" });
}

export async function fetchMonitoringStatus() {
  try {
    const res = await fetch(`${API_BASE}/status`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } catch (err) {
    return { running: false, error: err.message };
  }
}

export async function switchOperatingMode(mode) {
  return await requestJson(`${API_BASE}/mode`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  });
}

export async function collectWindowsEvents() {
  return await requestJson(`${API_BASE}/collect/windows`, { method: "POST" });
}

export async function fetchEvents({ limit = 100 } = {}) {
  const data = await requestJson(`${API_BASE}/events?limit=${limit}`);
  return data?.events || [];
}

export async function fetchEventDetail(id) {
  return await requestJson(`${API_BASE}/events/${id}`);
}

export async function clearEvents(mode = "") {
  const q = mode ? `?mode=${encodeURIComponent(mode)}` : "";
  return await requestJson(`${API_BASE}/events${q}`, { method: "DELETE" });
}

export async function fetchIncidents({ limit = 80 } = {}) {
  const data = await requestJson(`${API_BASE}/incidents?limit=${limit}`);
  return data?.incidents || [];
}

export async function fetchRiskPolicy() {
  return await requestJson(`${API_BASE}/risk/policy`);
}

export async function fetchRemediations(limit = 80) {
  return await requestJson(`${API_BASE}/remediations?limit=${limit}`);
}

export async function approveRemediation(id, approved = true, notes = "") {
  return await requestJson(`${API_BASE}/remediations/${id}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ approved, actor: "operator", notes }),
  });
}

export async function executeRemediation(id, useTestHarness = false) {
  return await requestJson(`${API_BASE}/remediations/${id}/execute`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ use_test_harness: useTestHarness, actor: "operator" }),
  });
}

export async function rollbackRemediation(id) {
  return await requestJson(`${API_BASE}/remediations/${id}/rollback`, { method: "POST" });
}

export async function checkFirewallRule(id) {
  return await requestJson(`${API_BASE}/remediations/${id}/check-rule`);
}

export async function verifyIncident(incidentId, { remediationActionId = null, simulateOutcome = "auto", measurementWindowSec = 5 } = {}) {
  return await requestJson(`${API_BASE}/incidents/${incidentId}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      remediation_action_id: remediationActionId,
      simulate_outcome: simulateOutcome,
      measurement_window_sec: measurementWindowSec,
    }),
  });
}

export async function fetchVerifications(limit = 80) {
  const data = await requestJson(`${API_BASE}/verifications?limit=${limit}`);
  return data?.verifications || [];
}

export async function fetchSimulatorScenarios() {
  const data = await requestJson(`${API_BASE}/simulator/scenarios`);
  return data?.scenarios || [];
}

export async function runDemoSimulation(payload) {
  return await requestJson(`${API_BASE}/simulator/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function fetchAuditLogs(limit = 100) {
  const data = await requestJson(`${API_BASE}/audit-logs?limit=${limit}`);
  return data?.logs || [];
}

export function getReportExportUrl(format = "json", mode = "") {
  const params = new URLSearchParams({ format });
  if (mode && mode !== "ALL") params.set("mode", mode);
  return `${API_BASE}/reports/export?${params.toString()}`;
}

export const FRIENDLY_FEATURE_NAMES = {
  "Destination Port": "Target Port",
  "Flow Duration": "Connection Duration",
  "Total Fwd Packets": "Outgoing Packets",
  "Total Backward Packets": "Incoming Packets",
  "Total Length of Fwd Packets": "Outgoing Data Volume",
  "Total Length of Bwd Packets": "Incoming Data Volume",
  "Fwd Packet Length Max": "Max Outgoing Packet Size",
  "Fwd Packet Length Min": "Min Outgoing Packet Size",
  "Fwd Packet Length Mean": "Avg Outgoing Packet Size",
  "Fwd Packet Length Std": "Outgoing Packet Size Spread",
  "Bwd Packet Length Max": "Max Incoming Packet Size",
  "Bwd Packet Length Min": "Min Incoming Packet Size",
  "Bwd Packet Length Mean": "Avg Incoming Packet Size",
  "Bwd Packet Length Std": "Incoming Packet Size Spread",
  "Flow Bytes/s": "Data Speed (Bytes/sec)",
  "Flow Packets/s": "Packet Speed (Packets/sec)",
  "Flow IAT Mean": "Avg Gap Between Packets",
  "Flow IAT Std": "Packet Timing Variation",
  "Flow IAT Max": "Longest Packet Pause",
  "Flow IAT Min": "Shortest Packet Pause",
  "Fwd IAT Total": "Total Outgoing Time Span",
  "Fwd IAT Mean": "Avg Outgoing Packet Gap",
  "Fwd IAT Std": "Outgoing Timing Variation",
  "Fwd IAT Max": "Longest Outgoing Pause",
  "Fwd IAT Min": "Shortest Outgoing Pause",
  "Bwd IAT Total": "Total Incoming Time Span",
  "Bwd IAT Mean": "Avg Incoming Packet Gap",
  "Bwd IAT Std": "Incoming Timing Variation",
  "Bwd IAT Max": "Longest Incoming Pause",
  "Bwd IAT Min": "Shortest Incoming Pause",
  "Fwd PSH Flags": "Outgoing Push Flag",
  "Fwd URG Flags": "Outgoing Urgent Flag",
  "Fwd Header Length": "Outgoing Header Bytes",
  "Bwd Header Length": "Incoming Header Bytes",
  "Fwd Packets/s": "Outgoing Packet Rate",
  "Bwd Packets/s": "Incoming Packet Rate",
  "Min Packet Length": "Smallest Packet Size",
  "Max Packet Length": "Largest Packet Size",
  "Packet Length Mean": "Average Packet Size",
  "Packet Length Std": "Packet Size Spread",
  "Packet Length Variance": "Packet Size Variance",
  "FIN Flag Count": "Connection Close Flag (FIN)",
  "SYN Flag Count": "Connection Start Flag (SYN)",
  "RST Flag Count": "Connection Reset Flag (RST)",
  "PSH Flag Count": "Immediate Push Flag (PSH)",
  "ACK Flag Count": "Acknowledgment Flag (ACK)",
  "URG Flag Count": "Urgent Data Flag (URG)",
  "CWE Flag Count": "Congestion Flag (CWE)",
  "ECE Flag Count": "ECN Echo Flag (ECE)",
  "Down/Up Ratio": "Download / Upload Ratio",
  "Average Packet Size": "Overall Avg Packet Size",
  "Avg Fwd Segment Size": "Avg Outgoing Segment Size",
  "Avg Bwd Segment Size": "Avg Incoming Segment Size",
  "Fwd Header Length.1": "Outgoing Header Size",
  "Subflow Fwd Packets": "Subflow Outgoing Packets",
  "Subflow Fwd Bytes": "Subflow Outgoing Bytes",
  "Subflow Bwd Packets": "Subflow Incoming Packets",
  "Subflow Bwd Bytes": "Subflow Incoming Bytes",
  Init_Win_bytes_forward: "Initial Outgoing TCP Window",
  Init_Win_bytes_backward: "Initial Incoming TCP Window",
  act_data_pkt_fwd: "Outgoing Data Packets",
  min_seg_size_forward: "Min Outgoing Header Size",
  "Active Mean": "Avg Active Burst Duration",
  "Active Std": "Active Burst Variation",
  "Active Max": "Longest Active Burst",
  "Active Min": "Shortest Active Burst",
  "Idle Mean": "Avg Idle Gap Duration",
  "Idle Std": "Idle Gap Variation",
  "Idle Max": "Longest Idle Gap",
  "Idle Min": "Shortest Idle Gap",
};

export function formatFeatureName(name) {
  return FRIENDLY_FEATURE_NAMES[name] || name;
}
