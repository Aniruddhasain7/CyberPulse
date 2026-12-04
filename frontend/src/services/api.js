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
