import React, { useState, useEffect, useCallback, useRef } from "react";
import Sidebar from "./components/Sidebar";
import Navbar from "./components/Navbar";
import ThreatPopupStack from "./components/ThreatPopupStack";
import Dashboard from "./pages/Dashboard";
import EventMonitoring from "./pages/EventMonitoring";
import IncidentAnalysis from "./pages/IncidentAnalysis";
import RemediationCentre from "./pages/RemediationCentre";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";
import { playAlertChime, sendDesktopNotification } from "./utils/notifications";
import {
  checkBackendHealth,
  fetchStatistics,
  fetchTraffic,
  clearTraffic,
  fetchSettings,
  apiSaveSettings,
  apiResetSettings,
  startMonitoring,
  stopMonitoring,
  fetchMonitoringStatus,
  fetchModelInfo,
  switchOperatingMode,
  collectWindowsEvents,
  fetchEvents,
  clearEvents,
  fetchIncidents,
  fetchRiskPolicy,
  fetchRemediations,
  fetchVerifications,
  fetchSimulatorScenarios,
  fetchAuditLogs,
} from "./services/api";

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);

  const [isMonitoring, setIsMonitoring] = useState(false);
  const [isTogglingMonitoring, setIsTogglingMonitoring] = useState(false);
  const [toggleAction, setToggleAction] = useState("");
  const [isCollectingWindows, setIsCollectingWindows] = useState(false);

  const [operatingMode, setOperatingMode] = useState("live");
  const [captureInterface, setCaptureInterface] = useState("default");
  const [promiscuousMode, setPromiscuousMode] = useState(true);
  const [confidenceThreshold, setConfidenceThreshold] = useState(0.80);
  const [flowIdleTimeout, setFlowIdleTimeout] = useState(5);
  const [assetCriticality, setAssetCriticality] = useState("High");
  const [collectWindowsLogs, setCollectWindowsLogs] = useState(true);
  const [collectNetworkFlows, setCollectNetworkFlows] = useState(true);
  const [collectProcessEvents, setCollectProcessEvents] = useState(true);
  const [correlationWindowSec, setCorrelationWindowSec] = useState(300);
  const [verificationThresholdPct, setVerificationThresholdPct] = useState(60);
  const [popupNotificationsEnabled, setPopupNotificationsEnabled] = useState(true);
  const [desktopNotificationsEnabled, setDesktopNotificationsEnabled] = useState(false);
  const [notificationMinRiskScore, setNotificationMinRiskScore] = useState(0);
  const [popupAutoDismissSec, setPopupAutoDismissSec] = useState(8);
  const [soundAlertsEnabled, setSoundAlertsEnabled] = useState(false);

  const [backendStatus, setBackendStatus] = useState("standby");
  const [windowsAdmin, setWindowsAdmin] = useState(false);
  const [isModelOnline, setIsModelOnline] = useState(true);
  const [modelInfo, setModelInfo] = useState(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [toast, setToast] = useState(null);
  const [threatPopups, setThreatPopups] = useState([]);
  const [focusedIncidentId, setFocusedIncidentId] = useState(null);

  const [stats, setStats] = useState(null);
  const [attackBreakdown, setAttackBreakdown] = useState([]);
  const [trafficFlows, setTrafficFlows] = useState([]);
  const [events, setEvents] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [riskPolicy, setRiskPolicy] = useState(null);
  const [remediations, setRemediations] = useState([]);
  const [verifications, setVerifications] = useState([]);
  const [scenarios, setScenarios] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);

  const isTogglingRef = useRef(false);
  const modeLockUntilRef = useRef(0);
  const incidentsInitializedRef = useRef(false);
  const seenIncidentsRef = useRef(new Map());
  const lastCountsRef = useRef({ events: null, incidents: null });
  const notificationPrefsRef = useRef({
    popupNotificationsEnabled: true,
    desktopNotificationsEnabled: false,
    notificationMinRiskScore: 0,
    soundAlertsEnabled: false,
  });

  useEffect(() => {
    notificationPrefsRef.current = {
      popupNotificationsEnabled,
      desktopNotificationsEnabled,
      notificationMinRiskScore,
      soundAlertsEnabled,
    };
  }, [
    popupNotificationsEnabled,
    desktopNotificationsEnabled,
    notificationMinRiskScore,
    soundAlertsEnabled,
  ]);

  const showToast = useCallback((t) => {
    setToast(t);
    setTimeout(() => setToast(null), 4500);
  }, []);

  const dismissPopup = useCallback((key) => {
    setThreatPopups((prev) => prev.filter((p) => p.key !== key));
  }, []);

  const dismissAllPopups = useCallback(() => {
    setThreatPopups([]);
  }, []);

  const handleInspectPopup = useCallback((popup) => {
    if (popup?.incidentId) {
      setFocusedIncidentId(popup.incidentId);
    }
    setActiveTab("incidents");
    if (popup?.key) {
      setThreatPopups((prev) => prev.filter((p) => p.key !== popup.key));
    }
  }, []);

  const handleRemediatePopup = useCallback((popup) => {
    setActiveTab("remediation");
    if (popup?.key) {
      setThreatPopups((prev) => prev.filter((p) => p.key !== popup.key));
    }
  }, []);

  const triggerTestPopup = useCallback(
    (overrides = {}) => {
      const prefs = {
        ...notificationPrefsRef.current,
        ...overrides,
      };
      const testPopup = {
        key: `test-${Date.now()}`,
        incidentId: null,
        title: "Test Security Alert — Suspicious PortScan Probe",
        severity: "High",
        mode: operatingMode === "demo" ? "simulated" : "live",
        data_label: operatingMode === "demo" ? "Simulated / test" : "Live / collected",
        risk_score: 82,
        source_ip: "198.51.100.42",
        ml_prediction: "PortScan",
        ml_confidence: 0.94,
        event_count: 5,
        summary: "Preview of CyberPulse real-time threat popup notification with hover-to-pause and quick navigation.",
        hasAction: true,
        escalated: false,
        isTest: true,
      };

      setThreatPopups((prev) => [testPopup, ...prev].slice(0, 8));
      if (prefs.desktopNotificationsEnabled) {
        sendDesktopNotification(testPopup, () => setActiveTab("incidents"));
      }
      if (prefs.soundAlertsEnabled) {
        playAlertChime(testPopup.severity);
      }
    },
    [operatingMode]
  );

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setIsRefreshing(true);
    try {
      const health = await checkBackendHealth();
      if (!health.online) {
        setBackendStatus("offline");
        if (!silent) setIsRefreshing(false);
        return;
      }

      const [
        statsRes,
        trafficRes,
        settingsRes,
        monStatusRes,
        modelRes,
        eventsRes,
        incidentsRes,
        riskRes,
        remRes,
        verRes,
        simRes,
        auditRes,
      ] = await Promise.allSettled([
        fetchStatistics(),
        fetchTraffic(50),
        fetchSettings(),
        fetchMonitoringStatus(),
        fetchModelInfo(),
        fetchEvents({ limit: 120 }),
        fetchIncidents({ limit: 80 }),
        fetchRiskPolicy(),
        fetchRemediations(80),
        fetchVerifications(80),
        fetchSimulatorScenarios(),
        fetchAuditLogs(100),
      ]);

      if (statsRes.status === "fulfilled" && statsRes.value) {
        setStats(statsRes.value);
        if (statsRes.value.attack_distribution) setAttackBreakdown(statsRes.value.attack_distribution);
      }
      if (trafficRes.status === "fulfilled" && Array.isArray(trafficRes.value)) setTrafficFlows(trafficRes.value);
      if (eventsRes.status === "fulfilled" && Array.isArray(eventsRes.value)) setEvents(eventsRes.value);
      if (incidentsRes.status === "fulfilled" && Array.isArray(incidentsRes.value)) setIncidents(incidentsRes.value);
      if (riskRes.status === "fulfilled" && riskRes.value) setRiskPolicy(riskRes.value);
      if (remRes.status === "fulfilled" && remRes.value) {
        setRemediations(remRes.value.remediations || []);
        if (remRes.value.windows_admin !== undefined) setWindowsAdmin(Boolean(remRes.value.windows_admin));
      }
      if (verRes.status === "fulfilled" && Array.isArray(verRes.value)) setVerifications(verRes.value);
      if (simRes.status === "fulfilled" && Array.isArray(simRes.value)) setScenarios(simRes.value);
      if (auditRes.status === "fulfilled" && Array.isArray(auditRes.value)) setAuditLogs(auditRes.value);

      if (settingsRes.status === "fulfilled" && settingsRes.value) {
        const s = settingsRes.value;
        if (s.operatingMode && Date.now() > modeLockUntilRef.current) setOperatingMode(s.operatingMode);
        if (s.confidenceThreshold !== undefined) setConfidenceThreshold(s.confidenceThreshold);
        if (s.captureInterface) setCaptureInterface(s.captureInterface);
        if (s.promiscuousMode !== undefined) setPromiscuousMode(s.promiscuousMode);
        if (s.flowIdleTimeout !== undefined) setFlowIdleTimeout(s.flowIdleTimeout);
        if (s.assetCriticality) setAssetCriticality(s.assetCriticality);
        if (s.collectWindowsLogs !== undefined) setCollectWindowsLogs(s.collectWindowsLogs);
        if (s.collectNetworkFlows !== undefined) setCollectNetworkFlows(s.collectNetworkFlows);
        if (s.collectProcessEvents !== undefined) setCollectProcessEvents(s.collectProcessEvents);
        if (s.correlationWindowSec !== undefined) setCorrelationWindowSec(s.correlationWindowSec);
        if (s.verificationThresholdPct !== undefined) setVerificationThresholdPct(s.verificationThresholdPct);
        if (s.popupNotificationsEnabled !== undefined) setPopupNotificationsEnabled(Boolean(s.popupNotificationsEnabled));
        if (s.desktopNotificationsEnabled !== undefined) setDesktopNotificationsEnabled(Boolean(s.desktopNotificationsEnabled));
        if (s.notificationMinRiskScore !== undefined) setNotificationMinRiskScore(Number(s.notificationMinRiskScore));
        if (s.popupAutoDismissSec !== undefined) setPopupAutoDismissSec(Number(s.popupAutoDismissSec));
        if (s.soundAlertsEnabled !== undefined) setSoundAlertsEnabled(Boolean(s.soundAlertsEnabled));
      }

      if (incidentsRes.status === "fulfilled" && Array.isArray(incidentsRes.value)) {
        const nextIncidents = incidentsRes.value;
        const severityRank = { low: 1, medium: 2, high: 3, critical: 4 };
        const prefs = {
          ...notificationPrefsRef.current,
          ...(settingsRes.status === "fulfilled" && settingsRes.value ? settingsRes.value : {}),
        };

        if (!incidentsInitializedRef.current) {
          const initialMap = new Map();
          nextIncidents.forEach((inc) => {
            initialMap.set(inc.id, {
              event_count: inc.event_count || 1,
              risk_score: Number(inc.risk_score || 0),
              severity: String(inc.severity || "Low"),
              status: inc.status,
            });
          });
          seenIncidentsRef.current = initialMap;
          incidentsInitializedRef.current = true;
        } else if (nextIncidents.length === 0) {
          seenIncidentsRef.current.clear();
        } else {
          const prevMap = seenIncidentsRef.current;
          const nextMap = new Map();
          const newPopups = [];
          const minScore = Number(prefs.notificationMinRiskScore ?? 0);

          nextIncidents.forEach((inc) => {
            const currScore = Number(inc.risk_score || 0);
            const currSev = String(inc.severity || "Low");
            const currCount = Number(inc.event_count || 1);
            nextMap.set(inc.id, {
              event_count: currCount,
              risk_score: currScore,
              severity: currSev,
              status: inc.status,
            });

            if (inc.status === "Contained" || inc.status === "Closed") return;
            if (currScore < minScore) return;

            const prev = prevMap.get(inc.id);
            const isNew = !prev;
            const prevRank = prev ? (severityRank[prev.severity.toLowerCase()] || 0) : 0;
            const currRank = severityRank[currSev.toLowerCase()] || 0;
            const isEscalated = Boolean(
              prev && (currScore - prev.risk_score >= 10 || currRank > prevRank)
            );

            if (isNew || isEscalated) {
              newPopups.push({
                key: `${inc.id}-${currCount}-${Math.round(currScore)}-${Date.now()}`,
                incidentId: inc.id,
                title: inc.title,
                severity: currSev,
                mode: inc.mode,
                data_label: inc.data_label,
                risk_score: currScore,
                source_ip: inc.source_ip,
                ml_prediction: inc.ml_prediction,
                ml_confidence: inc.ml_confidence,
                event_count: currCount,
                summary: inc.recommendation_reason || inc.evidence_summary,
                hasAction: Boolean(inc.recommended_action),
                escalated: isEscalated,
                isTest: false,
              });
            }
          });

          seenIncidentsRef.current = nextMap;

          if (newPopups.length > 0) {
            if (prefs.popupNotificationsEnabled !== false) {
              setThreatPopups((prev) => {
                const existingIds = new Set(prev.filter((p) => !p.isTest).map((p) => `${p.incidentId}-${p.event_count}-${Math.round(p.risk_score)}`));
                const deduped = newPopups.filter(
                  (p) => !existingIds.has(`${p.incidentId}-${p.event_count}-${Math.round(p.risk_score)}`)
                );
                return [...deduped, ...prev].slice(0, 8);
              });
            }
            if (prefs.desktopNotificationsEnabled) {
              newPopups.slice(0, 3).forEach((p) => {
                sendDesktopNotification(p, () => handleInspectPopup(p));
              });
            }
            if (prefs.soundAlertsEnabled) {
              playAlertChime(newPopups[0].severity);
            }
          }
        }
      }

      if (modelRes.status === "fulfilled" && modelRes.value) {
        setModelInfo(modelRes.value);
        setIsModelOnline(Boolean(modelRes.value.loaded || modelRes.value.ml_pipeline?.random_forest_loaded));
      }

      if (
        monStatusRes.status === "fulfilled" &&
        monStatusRes.value?.running !== undefined &&
        !isTogglingRef.current
      ) {
        const monStatus = monStatusRes.value;
        setIsMonitoring(monStatus.running);
        if (monStatus.operating_mode && Date.now() > modeLockUntilRef.current) setOperatingMode(monStatus.operating_mode);
        if (monStatus.windows_admin !== undefined) setWindowsAdmin(Boolean(monStatus.windows_admin));
        lastCountsRef.current = {
          events: monStatus.total_events ?? lastCountsRef.current.events,
          incidents: monStatus.total_incidents ?? lastCountsRef.current.incidents,
        };
      }

      setBackendStatus("connected");
    } catch {
      setBackendStatus("offline");
    } finally {
      if (!silent) setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    if (isMonitoring) {
      const interval = setInterval(() => {
        if (!isTogglingRef.current) loadData(true);
      }, 3500);
      return () => clearInterval(interval);
    }

    const heartbeat = setInterval(async () => {
      if (isTogglingRef.current) return;
      const st = await fetchMonitoringStatus();
      if (st?.error) return;
      const prev = lastCountsRef.current;
      const evChanged = prev.events !== null && st.total_events !== prev.events;
      const incChanged = prev.incidents !== null && st.total_incidents !== prev.incidents;
      if (evChanged || incChanged) {
        loadData(true);
      } else {
        lastCountsRef.current = {
          events: st.total_events ?? prev.events,
          incidents: st.total_incidents ?? prev.incidents,
        };
      }
    }, 8000);
    return () => clearInterval(heartbeat);
  }, [isMonitoring, loadData]);

  const handleToggleMonitoring = async () => {
    if (isTogglingRef.current) return;
    isTogglingRef.current = true;
    setIsTogglingMonitoring(true);
    const action = isMonitoring ? "stopping" : "starting";
    setToggleAction(action);

    try {
      if (action === "stopping") {
        await stopMonitoring();
        setIsMonitoring(false);
      } else {
        await startMonitoring(captureInterface || "default", operatingMode);
        setIsMonitoring(true);
      }
      await loadData(true);
    } catch (err) {
      showToast({ message: err.message || "Monitoring error", type: "error" });
    } finally {
      setIsTogglingMonitoring(false);
      setToggleAction("");
      isTogglingRef.current = false;
    }
  };

  const handleSwitchMode = async (mode) => {
    modeLockUntilRef.current = Date.now() + 5000;
    setOperatingMode(mode);
    if (mode === "demo") {
      setActiveTab("dashboard");
    }
    try {
      await switchOperatingMode(mode);
      showToast({
        message: mode === "demo"
          ? "Demo Simulator active — pick any attack card on Overview to test."
          : "Live Mode active — monitoring real Windows activity.",
        type: "success",
      });
      await loadData(true);
    } catch (err) {
      showToast({ message: err.message, type: "error" });
    }
  };

  const handleCollectWindows = async () => {
    setIsCollectingWindows(true);
    try {
      const res = await collectWindowsEvents();
      showToast({ message: `Collected ${res.total_collected || 0} live event(s).`, type: "success" });
      await loadData(true);
    } catch (err) {
      showToast({ message: err.message || "Collection failed", type: "error" });
    } finally {
      setIsCollectingWindows(false);
    }
  };

  const handleClearEvents = async (mode = "") => {
    try {
      const res = await clearEvents(mode);
      if (!mode) {
        seenIncidentsRef.current.clear();
        setThreatPopups([]);
      }
      showToast({ message: res?.message || "Cleared events.", type: "success" });
      await loadData();
    } catch (err) {
      showToast({ message: err.message, type: "error" });
    }
  };

  const handleClearTraffic = async () => {
    try {
      await clearTraffic();
      await loadData();
    } catch {}
  };

  const handleSaveSettings = async (partial = {}) => {
    try {
      await apiSaveSettings(partial);
      await loadData(true);
      showToast({ message: "Configuration saved.", type: "success" });
    } catch (err) {
      showToast({ message: err.message, type: "error" });
    }
  };

  const handleFactoryReset = async () => {
    try {
      await apiResetSettings();
      await clearEvents();
      await clearTraffic();
      seenIncidentsRef.current.clear();
      setThreatPopups([]);
      await loadData();
      showToast({ message: "Reset to defaults.", type: "success" });
    } catch {}
  };

  const handleTogglePopupsQuick = async () => {
    const next = !popupNotificationsEnabled;
    setPopupNotificationsEnabled(next);
    if (!next) setThreatPopups([]);
    try {
      await apiSaveSettings({ popupNotificationsEnabled: next });
      showToast({
        message: next ? "Threat popups enabled." : "Threat popups muted.",
        type: "success",
      });
    } catch (err) {
      showToast({ message: err.message || "Failed to update popup setting", type: "error" });
    }
  };

  const pendingRemediations = remediations.filter((r) => r.approval_status === "Pending Approval").length;

  const titles = {
    dashboard: "Overview",
    events: "Activity Log",
    incidents: "Threats & Risk",
    remediation: "Protection & Fix",
    reports: "Reports",
    settings: "Settings",
  };

  return (
    <div className="min-h-screen bg-[#030508] text-slate-100 flex flex-col antialiased selection:bg-cyan-500/30 selection:text-cyan-200">
      <Sidebar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        isMonitoring={isMonitoring}
        onToggleMonitoring={handleToggleMonitoring}
        isTogglingMonitoring={isTogglingMonitoring}
        toggleAction={toggleAction}
        isOpen={isSidebarOpen}
        onClose={() => setIsSidebarOpen(false)}
        totalEvents={events.length}
        incidentCount={incidents.filter((i) => i.status !== "Contained" && i.status !== "Closed").length}
        pendingRemediations={pendingRemediations}
        operatingMode={operatingMode}
      />

      <div className="lg:pl-64 flex flex-col flex-1 min-w-0">
        <Navbar
          pageTitle={titles[activeTab] || "CyberPulse AI"}
          onMenuClick={() => setIsSidebarOpen(true)}
          backendStatus={backendStatus}
          isModelOnline={isModelOnline}
          onRefresh={() => loadData(false)}
          isRefreshing={isRefreshing}
          incidents={incidents}
          onNavigateTab={setActiveTab}
          onSelectIncident={(id) => {
            setFocusedIncidentId(id);
            setActiveTab("incidents");
          }}
          operatingMode={operatingMode}
          onSwitchMode={handleSwitchMode}
          activeTab={activeTab}
          popupNotificationsEnabled={popupNotificationsEnabled}
          onTogglePopups={handleTogglePopupsQuick}
          onTestPopup={() => triggerTestPopup()}
        />

        <ThreatPopupStack
          popups={threatPopups}
          autoDismissSec={popupAutoDismissSec}
          onDismiss={dismissPopup}
          onDismissAll={dismissAllPopups}
          onInspect={handleInspectPopup}
          onRemediate={handleRemediatePopup}
        />

        {toast && (
          <div
            className={`fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl border text-xs font-mono font-bold shadow-2xl flex items-center gap-2.5 backdrop-blur-md ${
              toast.type === "success"
                ? "bg-emerald-950/90 border-emerald-500/50 text-emerald-300"
                : "bg-rose-950/90 border-rose-500/50 text-rose-300"
            }`}
          >
            <span>{toast.message}</span>
            <button onClick={() => setToast(null)} className="ml-2 text-slate-400 hover:text-white cursor-pointer">✕</button>
          </div>
        )}

        {backendStatus === "offline" && (
          <div className="bg-rose-950/95 border-b border-rose-500/50 px-4 sm:px-6 py-2.5 flex items-center justify-between text-xs text-rose-200 z-20 sticky top-16 font-mono">
            <span>
              <strong className="text-rose-300 font-orbitron">BACKEND DISCONNECTED:</strong> Start backend or launch CyberPulse AI.
            </span>
            <button
              onClick={() => loadData(false)}
              className="px-3 py-1 bg-rose-500/20 border border-rose-500/40 rounded-lg text-rose-200 font-bold cursor-pointer"
            >
              RETRY
            </button>
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {activeTab === "dashboard" && (
            <Dashboard
              stats={stats}
              trafficFlows={trafficFlows}
              incidents={incidents}
              attackBreakdown={attackBreakdown}
              scenarios={scenarios}
              isMonitoring={isMonitoring}
              onToggleMonitoring={handleToggleMonitoring}
              operatingMode={operatingMode}
              onSwitchMode={handleSwitchMode}
              onCollectWindows={handleCollectWindows}
              isCollectingWindows={isCollectingWindows}
              onRefresh={() => loadData(true)}
              onNavigateTab={setActiveTab}
              onToast={showToast}
            />
          )}

          {activeTab === "events" && (
            <EventMonitoring
              events={events}
              trafficFlows={trafficFlows}
              onRefresh={() => loadData(false)}
              isRefreshing={isRefreshing}
              onCollectWindows={handleCollectWindows}
              isCollectingWindows={isCollectingWindows}
              onClearEvents={handleClearEvents}
              onClearTraffic={handleClearTraffic}
            />
          )}

          {activeTab === "incidents" && (
            <IncidentAnalysis
              incidents={incidents}
              riskPolicy={riskPolicy}
              modelInfo={modelInfo}
              onNavigateTab={setActiveTab}
              focusedIncidentId={focusedIncidentId}
              onClearFocusedIncident={() => setFocusedIncidentId(null)}
            />
          )}

          {activeTab === "remediation" && (
            <RemediationCentre
              remediations={remediations}
              verifications={verifications}
              windowsAdmin={windowsAdmin}
              onRefresh={() => loadData(true)}
              onToast={showToast}
            />
          )}

          {activeTab === "reports" && (
            <Reports
              incidents={incidents}
              remediations={remediations}
              verifications={verifications}
              auditLogs={auditLogs}
            />
          )}

          {activeTab === "settings" && (
            <Settings
              operatingMode={operatingMode}
              onChangeOperatingMode={setOperatingMode}
              captureInterface={captureInterface}
              onChangeInterface={setCaptureInterface}
              promiscuousMode={promiscuousMode}
              confidenceThreshold={confidenceThreshold}
              onChangeConfidenceThreshold={setConfidenceThreshold}
              flowIdleTimeout={flowIdleTimeout}
              onChangeFlowIdleTimeout={setFlowIdleTimeout}
              assetCriticality={assetCriticality}
              onChangeAssetCriticality={setAssetCriticality}
              collectWindowsLogs={collectWindowsLogs}
              onToggleWindowsLogs={() => setCollectWindowsLogs(!collectWindowsLogs)}
              collectNetworkFlows={collectNetworkFlows}
              onToggleNetworkFlows={() => setCollectNetworkFlows(!collectNetworkFlows)}
              collectProcessEvents={collectProcessEvents}
              onToggleProcessEvents={() => setCollectProcessEvents(!collectProcessEvents)}
              correlationWindowSec={correlationWindowSec}
              onChangeCorrelationWindow={setCorrelationWindowSec}
              verificationThresholdPct={verificationThresholdPct}
              onChangeVerificationThreshold={setVerificationThresholdPct}
              popupNotificationsEnabled={popupNotificationsEnabled}
              onTogglePopupNotifications={() => setPopupNotificationsEnabled(!popupNotificationsEnabled)}
              desktopNotificationsEnabled={desktopNotificationsEnabled}
              onChangeDesktopNotifications={setDesktopNotificationsEnabled}
              notificationMinRiskScore={notificationMinRiskScore}
              onChangeNotificationMinRiskScore={setNotificationMinRiskScore}
              popupAutoDismissSec={popupAutoDismissSec}
              onChangePopupAutoDismissSec={setPopupAutoDismissSec}
              soundAlertsEnabled={soundAlertsEnabled}
              onToggleSoundAlerts={() => setSoundAlertsEnabled(!soundAlertsEnabled)}
              onTestPopup={triggerTestPopup}
              onSaveSettings={handleSaveSettings}
              onFactoryReset={handleFactoryReset}
              isMonitoring={isMonitoring}
              onToggleMonitoring={handleToggleMonitoring}
              isTogglingMonitoring={isTogglingMonitoring}
            />
          )}
        </main>
      </div>
    </div>
  );
}
