# NetGuard AI

**AI-assisted Windows threat detection, incident correlation, approved remediation, and post-action verification**

NetGuard AI is a local-first security operations dashboard that combines Windows telemetry, network-flow analysis, machine learning, incident correlation, contextual risk scoring, and reversible Windows Defender Firewall controls. It supports live monitoring and a clearly labeled demo simulator, and sends both modes through the same analysis and response pipeline.

## Download and releases

<p align="left">
  <a href="https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest/download/NetGuardAI-Setup-2.0.0.exe">
    <img src="https://img.shields.io/badge/Download_for_Windows-NetGuardAI--Setup--2.0.0.exe-10B981?style=for-the-badge&logo=windows&logoColor=white" alt="Download NetGuard AI for Windows" />
  </a>
  <a href="https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest">
    <img src="https://img.shields.io/badge/GitHub_Releases-v2.0.0-0EA5E9?style=for-the-badge&logo=github&logoColor=white" alt="View GitHub releases" />
  </a>
</p>

---

## Table of contents

- [Quick start](#quick-start)
- [Features](#features)
- [How it works](#how-it-works)
- [System architecture](#system-architecture)
- [Live and demo modes](#live-and-demo-modes)
- [Dashboard guide](#dashboard-guide)
- [Detection and AI](#detection-and-ai)
- [Incidents and risk](#incidents-and-risk)
- [Remediation and verification](#remediation-and-verification)
- [Data, storage, and privacy](#data-storage-and-privacy)
- [Installation](#installation)
- [Local development](#local-development)
- [Configuration](#configuration)
- [REST API](#rest-api)
- [Project structure](#project-structure)
- [Build and release](#build-and-release)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Technology stack](#technology-stack)
- [Release process](#release-process)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

## Quick start

### Install on Windows

1. Download and run the [latest Windows installer](https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest).
2. Open NetGuard AI from the Start menu or desktop shortcut.
3. Choose **Demo** to explore sample scenarios, or **Live** to collect local telemetry.

For live packet capture, install Npcap and grant the required permissions. Windows Firewall changes always require operator approval.

### Run from source

Requirements: Python 3.11+, Node.js 20+, and npm.

```powershell
git clone https://github.com/Aniruddhasain7/NetGuard-AI.git
cd NetGuard-AI

# Terminal 1: backend
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 5000 --reload

# Terminal 2: frontend
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173` in your browser. See [Local development](#local-development) for details.

---

## Features

NetGuard AI provides an end-to-end defensive workflow:

1. **Collects telemetry** from Windows Event Logs, running processes, and optional Scapy packet capture.
2. **Normalizes signals** into one event model.
3. **Extracts 70 CIC-IDS2017 network-flow features** for flows and modeled events.
4. **Runs hybrid ML analysis** using a StandardScaler, Isolation Forest, Random Forest, and exact Tree-Path/TreeSHAP-style feature attribution.
5. **Correlates related events** to create incidents and reconstruct attack stages.
6. **Scores contextual risk** from severity, AI confidence/anomaly, asset importance, history, and progression.
7. **Creates proportionate response recommendations** but keeps firewall changes behind explicit approval.
8. **Executes reversible remediation** through a safe demo harness or Windows Defender Firewall.
9. **Verifies outcomes** using firewall rule checks and controlled socket probes.
10. **Exports evidence** as JSON, CSV, HTML reports, and an in-app audit trail.

It is designed as an analyst assistant and local monitoring tool, not an autonomous replacement for an enterprise EDR, SIEM, or firewall platform.

---

## How it works

Every source is converted into a `NormalizedEvent` and processed through the same core stages.

### 1. Collection

**Live Windows Event Logs**

- Reads the local `Security`, `System`, and `Application` channels through `pywin32` when available.
- Maps Event IDs such as `4625`, `4624`, `4648`, `4672`, `4688`, `4720`, `4732`, `7045`, and `1102`.
- Skips records already ingested, identified by a stable external event ID.
- Reports channel access restrictions instead of silently failing; elevated access may be required for some Security logs.

**Process monitoring**

- Takes a Windows process snapshot with PowerShell.
- Records process names and PIDs as low-severity host observations.
- Can be enabled or disabled from Settings.

**Packet capture**

- Uses Scapy and aggregates TCP, UDP, and ICMP packets into bidirectional flows.
- Uses a configurable idle timeout to finish flows.
- Identifies forward and backward directions, packet lengths, inter-arrival times, header values, initial windows, active/payload packets, flags, and active/idle periods.
- Npcap is generally required for reliable live capture on Windows.

**Demo simulator**

- Generates synthetic, clearly labeled events.
- Runs the generated data through normalization, ML, correlation, risk, remediation, and verification.
- Never needs real packet capture or live attack traffic.

### 2. Normalization

`backend/security/pipeline.py` converts source-specific fields into a common schema containing:

- Time, host, source, event type, category, and severity
- Source/destination IP and port
- Protocol
- Process and username
- Windows event code
- Live or simulated mode
- Scenario name
- Original raw data

### 3. Feature extraction

For network flows, NetGuard AI builds all 70 feature names used by the trained CIC-IDS2017 models. Host-only events receive a safe feature baseline or derived packet/rate estimates so they can still pass through the same ML interface. Direct CIC-IDS2017 feature dictionaries and `flow_telemetry` can also be supplied.

### 4. AI inference

For each event:

- The scaler transforms the 70 values.
- Isolation Forest produces an anomaly score and anomaly flag.
- Random Forest produces a multi-class classification and class probabilities.
- Tree-Path/TreeSHAP-style attribution averages each decision-tree feature contribution for the predicted class.
- The six strongest positive or negative feature clues are retained for display.

### 5. Correlation

Related events are grouped within a configurable time window. The correlation key is based on the scenario, host, and available actor/target. Multi-stage demo incidents are also combined by scenario identity.

Correlation:

- Reuses open incidents for related events.
- Removes or counts near-duplicates.
- Updates counts, severity, anomaly score, confidence, timestamps, and evidence.
- Infers attack stages such as reconnaissance, credential access, execution, and suspicious network/C2 activity.
- Labels an incident as `Multi-Stage Intrusion` after at least two stages are observed.

### 6. Contextual risk

The risk engine produces a score from `0` to `100`:

| Factor | Maximum | Summary |
|---|---:|---|
| Threat severity | 30 | Critical 29, High 22, Medium 15, Low 7 |
| AI confidence and anomaly | 25 | ML confidence ×14 plus anomaly score ×11 |
| Asset criticality | 20 | Critical 20, High 15, Medium 10, Low 5 |
| Historical behavior | 15 | Prior incidents and correlated event volume |
| Attack progression | 10 | 1 stage 2, 2 stages 5, 3 stages 8, 4+ stages 10 |

Risk bands:

- `0–29`: Monitor and log
- `30–59`: Alert and increase monitoring
- `60–79`: Restrict or rate-limit where appropriate
- `80–89`: Temporary containment with authorization
- `90–100`: Critical containment subject to approval and escalation policy

The score prioritizes an incident but is not treated as permission to make disruptive changes automatically.

### 7. Recommendation

The recommendation engine considers category, risk, target IP/port, protocol, ML confidence, and operational impact. It can recommend:

- Passive monitoring
- Process review
- A reversible firewall block

Firewall recommendations require approval and are not executed until an operator approves and explicitly runs the action.

### 8. Remediation and verification

Remediation validates targets and prevents broad blocking of loopback, unspecified, multicast, link-local, and gateway-like addresses. Operators can use the safe in-memory demo harness or a real Windows firewall rule.

Verification checks whether:

- A containment rule is active.
- Successful probe connections decrease.
- The reduction meets the configured threshold.

A successful result marks the incident `Contained`; a failed or continuing-activity result marks it `Escalated`.

---

## System architecture

```mermaid
flowchart TD
    subgraph Collection["Collection"]
        WL["Windows Event Logs"]
        PM["Process Monitor"]
        SC["Scapy / Npcap Capture"]
        DS["Demo Simulator"]
    end

    subgraph Analysis["Unified Backend Pipeline"]
        N["Normalize"]
        F["Extract 70 CIC-IDS2017 Features"]
        ML["StandardScaler + Isolation Forest + Random Forest"]
        SH["Tree-Path Feature Attribution"]
        C["Correlate and Deduplicate"]
        R["Contextual Risk and Recommendation"]
    end

    subgraph Response["Human-Controlled Response"]
        A["Approve"]
        E["Safe Harness or Windows Firewall"]
        V["Socket and Rule Verification"]
        RB["Rollback"]
    end

    UI["React Dashboard"]
    API["FastAPI REST API"]
    DB["SQLite + SQLAlchemy"]

    WL --> N
    PM --> N
    SC --> N
    DS --> N
    N --> F --> ML --> SH --> C --> R
    R --> UI
    R --> A --> E --> V
    E --> RB
    V --> DB
    RB --> DB
    UI <--> API <--> DB
```

The backend is also the single server in the standalone build. FastAPI serves the API and, when a production frontend bundle exists, the React single-page application on port `5000`.

---

## Live and demo modes

### Live mode

Live mode is used for real local telemetry:

- Windows Event Log collection
- Process observations
- Network-flow capture
- Live monitoring status
- Real firewall remediation when an operator approves it

The dashboard can run an immediate Windows collection cycle or start continuous packet capture. Live events are labeled `Live / collected`.

### Demo mode

Demo mode generates synthetic evidence and is labeled `Simulated / test`.

Available scenarios:

| Scenario ID | UI name | Purpose |
|---|---|---|
| `repeated_auth_failures` | Repeated Auth Failures | Failed logons and brute-force correlation |
| `suspicious_network_communication` | DDoS / Network C2 | CIC-IDS2017-style network C2/DDoS profile |
| `unusual_process_activity` | Unusual Process Activity | Process anomaly and feature attribution |
| `combined_incident` | Combined Multi-Stage Attack | Recon → brute force → execution → C2 |
| `portscan_probe` | PortScan Recon | PortScan classification |
| `dos_hulk_flood` | DoS Hulk HTTP Flood | HTTP flood profile |
| `ssh_patator` | SSH-Patator Brute Force | Automated SSH attempts |
| `ftp_patator` | FTP-Patator Brute Force | Automated FTP attempts |

The demo target addresses use RFC 5737 documentation networks such as `198.51.100.42`, and the live target validator permits these addresses for controlled testing.

---

## Dashboard guide

### Overview

- Switches between Live and Demo operating modes.
- Starts/stops monitoring and performs an immediate Windows collection.
- Shows live traffic, threat totals, severity/class breakdowns, and recent activity.
- Provides click-to-run demo scenarios.

### Activity Log

- Lists normalized events by mode, source, severity, and AI verdict.
- Shows raw event details and the model explanation.
- Displays packet-flow values, TCP flags, and extracted 70-feature data where available.
- Supports live/simulated event filtering and clearing.

### Threats and Risk

- Lists correlated incidents ordered by risk and recency.
- Shows event count, evidence, stages, severity, ML prediction, anomaly score, confidence, and risk factors.
- Provides a risk-policy reference.
- Can update incident status.

### Protection and Fix

The guided remediation flow is intentionally three-step:

1. Review the target and approve or reject the proposed action.
2. Execute a Safe Demo Test or live Windows firewall action.
3. Run verification to measure the result.

The page also supports checking a rule and rolling back a previously applied block.

### Reports

- Printable HTML report
- CSV incident summary
- Raw JSON report
- Incident, remediation, verification, and audit data
- Optional mode filtering

### Settings

Configurable values include:

- Operating mode
- Device/asset criticality
- Minimum AI confidence
- Network adapter/interface
- Promiscuous mode
- Flow idle timeout
- Windows logs, network flows, and process snapshots
- Correlation window
- Automatic remediation recommendations
- Verification success threshold
- In-app popups
- Browser/Windows desktop notifications
- Notification risk threshold
- Popup auto-dismiss time
- Alert sound

Settings are persisted in SQLite.

### Notifications

NetGuard AI can show stacked in-app threat cards, optional browser/Windows desktop notifications, and an alert chime. Cards expose the risk, model verdict, and quick links to inspect or remediate. They can hover-pause, auto-dismiss, or be tested from Settings or the bell menu.

---

## Detection and AI

### Bundled model artifacts

The application loads these joblib files:

```text
backend/ml/netguard_ai_models/
├── scaler.joblib
├── isolation_forest.joblib
└── random_forest.joblib
```

In a frozen Windows build, they are bundled under `ml/netguard_ai_models`; in source mode they also fall back to writable `%LOCALAPPDATA%\NetGuard AI\netguard_ai_models`.

### 12 model classes

- Benign
- Bot
- DDoS
- DoS GoldenEye
- DoS Hulk
- DoS Slowhttptest
- DoS slowloris
- FTP-Patator
- PortScan
- SSH-Patator
- Web Attack - Brute Force
- Web Attack - XSS

### 70-feature categories

The feature vector includes:

- Destination port and bidirectional packet/byte totals
- Forward and backward packet-length statistics
- Flow duration and flow packet/byte rates
- Overall, forward, and backward IAT statistics
- Forward PSH/URG flags and header lengths
- Packet lengths, variance, and average packet size
- TCP FIN, SYN, RST, PSH, ACK, URG, CWE, and ECE counts
- Down/up ratio
- Subflow packet and byte totals
- Initial forward/backward TCP window values
- Forward active-data and minimum segment size
- Active mean/std/max/min and idle mean/std/max/min

### Explainability

For Random Forest predictions, each feature receives an approximate normalized contribution for the predicted class. The dashboard ranks the most influential clues and labels whether they increase threat likelihood or support the benign baseline.

---

## Incidents and risk

Correlated incidents store:

- Correlation key, status, mode, and scenario label
- Host and source/destination endpoints
- Primary category and severity
- Event count and duplicate count
- First/last seen timestamps
- Highest anomaly score
- ML prediction and confidence
- Progression stages
- Top feature contributions
- Evidence summary
- Risk score, risk band, and factor breakdown
- Recommendation and rationale

Incident statuses include open workflows such as `Open`, `Investigating`, `Remediation Pending`, `Approved`, and terminal/response states such as `Contained` and `Escalated`.

---

## Remediation and verification

### Target safety

Before execution, the target validator rejects:

- Missing or malformed IP addresses
- Unspecified addresses
- Multicast addresses
- Loopback targets except controlled localhost test ports when demo harness mode is used
- Link-local addresses
- Suspected gateway addresses ending in `.1` in private networks

RFC 5737 documentation/test networks are accepted for demo and test work.

### Safe Demo Test

The safe harness:

- Stores an in-memory reversible rule
- Does not modify Windows Firewall
- Allows controlled localhost verification
- Supports explicit rollback

The harness is process-memory state and does not persist across an application restart.

### Live Windows Firewall

The live path:

- Builds a uniquely named `New-NetFirewallRule`
- Can block inbound or outbound TCP/UDP traffic
- Runs elevated only when required through Windows UAC
- Checks rule existence after execution
- Removes the rule during rollback

The real path runs only after approval and only on Windows.

### Verification

Verification compares a baseline of successful connections with post-action probe attempts. The default reduction threshold is `60%`.

It distinguishes:

- Attempts
- Blocked attempts
- Successful connections

An active rule plus sufficient reduction produces `Contained`. Continuing activity or an absent rule produces `Escalated`.

> Verification is evidence that a tested control reduced a controlled connection, not proof that an entire threat family is eliminated.

---

## Data, storage, and privacy

### Source mode

The SQLite database is created in `backend/netguard_ai.db` unless overridden.

### Windows installation

The standalone app stores persistent data under:

```text
%LOCALAPPDATA%\NetGuard AI\
├── netguard_ai.db
├── netguard_ai.log
├── netguard_ai_models\   (fallback model location)
└── webview\              (Edge WebView2 profile and storage)
```

The database uses WAL journal mode and foreign-key enforcement.

### Stored information

The database can include:

- Monitoring sessions
- Raw normalized event metadata
- Extracted feature vectors
- Traffic flows
- Incidents and evidence
- Alerts
- Remediation actions
- Verification records
- Audit logs
- System settings

NetGuard AI is local-first and does not require an external database server. Live telemetry can contain IP addresses, process names, usernames, event details, and hostnames. Protect the database and exported reports as sensitive security data.

### Export locations

Reports are downloaded by the browser as JSON, CSV, or HTML. The UI can clear flows and events, but it is not a general-purpose forensic retention system.

---

## Installation

### Windows installer

Requirements:

- Windows 10 or Windows 11, 64-bit
- Network capture permission
- Optional Npcap for live packet capture
- Administrator/UAC approval only for live firewall changes

Steps:

1. Download the installer.
2. Run it and follow the setup wizard.
3. Launch NetGuard AI from the Start menu or desktop shortcut.
4. NetGuard AI starts the local server and opens the dashboard in a native Edge WebView2 desktop window (`pywebview`). Launching again while running focuses the existing window; if WebView2 is unavailable, it falls back to a small Tkinter control window and your default web browser.

The installer installs without a system-wide database service or Docker.

### Updates

Run a newer installer over the existing installation. Persistent data remains in `%LOCALAPPDATA%\NetGuard AI`.

### Uninstallation

Use **Windows Settings → Apps → Installed apps → NetGuard AI → Uninstall**.

Uninstalling an app normally does not remove the local database unless separately deleted. Removing firewall rules should be done from the app before uninstalling when they are still needed for rollback.

---

## Local development

### Prerequisites

- Python `3.11+`
- Node.js `20+`
- npm
- Windows for live Event Log/firewall functions
- Npcap and appropriate permissions for packet capture

### Start the backend

From the repository root:

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 5000 --reload
```

The backend health endpoint is:

```text
http://127.0.0.1:5000/api/health
```

### Start the frontend

In a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` requests to the backend on port `5000`.

### Build the frontend bundle

```powershell
cd frontend
npm run build
```

The production bundle is written to `frontend/dist`. The FastAPI app automatically serves it when present.

### Run the standalone desktop launcher

Once `frontend/dist` is built (or to test the packaged startup flow directly from source):

```powershell
cd backend
python launcher.py
```

Supported launcher flags:

- `--browser`: Open the dashboard in the default web browser with the Tkinter control window instead of the Edge WebView2 window.
- `--no-browser`: Start the server and Tkinter control window without automatically opening a dashboard window or browser tab.
- `--headless`: Run the FastAPI/Uvicorn server only without any desktop window.

---

## Configuration

### Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `NETGUARD_DB_PATH` | SQLite database path | `backend/netguard_ai.db` or app-data database |
| `NETGUARD_MODELS_DIR` | Model artifact directory | Bundled `backend/ml/netguard_ai_models` |
| `FRONTEND_DIST_DIR` | Built React directory | `frontend/dist` or frozen `frontend_dist` |
| `NETGUARD_HOST` | API bind host | `127.0.0.1` |
| `NETGUARD_PORT` | API port | `5000` |
| `CORS_ORIGINS` | CORS setting value | `*` |
| `CAPTURE_IDLE_TIMEOUT` | Initial flow timeout fallback | `5` seconds |

Example source-mode launch:

```powershell
$env:NETGUARD_DB_PATH = "C:\Temp\netguard_test.db"
$env:NETGUARD_PORT = "5000"
uvicorn app:app --app-dir backend --host 127.0.0.1 --port 5000
```

The settings page persists additional runtime choices in SQLite rather than environment variables.

### Default settings

The application initializes:

- Operating mode: Live
- Confidence threshold: `0.80`
- Capture interface: Default
- Promiscuous mode: Enabled
- Flow idle timeout: `5` seconds
- Asset criticality: High
- Windows logs: Enabled
- Network flows: Enabled
- Process events: Enabled
- Correlation window: `300` seconds
- Automatic remediation recommendation: Enabled
- Verification threshold: `60%`
- In-app popups: Enabled
- Desktop notifications: Disabled
- Notification minimum risk: `0`
- Popup auto-dismiss: `8` seconds
- Sound alerts: Disabled

---

## REST API

The API is available at `/api` in normal source and installer runs. Core endpoints include:

### Health and monitoring

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend health |
| `POST` | `/api/monitoring/start` | Start monitoring |
| `POST` | `/api/monitoring/stop` | Stop monitoring |
| `GET` | `/api/monitoring/status` | Status, session, and counters |
| `POST` | `/api/collect/windows` | Run a live collection cycle |
| `POST` | `/api/mode` | Switch live/demo mode |

### Events, flows, and incidents

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/events` | List normalized events |
| `GET` | `/api/events/{id}` | Event detail |
| `DELETE` | `/api/events` | Clear event data |
| `GET` | `/api/incidents` | List incidents |
| `GET` | `/api/incidents/{id}` | Incident detail |
| `PATCH` | `/api/incidents/{id}` | Update incident status |
| `GET` | `/api/traffic` | List traffic flows |
| `GET` | `/api/traffic/{id}` | Flow and feature detail |
| `DELETE` | `/api/traffic` | Clear traffic data |

### Remediation and verification

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/remediations` | List proposed/applied actions |
| `POST` | `/api/remediations/{id}/approve` | Approve or reject |
| `POST` | `/api/remediations/{id}/execute` | Run demo or live remediation |
| `POST` | `/api/remediations/{id}/rollback` | Undo a block |
| `GET` | `/api/remediations/{id}/check-rule` | Check firewall rule state |
| `POST` | `/api/incidents/{id}/verify` | Run post-action verification |
| `GET` | `/api/verifications` | List verification records |

### Simulator, settings, statistics, and reports

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/simulator/scenarios` | List demo scenarios |
| `POST` | `/api/simulator/run` | Run a demo scenario |
| `GET` | `/api/statistics` | Dashboard statistics |
| `GET` | `/api/model` | Model status and classes |
| `GET` | `/api/settings` | Read settings |
| `PUT` | `/api/settings` | Update settings |
| `POST` | `/api/settings/reset` | Reset settings |
| `GET` | `/api/risk/policy` | Risk bands and formula |
| `GET` | `/api/audit-logs` | Audit records |
| `GET` | `/api/reports/summary` | Report summary |
| `GET` | `/api/reports/export?format=json` | Download JSON report |
| `GET` | `/api/reports/export?format=csv` | Download CSV report |
| `GET` | `/api/reports/export?format=html` | Download HTML report |

FastAPI also exposes interactive API documentation at `/docs` and `/redoc`.

Compatibility aliases are also active for legacy clients:

- `/api/sniffer/start` and `/api/sniffer/stop` → `/api/monitoring/start` and `/api/monitoring/stop`
- `/api/status` → `/api/monitoring/status`
- `/api/flows` and `/api/flows/{id}` → `/api/traffic` and `/api/traffic/{id}`
- `/api/system/settings` and `/api/system/settings/reset` → `/api/settings` and `/api/settings/reset`

---

## Project structure

```text
NetGuard-AI/
├── backend/
│   ├── app.py                         # FastAPI app and static SPA serving
│   ├── config.py                      # Paths and environment settings
│   ├── launcher.py                    # Tkinter standalone launcher
│   ├── models.py                      # SQLAlchemy persistence models
│   ├── schemas.py                     # Pydantic API request models
│   ├── requirements.txt               # Backend dependencies
│   ├── capture/
│   │   ├── flow_builder.py            # Packet-to-bidirectional-flow aggregation
│   │   └── packet_capture.py          # Scapy capture worker
│   ├── database/
│   │   └── connection.py              # SQLite, WAL, migrations
│   ├── detection/
│   │   └── ml_engine.py               # 70-feature model and explainability
│   ├── ml/
│   │   ├── cyber_training.ipynb       # CIC-IDS2017 training notebook
│   │   └── netguard_ai_models/        # scaler and forest artifacts
│   ├── routes/
│   │   ├── monitoring_routes.py       # Capture, status, flows
│   │   ├── incident_routes.py         # Events, incidents, remediation, reports
│   │   └── system_routes.py           # Statistics, model, settings
│   ├── security/
│   │   ├── collector.py               # Windows logs and process collection
│   │   ├── correlator.py              # Incident grouping and risk pipeline
│   │   ├── pipeline.py                # Unified event normalization
│   │   ├── remediation.py             # Approval and firewall execution
│   │   ├── risk_engine.py             # 0–100 scoring and recommendations
│   │   ├── simulator.py               # Demo scenarios
│   │   └── verification.py            # Rule and socket verification
│   └── tests/
│       └── test_netguard_pipeline.py
├── frontend/
│   ├── public/
│   │   └── logo.png
│   ├── src/
│   │   ├── App.jsx                    # State orchestration and refresh loop
│   │   ├── index.css                  # Tailwind CSS entry styles
│   │   ├── main.jsx                   # React root mount
│   │   ├── components/                # Navigation, charts, tables, notifications
│   │   ├── pages/                     # Dashboard and operational pages
│   │   ├── services/api.js            # REST client and feature formatting
│   │   └── utils/notifications.js     # Browser and sound notifications
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── installer/
│   ├── build_windows.ps1
│   ├── NetGuardAI.spec
│   ├── NetGuardAISetup.iss
│   └── netguard_ai.ico
└── .github/workflows/release.yml
```

---

## Build and release

### Manual build

Install dependencies:

```powershell
python -m pip install -r backend/requirements.txt pyinstaller
cd frontend
npm ci
cd ..
```

Build the React bundle and package:

```powershell
cd frontend
npm run build
cd ..
cd backend
python -c "from detection.ml_engine import ensure_netguard_models; ensure_netguard_models()"
cd ..
pyinstaller --noconfirm installer\NetGuardAI.spec
```

Then compile `installer\NetGuardAISetup.iss` with Inno Setup 6 or run:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build_windows.ps1
```

The installer script uses the existing `dist\NetGuardAI` PyInstaller output and creates:

```text
installer\output\NetGuardAI-Setup-2.0.0.exe
```

### Automated release build

`.github/workflows/release.yml` runs on tag pushes such as `v2.0.0` or by manual workflow dispatch.

The release workflow:

1. Uses Python 3.11 and Node.js 20.
2. Installs backend dependencies.
3. Runs backend tests.
4. Builds the frontend.
5. Verifies model loading.
6. Builds with PyInstaller.
7. Compiles the Inno Setup installer.
8. Uploads the installer artifact.
9. Publishes it as a GitHub release for a version tag.

---

## Testing

Run all backend pipeline tests:

```powershell
python -B -m unittest discover -s backend/tests -v
```

The test suite uses an isolated temporary SQLite database and covers:

- Live and simulated event normalization
- 70-feature ML output
- Isolation Forest and Random Forest loading
- PortScan and Benign classification
- TreeSHAP-style explanation generation
- Contextual risk and risk bands
- Loopback, gateway, and documentation-network target protection
- Demo correlation and remediation workflow
- Mandatory approval before execution
- Safe Demo Test execution
- Contained and Escalated verification outcomes
- Rollback
- JSON, CSV, and HTML report exports
- UAC cancellation and live-firewall success handling
- Notification settings persistence, validation, and reset

Run frontend checks:

```powershell
cd frontend
npm run lint
npm run build
npm run preview
```

The frontend and backend both need to be running for full dashboard validation.

---

## Troubleshooting

### Dashboard opens but backend is offline

- Confirm FastAPI is running on `127.0.0.1:5000`.
- Open `http://127.0.0.1:5000/api/health`.
- Check `netguard_ai.log` in the source or installed data folder.
- For local development, make sure port `5000` is not used by another process.

### Live capture is not finding packets

- Install or repair Npcap.
- Run capture with an appropriate network adapter selected.
- Choose loopback only for loopback traffic.
- Confirm the app has permission to access the adapter.
- Use `Scan Windows Logs Now` to validate Windows collection independently.

### Windows Security log is inaccessible

Some Event Log channels require elevated privileges. Open NetGuard AI with an account that has appropriate local event-log access. The collector reports permission restrictions by channel.

### Firewall action is cancelled

The Windows UAC prompt is required for elevation. If it is cancelled, no live rule is applied. Approve a UAC prompt or use the Safe Demo Test to exercise the workflow.

### Model artifacts are missing

Start with:

```powershell
cd backend
python -c "from detection.ml_engine import ensure_netguard_models; ensure_netguard_models()"
```

Model files must exist in `backend/ml/netguard_ai_models` or the fallback app-data model directory.

### Port `5000` is already occupied

Set `NETGUARD_PORT` before launching the source backend and update the Vite proxy target if needed. The Windows launcher reads `NETGUARD_HOST` and `NETGUARD_PORT` when it starts.

### Browser notifications are not appearing

- Allow notifications for `localhost` or `127.0.0.1`.
- Enable desktop notifications in Settings.
- Set the notification risk threshold low enough to include the incident.
- Use **Send Test Popup** to distinguish browser policy from data issues.

### Database migration problems

NetGuard AI performs additive SQLite column migrations at startup. Preserve a backup of `netguard_ai.db` before moving or changing database files.

---

## Security notes

- The app binds to loopback by default.
- CORS currently permits cross-origin requests.
- The API has no built-in identity or authorization provider.
- Do not expose port `5000` directly to an untrusted network.
- Firewall control is intentionally approval-gated.
- Target validation prevents many unsafe blocks, but it does not replace operator judgment.
- A live firewall rule should be reviewed and rolled back when no longer needed.
- Demo mode is synthetic and does not simulate real network traffic.
- ML output and contextual risk assist prioritization; they are probabilistic and can produce false positives or false negatives.
- Exported reports and SQLite databases can contain sensitive endpoint, process, username, and event data.

---

## Technology stack

| Layer | Technology | Role |
|---|---|---|
| Frontend | React 19, Vite 8, Tailwind CSS 4 | Interactive dashboard |
| UI icons | Lucide React | Interface icons |
| Frontend lint/build | Oxlint, Vite | Validation and production bundle |
| API | FastAPI, Uvicorn, Pydantic | REST endpoints and static serving |
| Database | SQLite, SQLAlchemy 2 | Local persistence |
| AI | Scikit-learn 1.6.1 | StandardScaler, Isolation Forest, Random Forest |
| Data | NumPy, Pandas, Joblib | Feature vectors and model artifacts |
| Network | Scapy | Live packet capture and flow aggregation |
| Windows | pywin32, PowerShell, NetSecurity | Event logs and firewall controls |
| Desktop | pywebview (Edge WebView2), Tkinter | Native desktop dashboard window and fallback control window |
| Packaging | PyInstaller, Inno Setup 6 | Windows executable and installer |
| CI/CD | GitHub Actions | Tests and release packaging |
| Testing | unittest, FastAPI TestClient, httpx | Pipeline and API verification |

---

## Release process

1. Update the application version in `backend/app.py`, `installer/NetGuardAISetup.iss`, and the README/download links as needed.
2. Build and test frontend and backend changes.
3. Verify bundled model artifacts.
4. Commit and tag the repository, for example:

```text
v2.0.0
```

5. Push the tag to GitHub.
6. GitHub Actions builds the Windows installer and publishes the release.

The current installer and app metadata use version `2.0.0`.

---

## Limitations

- Live capture availability depends on Windows networking drivers and Npcap.
- Windows Event Log access may depend on administrator rights and channel permissions.
- Trained model quality depends on representation and distribution similarity to CIC-IDS2017.
- Host-only events use baseline or estimated feature values rather than a full raw flow.
- Correlation and scoring are heuristic and configurable, not proof of malicious intent.
- Demo verification is a controlled test, not a full intrusion-validation engine.
- Safe harness blocks do not persist across process restarts.
- The app is intended for a single local operator, not a hardened multi-user service.
- The API does not implement authentication or role-based access control.

---

## Contributing

Contributions should keep the unified pipeline intact:

1. Use the existing normalized event model.
2. Run live and simulated events through `process_raw_event`.
3. Preserve live/simulated labels and audit information.
4. Keep remediation approval and target validation in the response workflow.
5. Add focused tests for behavior that changes.
6. Run backend tests and frontend lint/build before submitting changes.

Before adding or replacing model artifacts, keep the 70 active feature names and 12-class labels compatible with `ml_engine.py`. Updating the training notebook, model files, frontend model display, and tests together is strongly recommended.

---

## License

This repository does not currently include a `LICENSE` file. All rights remain with the repository authors unless a license is added; please contact the maintainers before redistributing or using this project outside personal evaluation.

