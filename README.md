# NetGuard AI — Smart Windows Threat Detection & Protection

NetGuard AI watches your Windows device for suspicious activity, groups related events into clear threats, explains why something looks risky in plain English, lets you approve firewall protection, and double-checks that the threat actually stopped.

---

## Direct Download (Windows)

<p align="left">
  <a href="https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest/download/NetGuardAI-Setup-2.0.0.exe">
    <img src="https://img.shields.io/badge/Download_for_Windows-NetGuardAI--Setup--2.0.0.exe-10B981?style=for-the-badge&logo=windows&logoColor=white" alt="Download NetGuard AI Windows Installer" />
  </a>
  &nbsp;
  <a href="https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest">
    <img src="https://img.shields.io/badge/GitHub_Releases-v2.0.0-0EA5E9?style=for-the-badge&logo=github&logoColor=white" alt="View GitHub Releases" />
  </a>
</p>

- **Direct Installer Link**: [NetGuardAI-Setup-2.0.0.exe](https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest/download/NetGuardAI-Setup-2.0.0.exe)
- **All Releases & Release Notes**: [View Latest Release](https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest)

---

## System Architecture

NetGuard AI routes both **Live Mode** telemetry and **Demo Simulator** scenarios through the exact same normalization, AI/ML inference, correlation, contextual risk scoring, human-approved remediation, and post-action verification pipeline.

```mermaid
flowchart TD
    subgraph Sources["1. Telemetry Sources (Live Mode & Demo Simulator)"]
        S1["Scapy Packet Capture & FlowBuilder (70 CIC-IDS2017 Features + 8 TCP Flags)"]
        S2["Windows Event Logs (Security, System, Application via pywin32)"]
        S3["Local Process Monitor (PowerShell Snapshot)"]
        S4["Demo Simulator (8 Scenarios incl. CIC-IDS2017 Flow Profiles)"]
    end

    subgraph Pipeline["2. Unified AI & Correlation Pipeline"]
        N["Event Normalization (pipeline.py)"]
        ML["Hybrid ML Engine (StandardScaler + Isolation Forest + 12-Class Random Forest)"]
        SHAP["TreeSHAP Path Attribution (Top Feature Clues)"]
        CORR["Correlation, Deduplication & Attack Stage Reconstruction"]
        RISK["Contextual 0-100 Risk Engine (5 Weighted Factors)"]
    end

    subgraph Response["3. Human-Approved Remediation & Verification"]
        APP["Operator Approval Gate (Approve / Dismiss + Target Safety Check)"]
        EXEC["Containment Execution (Safe Demo Test or Windows Firewall via UAC)"]
        VER["Post-Action Socket Probe Verification (Contained vs Escalated)"]
        RB["Reversible Rollback (Undo Block)"]
    end

    subgraph StorageUI["4. Persistence, API & Dashboard"]
        DB["SQLite + SQLAlchemy (netguard_ai.db)"]
        API["FastAPI Backend (REST API + Static SPA)"]
        UI["React 19 + Vite 8 + Tailwind CSS v4 Dashboard"]
    end

    S1 --> N
    S2 --> N
    S3 --> N
    S4 --> N

    N --> ML
    ML --> SHAP
    SHAP --> CORR
    CORR --> RISK
    RISK --> DB

    RISK --> APP
    APP --> EXEC
    EXEC --> VER
    EXEC --> RB
    VER --> DB
    RB --> DB

    DB <--> API
    API <--> UI
```

### Core Pipeline Stages
1. **Collection & Flow Building** (`backend/capture/`, `backend/security/collector.py`, `backend/security/simulator.py`): Captures bidirectional TCP/UDP/ICMP flows via Scapy (`FlowBuilder`), Windows Event Logs (`4625`, `4624`, `4688`, `4720`, `4732`, `7045`, `1102`), local process snapshots, or 8 Demo Simulator scenarios.
2. **Normalization & 70-Feature Extraction** (`backend/security/pipeline.py`, `backend/detection/ml_engine.py`): Normalizes all events into a unified schema and extracts the **70 CIC-IDS2017 flow features** (microsecond durations/IATs, active/idle bursts, packet/byte rates, header/window sizes, subflows, and all 8 TCP flags).
3. **Hybrid AI Detection & Explainability** (`backend/detection/ml_engine.py`, `backend/ml/`): Runs `StandardScaler`, `IsolationForest` (unsupervised anomaly score), 12-class `RandomForestClassifier` (`Benign`, `Bot`, `DDoS`, `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `FTP-Patator`, `PortScan`, `SSH-Patator`, `Web Attack - Brute Force`, `Web Attack - XSS`), and exact scikit-learn TreeSHAP path attribution.
4. **Correlation & Contextual Risk Scoring** (`backend/security/correlator.py`, `backend/security/risk_engine.py`): Deduplicates and groups related events into multi-stage incidents, then computes a **0–100 risk score** across Threat Severity (0–30), AI Confidence & Anomaly (0–25), Asset Criticality (0–20), Historical Behavior (0–15), and Attack Progression (0–10).
5. **Approved Remediation & Post-Action Verification** (`backend/security/remediation.py`, `backend/security/verification.py`): Validates target IPs against critical/loopback/gateway protections, requires explicit approval, executes either a reversible **Safe Demo Test** or a live **Windows Defender Firewall** rule (`New-NetFirewallRule` with automatic UAC elevation if needed), and verifies traffic reduction using a controlled TCP socket probe harness.

---

## Project Structure

```text
NetGuard-AI/
├── backend/
│   ├── app.py                     # FastAPI app, lifespan model loading & SPA serving
│   ├── config.py                  # Paths, SQLite URI, capture & server settings
│   ├── launcher.py                # Standalone Tkinter desktop launcher
│   ├── models.py                  # SQLAlchemy ORM models & default attack types
│   ├── schemas.py                 # Pydantic request/response schemas
│   ├── requirements.txt
│   ├── capture/
│   │   ├── flow_builder.py        # Bidirectional packet-to-flow aggregator
│   │   └── packet_capture.py      # Scapy live capture worker & flow persistence
│   ├── database/
│   │   └── connection.py          # SQLite engine, WAL pragmas & schema migrations
│   ├── detection/
│   │   └── ml_engine.py           # 70-feature extractor, IF+RF inference & TreeSHAP
│   ├── ml/
│   │   ├── cyber_training.ipynb   # Google Colab CIC-IDS2017 training notebook
│   │   └── netguard_ai_models/    # scaler.joblib, isolation_forest.joblib, random_forest.joblib
│   ├── routes/
│   │   ├── monitoring_routes.py   # Monitoring control, mode switch & traffic flow APIs
│   │   ├── incident_routes.py     # Events, incidents, simulator, remediation & reports APIs
│   │   └── system_routes.py       # Statistics, model status & settings APIs
│   ├── security/
│   │   ├── collector.py           # Windows Event Log & process snapshot collectors
│   │   ├── correlator.py          # Event correlation, deduplication & stage inference
│   │   ├── pipeline.py            # Event normalization & unified pipeline entry point
│   │   ├── remediation.py         # Target validation, UAC firewall execution & rollback
│   │   ├── risk_engine.py         # 0-100 contextual risk scoring & recommendations
│   │   ├── simulator.py           # 8 Demo Simulator scenarios (incl. CIC-IDS2017 profiles)
│   │   └── verification.py        # Pre/post-remediation socket probe verification
│   └── tests/
│       └── test_netguard_pipeline.py
├── frontend/
│   └── src/
│       ├── App.jsx
│       ├── components/            # Charts, Navbar, PacketModal, SeverityBadge, Sidebar, ThreatPopupStack, TrafficTable
│       ├── pages/                 # Dashboard, EventMonitoring, IncidentAnalysis, RemediationCentre, Reports, Settings
│       ├── services/api.js        # REST client & plain-English 70-feature label formatter
│       └── utils/notifications.js # Browser/Windows Notification API & Web Audio alert chime helpers
└── installer/
    ├── build_windows.ps1          # Frontend build + PyInstaller + Inno Setup script
    ├── NetGuardAI.spec
    └── NetGuardAISetup.iss
```

---

## Installation & Setup Guide (Windows)

### Requirements
- Windows 10 or Windows 11 (64-bit)
- No external database server or Docker required (uses built-in SQLite)
- Optional: [Npcap](https://npcap.com/) for live network packet monitoring

### Step 1: Install
1. Download **[NetGuardAI-Setup-2.0.0.exe](https://github.com/Aniruddhasain7/NetGuard-AI/releases/latest/download/NetGuardAI-Setup-2.0.0.exe)**.
2. Double-click the installer and follow the setup wizard (installs locally under `%LOCALAPPDATA%\Programs\NetGuardAI`).
3. Launch **NetGuard AI** from your Start Menu or Desktop shortcut.

### Step 2: Two Simple Modes
NetGuard AI opens a compact desktop control window (**Open Dashboard**, **Data Folder**, **Stop & Exit**), stores local data in `%LOCALAPPDATA%\NetGuard AI\netguard_ai.db`, and opens your dashboard at `http://127.0.0.1:5000`.

Switch between **two modes** in the top navigation bar or on **Overview**:
- **Live Mode**: Click **Scan Windows Logs Now** or **Start Live Monitor** to watch real Windows Event Logs, running programs, and live network connections (**Real Activity**).
- **Demo Simulator**: Click **Demo Simulator** in the top bar (or on **Overview**) to reveal 8 **Click to Simulate →** demo attack cards right on the **Overview** panel:
  - **Repeated Auth Failures**, **DDoS / Network C2**, **Unusual Process Activity**, **Combined Multi-Stage Attack**
  - **PortScan Recon**, **DoS Hulk HTTP Flood**, **SSH-Patator Brute Force**, **FTP-Patator Brute Force** (CIC-IDS2017 flow profiles)
  *(All simulated events are marked **Demo Simulation** and pass through the exact same AI, correlation, risk, and remediation pipeline.)*

### Step 3: Using the App
1. **Overview**: Switch between **Live Mode** and **Demo Simulator**, run demo attacks or live scans, and view live traffic charts, 12-class threat breakdowns, and recent threats.
2. **Activity Log**: Browse **All Security Events** (filterable by mode, severity, and **AI Verdict**) and **Network Connections**; click any row to inspect plain-English AI clues, anomaly scores, all 8 TCP flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`, `CWE`, `ECE`), and all **70 extracted flow features**.
3. **Threats & Risk**: Inspect grouped threats, 0–100 risk score breakdowns, TreeSHAP clues, anomaly scores, and **AI Model & Risk Rules** (displaying the 70 features, 12 CIC-IDS2017 classes, and risk bands).
4. **Protection & Fix**: Follow the 3-step guided fix:
   - **Step 1: Approve or Dismiss** the suggested block
   - **Step 2: Apply Block** using **Safe Demo Test** or the real **Windows Firewall** (prompts Windows UAC automatically if not already Administrator), with **Undo Block** rollback
   - **Step 3: Verify It Worked** by clicking **Run Verification Check** to confirm **Threat Stopped!** vs **Still Active**
5. **Reports**: Download **Printable Report (HTML)**, **Spreadsheet (CSV)**, or **Raw Data (JSON)** and review the audit log.
6. **Settings (Gear Icon)**: Adjust **Default Mode**, **Device Importance**, **Minimum AI Confidence to Alert**, **Network Adapter** (`Automatic`, `Ethernet`, `Wi-Fi`, `Localhost 127.0.0.1`), monitored activity sources, and **Popup & Desktop Notifications** (in-app floating threat popups, browser/Windows desktop notifications, alert sound chime, minimum risk score threshold, auto-dismiss timing, and **Send Test Popup**).
7. **Real-Time Popup Notifications (Bell Menu & Floating Alerts)**: New or escalated threats automatically display stacked popup cards with risk score, severity, AI verdict, hover-to-pause auto-dismiss, and one-click **Inspect Threat** / **Block & Verify** shortcuts, plus quick **Popups On/Off** and **Test** controls in the top navigation bar's bell menu.

### Updating & Uninstalling
- **Update**: Run a newer `NetGuardAI-Setup-*.exe`; your local database persists in `%LOCALAPPDATA%\NetGuard AI\netguard_ai.db`.
- **Uninstall**: **Windows Settings → Apps → Installed apps → NetGuard AI → Uninstall**.

---

## Local Development & Testing

```powershell
# 1. Run backend API (from repository root)
cd backend
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 5000 --reload

# 2. Run frontend dev server (in another terminal)
cd frontend
npm install
npm run dev

# 3. Run automated backend tests & frontend lint/build
python -B -m unittest discover -s backend/tests -v
cd frontend; npm run lint; npm run build
```

---

## Tech Stack

| Layer | Technologies Used | Purpose |
| :--- | :--- | :--- |
| **Frontend UI** | **React 19**, **Vite 8**, **Tailwind CSS v4**, **Lucide React**, **Oxlint** | Interactive local web dashboard (**Overview**, **Activity Log**, **Threats & Risk**, **Protection & Fix**, **Reports**, **Settings**) |
| **Backend API** | **Python 3.11+**, **FastAPI**, **Uvicorn**, **Pydantic** | REST API endpoints, SPA static serving, request validation, and background monitoring orchestration |
| **Database** | **SQLite** + **SQLAlchemy 2** | Zero-config local persistence for events, correlated incidents, risk scores, firewall actions, verifications, and audit logs (`netguard_ai.db`) |
| **AI & Machine Learning** | **Scikit-learn 1.6.1** (**Isolation Forest**, **Random Forest**, **StandardScaler**), **NumPy**, **Pandas**, **Joblib**, **TreeSHAP** path attribution | Trained on **CIC-IDS2017** (**70 network flow features**, **12 classes**: `Benign`, `Bot`, `DDoS`, `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `FTP-Patator`, `PortScan`, `SSH-Patator`, `Web Attack - Brute Force`, `Web Attack - XSS`) for anomaly detection, multi-class classification, and plain-English feature attribution |
| **Windows Integration** | **pywin32** (`win32evtlog`), **PowerShell `NetSecurity`** (`New-NetFirewallRule`, `Get-NetFirewallRule`, `Remove-NetFirewallRule`), Windows UAC (`RunAs`) | Authorized local Windows Event Log collection (`Security`, `System`, `Application`), process snapshots, and reversible Windows Defender Firewall remediation |
| **Network Analysis** | **Scapy** + Python `socket` probe harness | Live bidirectional network flow capture (with optional Npcap) and pre/post-remediation connection verification |
| **Desktop Packaging & Release** | **Tkinter** launcher, **PyInstaller**, **Inno Setup 6**, **GitHub Actions** | Standalone desktop control window (`NetGuardAI.exe`), Windows installer (`NetGuardAI-Setup-2.0.0.exe`), and automated GitHub Releases |
| **Testing** | Python **unittest** + FastAPI **TestClient** (`httpx`) | Automated unit and end-to-end API pipeline verification |
