# CyberPulse AI — Smart Windows Threat Detection & Protection

CyberPulse watches your Windows device for suspicious activity, groups related events into clear threats, explains why something looks risky in plain English, lets you approve firewall protection, and double-checks that the threat actually stopped.

---

## Direct Download (Windows)

<p align="left">
  <a href="https://github.com/Aniruddhasain7/CyberPulse/releases/latest/download/CyberPulse-Setup-2.0.0.exe">
    <img src="https://img.shields.io/badge/Download_for_Windows-CyberPulse--Setup--2.0.0.exe-10B981?style=for-the-badge&logo=windows&logoColor=white" alt="Download CyberPulse Windows Installer" />
  </a>
  &nbsp;
  <a href="https://github.com/Aniruddhasain7/CyberPulse/releases/latest">
    <img src="https://img.shields.io/badge/GitHub_Releases-v2.0.0-0EA5E9?style=for-the-badge&logo=github&logoColor=white" alt="View GitHub Releases" />
  </a>
</p>

- **Direct Installer Link**: [CyberPulse-Setup-2.0.0.exe](https://github.com/Aniruddhasain7/CyberPulse/releases/latest/download/CyberPulse-Setup-2.0.0.exe)
- **All Releases & Release Notes**: [View Latest Release](https://github.com/Aniruddhasain7/CyberPulse/releases/latest)

---

## Installation & Setup Guide (Windows)

### Requirements
- Windows 10 or Windows 11 (64-bit)
- No external database server or Docker required (uses built-in SQLite)
- Optional: [Npcap](https://npcap.com/) for live network packet monitoring

### Step 1: Install
1. Download **[CyberPulse-Setup-2.0.0.exe](https://github.com/Aniruddhasain7/CyberPulse/releases/latest/download/CyberPulse-Setup-2.0.0.exe)**.
2. Double-click the installer and follow the setup wizard (installs locally under `%LOCALAPPDATA%\Programs\CyberPulse`).
3. Launch **CyberPulse AI** from your Start Menu or Desktop shortcut.

### Step 2: Two Simple Modes
CyberPulse opens a compact desktop control window (**Open Dashboard**, **Data Folder**, **Stop & Exit**), stores local data in `%LOCALAPPDATA%\CyberPulse\cyberpulse.db`, and opens your dashboard at `http://127.0.0.1:5000`.

Switch between **two modes** in the top navigation bar or on **Overview**:
- **Live Mode**: Click **Scan Windows Logs Now** or **Start Live Monitor** to watch real Windows Event Logs, running programs, and live network connections (**Real Activity**).
- **Demo Simulator**: Click **Demo Simulator** in the top bar (or on **Overview**) to reveal the 4 **Click to Simulate →** demo attack buttons right on the **Overview** panel:
  - **Repeated Auth Failures**
  - **Suspicious Network C2**
  - **Unusual Process Activity**
  - **Combined Multi-Stage Attack**
  *(All simulated events are marked **Demo Simulation** and pass through the exact same AI, correlation, risk, and remediation pipeline.)*

### Step 3: Using the App
1. **Overview**: Switch between **Live Mode** and **Demo Simulator**, run demo attacks or live scans, and view live stats and recent threats.
2. **Activity Log**: Browse **All Security Events** and **Network Connections**, and click any row to see the plain-English clues behind the AI verdict.
3. **Threats & Risk**: Inspect grouped threats, 0–100 risk score breakdowns, AI clues, and optional **AI Accuracy & Risk Rules**.
4. **Protection & Fix**: Follow the 3-step guided fix:
   - **Step 1: Approve or Dismiss** the suggested block
   - **Step 2: Apply Block** using **Safe Demo Test** or the real **Windows Firewall** (prompts Windows UAC automatically if not already Administrator), with **Undo Block** rollback
   - **Step 3: Verify It Worked** by clicking **Run Verification Check** to confirm **Threat Stopped!** vs **Still Active**
5. **Reports**: Download **Printable Report (HTML)**, **Spreadsheet (CSV)**, or **Raw Data (JSON)** and review the audit log.
6. **Settings (Gear Icon)**: Adjust **Default Mode**, **Device Importance**, **Minimum AI Confidence to Alert**, **Network Adapter**, and what activity sources to watch.

### Updating & Uninstalling
- **Update**: Run a newer `CyberPulse-Setup-*.exe`; your local database persists in `%LOCALAPPDATA%\CyberPulse\cyberpulse.db`.
- **Uninstall**: **Windows Settings → Apps → Installed apps → CyberPulse AI → Uninstall**.

---

## Tech Stack

| Layer | Technologies Used | Purpose |
| :--- | :--- | :--- |
| **Frontend UI** | **React 19**, **Vite 8**, **Tailwind CSS v4**, **Lucide React**, **Oxlint** | Interactive local web dashboard (**Overview**, **Activity Log**, **Threats & Risk**, **Protection & Fix**, **Reports**, **Settings**) |
| **Backend API** | **Python 3.11+**, **FastAPI**, **Uvicorn**, **Pydantic** | REST API endpoints, SPA static serving, request validation, and background monitoring orchestration |
| **Database** | **SQLite** + **SQLAlchemy 2** | Zero-config local persistence for events, correlated incidents, risk scores, firewall actions, verifications, and audit logs (`cyberpulse.db`) |
| **AI & Machine Learning** | **Scikit-learn** (**Isolation Forest**, **Random Forest**, **StandardScaler**), **NumPy**, **Pandas**, **Joblib**, **TreeSHAP** path attribution | Unsupervised anomaly detection, multi-class threat classification, plain-English feature attribution, and held-out model evaluation |
| **Windows Integration** | **pywin32** (`win32evtlog`), **PowerShell `NetSecurity`** (`New-NetFirewallRule`, `Get-NetFirewallRule`, `Remove-NetFirewallRule`), Windows UAC (`RunAs`) | Authorized local Windows Event Log collection (`Security`, `System`, `Application`), process snapshots, and reversible Windows Defender Firewall remediation |
| **Network Analysis** | **Scapy** + Python `socket` probe harness | Live bidirectional network flow capture (with optional Npcap) and pre/post-remediation connection verification |
| **Desktop Packaging & Release** | **Tkinter** launcher, **PyInstaller**, **Inno Setup 6**, **GitHub Actions** | Standalone desktop control window (`CyberPulse.exe`), Windows installer (`CyberPulse-Setup-2.0.0.exe`), and automated GitHub Releases |
| **Testing** | Python **unittest** + FastAPI **TestClient** (`httpx`) | Automated unit and end-to-end API pipeline verification |
