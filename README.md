# CyberPulse — AI-Based Network Intrusion Detection System

<p align="center">
  <img src="frontend/public/logo.png" alt="CyberPulse Logo" width="120" style="border-radius: 12px;"/>
</p>

<p align="center">
  <strong>Real-Time AI Network Intrusion Detection System (AI-NIDS)</strong><br />
  Captures live network packets, reconstructs bidirectional 5-tuple flows, extracts 77 statistical features, and classifies intrusions using an ONNX deep learning model.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/ONNX_Runtime-1.19+-005CED?style=for-the-badge&logo=onnx&logoColor=white" alt="ONNX" />
  <img src="https://img.shields.io/badge/Scapy-2.7-EC407A?style=for-the-badge&logo=wireshark&logoColor=white" alt="Scapy" />
  <img src="https://img.shields.io/badge/SQLite-3-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React" />
  <img src="https://img.shields.io/badge/Vite-8-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-v4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white" alt="Tailwind" />
</p>

---

## What is CyberPulse?

CyberPulse is an **Intrusion Detection System (IDS)** that monitors network traffic and uses machine learning to detect cyber attacks in real time.

It continuously captures network packets, groups related packets into 5-tuple network flows, calculates 77 statistical flow features, and evaluates each flow through a trained deep neural network model.

> **IDS Only**: CyberPulse strictly operates in detection mode. It observes, analyzes, detects, and records threats. It does **not** block, drop, or alter network traffic.

---

## Detection Pipeline

```
Real Network Traffic
  │
  ▼
[1] Scapy Packet Capture (Live Network Interface or Synthetic Traffic)
  │
  ▼
[2] 5-Tuple Flow Reconstruction (Source IP/Port, Dest IP/Port, Protocol)
  │
  ▼
[3] Feature Extraction (77 CIC-IDS2017 Statistical Features)
  │
  ▼
[4] Feature Scaling (StandardScaler)
  │
  ▼
[5] AI Inference (ONNX Deep Learning Model)
  │
  ▼
[6] Traffic Classification (Normal / Benign vs 14 Attack Types)
  │
  ▼
[7] Persistence & Alerting (SQLite Database)
  │
  ▼
[8] Web Dashboard (Flask REST API + React UI)
```

---

## Key Features

- **Real-Time Packet Capture**: Sniffs packets from any physical or virtual network interface using Scapy (supports Windows Npcap and Linux libpcap).
- **Bidirectional 5-Tuple Flows**: Automatically pairs forward and backward packets by Source IP, Destination IP, Source Port, Destination Port, and Protocol.
- **77 Flow Features**: Calculates complete CIC-IDS2017 flow statistics including packet length statistics, inter-arrival times (IAT), byte rates, and TCP control flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`).
- **Fast AI Inference**: Runs a 15-class neural network classifier using **ONNX Runtime** for high-throughput, low-latency detection.
- **Zero Configuration**: Uses a built-in SQLite database (`cyberpulse.db`). No database server installation or environment files (`.env`) required.
- **Modern Interactive Dashboard**:
  - **Dashboard**: Live counters for total flows, normal traffic, detected intrusions, detection rate, and attack distribution charts.
  - **Live Traffic**: Real-time table of monitored network flows with flow duration, packet counts, protocol, and classification confidence.
  - **Flow Inspector Modal**: Click any flow to view its 5-tuple socket info, TCP flags, AI prediction, and all 77 extracted features.
  - **Alerts Feed**: Detailed alert list with severity levels (`Critical`, `High`, `Medium`, `Low`) and resolution management.
  - **Detection Settings**: Customize the AI confidence threshold, flow idle timeout, and active network capture interface.

---

## 15 Detection Classes (CIC-IDS2017 Benchmark)

CyberPulse classifies network flows into 15 categories:

| Category | Class / Signature | Severity | Description |
| :--- | :--- | :--- | :--- |
| **Normal** | `Benign` | Normal | Normal, legitimate network communication |
| **Denial of Service** | `DDoS` | Critical | Distributed denial-of-service traffic flood |
| | `DoS GoldenEye` | High | HTTP Keep-Alive & Cache-Control resource exhaustion |
| | `DoS Hulk` | High | Dynamic HTTP request flooding |
| | `DoS Slowhttptest` | High | Slow HTTP payload transmission starving server pools |
| | `DoS slowloris` | High | Incomplete HTTP header transmission holding open sockets |
| **Reconnaissance** | `PortScan` | High | Sequential or randomized port probing |
| **Brute Force** | `SSH-Patator` | Medium | Automated password guessing against SSH (port 22) |
| | `FTP-Patator` | Medium | High-rate authentication attempts against FTP |
| **Web Attacks** | `Web Attack - Brute Force` | High | Automated form credential stuffing |
| | `Web Attack - SQL Injection`| Critical | Malicious SQL syntax injected into HTTP parameters |
| | `Web Attack - XSS` | Medium | Malicious client-side script injection in web requests |
| **Advanced Threats** | `Bot` | High | Infected host communicating with Command & Control |
| | `Infiltration` | Critical | Post-compromise internal pivoting and lateral movement |
| | `Heartbleed` | Critical | Malformed TLS Heartbeat packet attempting memory read |

---

## Project Structure

```
CyberPulse/
├── README.md
├── .gitignore
├── backend/
│   ├── app.py                      # Flask app entry point & REST blueprints
│   ├── config.py                   # Centralized application configuration
│   ├── cyberpulse.db               # SQLite database
│   ├── models.py                   # SQLAlchemy models (TrafficFlow, Alert, etc.)
│   ├── requirements.txt            # Python dependencies
│   ├── capture/
│   │   ├── flow_builder.py         # 5-tuple flow assembler & 77-feature extraction
│   │   └── packet_capture.py       # Scapy sniffer worker & capture engine
│   ├── database/
│   │   └── connection.py           # SQLAlchemy database instance
│   ├── detection/
│   │   └── engine.py               # ONNX Runtime inference & severity mapper
│   ├── ml/
│   │   ├── nids_model.onnx         # 15-class ONNX deep learning model
│   │   ├── scaler.pkl              # 77-feature StandardScaler
│   │   └── nids_training.ipynb     # Model training notebook
│   └── routes/
│       ├── alert_routes.py         # Alert management endpoints
│       ├── monitoring_routes.py    # Sniffer start/stop/status endpoints
│       ├── system_routes.py        # Dashboard statistics & settings endpoints
│       └── traffic_routes.py       # Live flow querying endpoints
└── frontend/
    ├── index.html                  # HTML entry page
    ├── package.json                # Frontend dependencies & scripts
    ├── vite.config.js              # Vite server & backend API proxy
    ├── public/
    │   └── logo.png                # CyberPulse logo
    └── src/
        ├── App.jsx                 # Main application component & routing
        ├── index.css               # Styling tokens & Tailwind CSS setup
        ├── main.jsx                # React DOM entry
        ├── components/
        │   ├── AlertTable.jsx      # Intrusion alerts table
        │   ├── Charts.jsx          # Live traffic chart & attack distribution
        │   ├── Navbar.jsx          # Navigation header with engine indicators
        │   ├── PacketModal.jsx     # Flow inspector & 77-feature viewer
        │   ├── SeverityBadge.jsx   # Threat severity visual badge
        │   ├── Sidebar.jsx         # Left navigation bar & capture status
        │   └── TrafficTable.jsx    # Real-time traffic flows table
        ├── pages/
        │   ├── Alerts.jsx          # Intrusion alerts page
        │   ├── Dashboard.jsx       # Main NIDS monitoring dashboard
        │   ├── Settings.jsx        # NIDS detection settings page
        │   └── Traffic.jsx         # Live traffic inspection page
        └── services/
            └── api.js              # Backend REST API client
```

---

## Quick Start Guide

### Prerequisites

- **Python**: Version `3.11` or higher
- **Node.js**: Version `18.0.0` or higher (with `npm`)
- **Packet Driver (Optional)**:
  - **Windows**: Install [Npcap](https://npcap.com/) for live packet sniffing on physical/Wi-Fi interfaces.
  - **Linux**: Install `libpcap` (`sudo apt install libpcap-dev`).
  - *If no packet driver is installed or root permissions are not provided, CyberPulse automatically generates synthetic network flows so you can test the entire pipeline seamlessly.*

---

### Step 1: Start the Backend

1. Open a terminal and enter the `backend/` directory:
   ```bash
   cd backend
   ```

2. Create and activate a virtual environment:
   - **Windows (PowerShell)**:
     ```powershell
     python -m venv venv
     .\venv\Scripts\activate
     ```
   - **Linux / macOS**:
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Run the Flask backend:
   ```bash
   python app.py
   ```

The backend starts at `http://127.0.0.1:5000`. On startup, it automatically creates the SQLite database tables and loads the ONNX machine learning model.

---

### Step 2: Start the Frontend

1. Open a second terminal and enter the `frontend/` directory:
   ```bash
   cd frontend
   ```

2. Install the dependencies:
   ```bash
   npm install
   ```

3. Start the development server:
   ```bash
   npm run dev
   ```

4. Open your browser and go to:
   ```
   http://localhost:5173
   ```

---

## How to Use the Dashboard

1. **Start Sniffing**: In the left sidebar or top navigation bar, click **START CAPTURE** to begin live packet capture.
2. **Monitor Traffic**: Open the **Traffic** page to see live incoming network flows. Click any row or the **Inspect** button to open the detailed flow inspection modal with all 77 computed statistical features.
3. **Review Alerts**: When anomalous or malicious traffic is detected, an alert appears on the **Alerts** page and the **Dashboard**. You can acknowledge or resolve alerts individually or in bulk.
4. **Tune Sensitivity**: Go to **Settings** to adjust the AI confidence threshold (default: `80%`) or change the flow idle timeout.
5. **Stop Sniffing**: Click **STOP CAPTURE** whenever you want to pause monitoring.

---

## REST API Summary

All endpoints are served under `/api`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health status check |
| `GET` | `/api/statistics` | Dashboard metrics (total flows, normal, intrusions, detection rate) |
| `GET` | `/api/status` | Current capture sniffer and model status |
| `GET` | `/api/traffic` | List recent 5-tuple network flows |
| `DELETE` | `/api/traffic` | Clear recorded network flows |
| `GET` | `/api/flows/<id>` | Inspect a single flow and view all 77 features |
| `GET` | `/api/alerts` | List detected intrusion alerts |
| `PATCH` | `/api/alerts/<id>` | Update an alert status (`Acknowledged`, `Resolved`) |
| `POST` | `/api/alerts/resolve-all` | Mark all alerts as resolved |
| `DELETE` | `/api/alerts` | Clear all alerts |
| `GET` | `/api/settings` | Get current detection settings |
| `PUT` | `/api/settings` | Update detection threshold, flow timeout, or capture interface |
| `POST` | `/api/settings/reset` | Reset detection settings to defaults |
| `POST` | `/api/sniffer/start` | Start live packet sniffing |
| `POST` | `/api/sniffer/stop` | Stop live packet sniffing |

---

## License

This project is licensed under the [MIT License](LICENSE).
