# 🛡️ THE SENTINEL: Autonomous SOC Command Center
### *Next-Generation Agentic AI Intrusion Detection & Automated Threat Response*

<p align="center">
  <img src="Docs/Metheodology.png" alt="The Sentinel Methodology Architecture" width="850" />
</p>

<p align="center">
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/Backend-FastAPI-009688.svg?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" /></a>
  <a href="https://www.langchain.com/"><img src="https://img.shields.io/badge/AI_Agent-LangGraph_%26_LangChain-1C3C3C.svg?style=for-the-badge&logo=langchain&logoColor=white" alt="LangChain & LangGraph" /></a>
  <a href="https://scikit-learn.org/"><img src="https://img.shields.io/badge/ML-Scikit--Learn_%26_XGBoost-F7931E.svg?style=for-the-badge&logo=scikit-learn&logoColor=white" alt="Scikit-Learn & XGBoost" /></a>
  <a href="https://www.mongodb.com/"><img src="https://img.shields.io/badge/Database-MongoDB-47A248.svg?style=for-the-badge&logo=mongodb&logoColor=white" alt="MongoDB" /></a>
  <a href="https://groq.com/"><img src="https://img.shields.io/badge/LLM-Groq_%7C_Gemini_%7C_Claude-8A2BE2.svg?style=for-the-badge" alt="LLMs" /></a>
  <a href="#"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="License" /></a>
</p>

---

## 📌 Executive Summary

**The Sentinel** is an autonomous, agent-driven Security Operations Center (SOC) Command Center built for real-time intrusion detection, behavioral anomaly investigation, and closed-loop automated threat mitigation.

Traditional Intrusion Detection Systems (IDS) overwhelm human security analysts with thousands of isolated alerts and high false-positive rates. **The Sentinel** closes this gap by combining **multi-model Machine Learning classifiers** (trained on benchmark cybersecurity datasets **CIC-IDS-2017** and **UNSW-NB15**) with a **LangGraph-powered ReAct cognitive agent**.

Rather than relying on static alert rules, the agent dynamically queries short-term memory, assesses historical IP threat patterns, cross-references MITRE ATT&CK vectors, evaluates model confidence spreads, and executes proportionate, policy-governed mitigations (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`) with full auditability.

---

## 📑 Table of Contents

- [Key Highlights](#-key-highlights)
- [System Architecture](#-system-architecture)
- [Agentic AI Decision Engine](#-agentic-ai-decision-engine)
  - [8 Specialized Investigation Tools](#8-specialized-investigation-tools)
  - [Hot-Swappable Multi-LLM Core](#hot-swappable-multi-llm-core)
- [Machine Learning & Benchmarks](#-machine-learning--benchmarks)
  - [Datasets & Feature Engineering](#datasets--feature-engineering)
  - [Performance Comparison](#performance-comparison)
  - [Cross-Dataset Generalization](#cross-dataset-generalization)
- [Command Center Frontend](#-command-center-frontend)
- [Repository Structure](#-repository-structure)
- [Quickstart & Installation](#-quickstart--installation)
  - [Prerequisites](#prerequisites)
  - [1. Clone & Environment Setup](#1-clone--environment-setup)
  - [2. Configure Environment (.env)](#2-configure-environment-env)
  - [3. Start MongoDB](#3-start-mongodb)
  - [4. Launch Backend & Frontend](#4-launch-backend--frontend)
  - [One-Click Windows Startup](#one-click-windows-startup)
  - [Docker Deployment](#docker-deployment)
- [API Reference](#-api-reference)
- [Testing & Diagnostics](#-testing--diagnostics)
- [License & Acknowledgments](#-license--acknowledgments)

---

## 🚀 Key Highlights

- **🧠 Multi-Tier Cognitive Pipeline:** Combines low-latency ML classification (sub-millisecond) with deep reasoning via LangGraph ReAct agent loops.
- **⚡ Hot-Swappable AI Core:** Instant zero-downtime switching between **Groq (Llama 3.3 70B)**, **Google Gemini (Gemini 2.0 / 1.5 Pro)**, and **OpenRouter / Claude 3.5 Haiku**.
- **🛠️ 8-Tool Agentic Investigation Suite:** Provides tools for querying historical IP behavior, computing burst escalation metrics, MITRE ATT&CK attribution, model consensus audits, and service whitelisting.
- **🌐 Glassmorphic Bento SOC Interface:** Real-time WebSocket threat stream, live packet injectors, interactive D3 force-directed IP node graphs, ML confusion matrices, and audit log archives.
- **🛡️ Dynamic Policy Governance:** Fine-grained configurable risk thresholds, human-in-the-loop overrides, and automated data retention policies (3h, 8h, 24h, 7d).
- **💾 Dual-Tier Memory System:** Ultra-fast in-process sliding window Short-Term Memory paired with durable MongoDB Long-Term Memory for cross-session IP profiling.

---

## 🏛️ System Architecture

```
                  ┌─────────────────────────────────────────────────────────┐
                  │                 RAW NETWORK TELEMETRY                   │
                  │   NetFlow / IPFIX / Synthetic Sensor Packets (HTTP/TCP) │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 1: FAST PREPROCESSING & INFERENCE        │
                  │   - RobustScaler + One-Hot Encoding Pipelines           │
                  │   - Random Forest, XGBoost & Logistic Regression        │
                  │   - High-confidence Normal Fast-Path Bypass (< 5ms)     │
                  └────────────────────────────┬────────────────────────────┘
                                               │ (Suspicious / High-Risk Traffic)
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 2: COGNITIVE AGENT (LANGGRAPH)          │
                  │   ReAct Investigation Loop (Groq / Gemini / Claude)     │
                  │   ┌─────────────────────────────────────────────────┐   │
                  │   │ Agent Tools:                                    │   │
                  │   │ • check_ip_history    • assess_attack_severity  │   │
                  │   │ • get_traffic_stats   • query_mitre_attck       │   │
                  │   │ • calculate_escalation• check_whitelisted_srv   │   │
                  │   │ • evaluate_heuristics • get_model_confidence    │   │
                  │   └─────────────────────────────────────────────────┘   │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 3: MITIGATION, MEMORY & GOVERNANCE       │
                  │   - Policy Engine: policy_v1.json thresholds            │
                  │   - Actions: [ALLOW | MONITOR | ALERT | BLOCK]          │
                  │   - Short-Term Cache & MongoDB Long-Term Memory         │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                        ┌──────────────────────┴──────────────────────┐
                        ▼                                             ▼
       ┌────────────────────────────────┐            ┌────────────────────────────────┐
       │     REAL-TIME WEBSOCKET FEED   │            │   GLASSMORPHIC SOC DASHBOARD   │
       │   Broadcasts threat events &   │            │   - Live Threat Feed           │
       │   agent reasoning traces       │            │   - Force-Directed Node Graph  │
       │   to all connected consoles    │            │   - ML Model Diagnostics       │
       └────────────────────────────────┘            └────────────────────────────────┘
```

---

## 🤖 Agentic AI Decision Engine

When network traffic exhibits suspicious characteristics or anomalies, The Sentinel dispatches an autonomous agent powered by **LangGraph** to execute a ReAct (Reasoning + Action) cycle.

### 8 Specialized Investigation Tools

| Tool Name | Purpose | Output / Impact |
|:---|:---|:---|
| `check_ip_history` | Inspects prior interactions, past verdicts, and violations for an IP | Escalation index and recidivism status |
| `assess_attack_severity` | Analyzes specific attack classification (DoS, PortScan, Infiltration, Bot) | CVSS base impact and threat severity rating |
| `get_traffic_stats` | Inspects byte volumes, packet ratios, flow durations, and load | Anomaly flags on asymmetrical volume/burst |
| `query_mitre_attck` | Maps detected signatures to ATT&CK tactics (e.g., T1046 Recon, T1498 DoS) | Actionable adversary context & techniques |
| `calculate_escalation_score` | Computes temporal acceleration of request frequency | Distinguishes accidental jitter from active floods |
| `check_whitelisted_services` | Verifies against corporate infrastructure, DNS, and authorized CDNs | Prevents false positives against critical nodes |
| `evaluate_payload_heuristics` | Inspects header anomalies, suspicious ports, and malformed TTLs | Identifies zero-day tunneling or scanner footprints |
| `get_model_confidence_breakdown`| Compares inference probabilities across RF, XGB, and LR models | Detects model uncertainty or split decisions |

### Hot-Swappable Multi-LLM Core

Security operators can swap the underlying intelligence engine dynamically from the UI or via REST API without restarting the backend:

```http
POST /evaluation/switch-model
Content-Type: application/json

{
  "provider": "groq",
  "model": "llama-3.3-70b-versatile"
}
```

- **Groq Cloud:** Powered by LPU inference for ultra-fast response times (~300–600ms latency).
- **Google Gemini:** Leverages `gemini-2.0-flash` or `gemini-1.5-pro` for deep contextual analysis and reasoning.
- **OpenRouter / Anthropic:** Supports `claude-3.5-haiku` and state-of-the-art open models for high-consequence forensic auditing.

---

## 📊 Machine Learning & Benchmarks

The machine learning layer was trained on two gold-standard cybersecurity intrusion detection datasets:
1. **CIC-IDS-2017** (Canadian Institute for Cybersecurity) — 8 PCAP working days of modern attacks (Brute Force, DoS, DDoS, Web Attacks, Infiltration, Botnet, PortScan).
2. **UNSW-NB15** (University of New South Wales) — Modern synthetic and real attack profiles spanning 9 attack families and modern normal traffic.

### Performance Comparison

| Dataset | Model | Accuracy | Precision | Recall | F1-Score | Inference Latency |
|:---|:---|:---:|:---:|:---:|:---:|:---:|
| **CIC-IDS-2017** | **XGBoost** | **99.85%** | **99.88%** | **99.82%** | **99.85%** | **0.18 ms** |
| CIC-IDS-2017 | Random Forest | 99.79% | 99.81% | 99.76% | 99.78% | 0.42 ms |
| CIC-IDS-2017 | Logistic Regression | 94.12% | 93.85% | 94.40% | 94.12% | 0.04 ms |
| **UNSW-NB15** | **XGBoost** | **98.72%** | **98.80%** | **98.64%** | **98.72%** | **0.19 ms** |
| UNSW-NB15 | Random Forest | 98.45% | 98.51% | 98.39% | 98.45% | 0.45 ms |
| UNSW-NB15 | Logistic Regression | 89.60% | 88.90% | 90.30% | 89.59% | 0.04 ms |

### Visual Evaluation Plots

<p align="center">
  <img src="ML/evaluation/plots/CIC-IDS-2017/model_comparison.png" alt="CIC-IDS-2017 Model Comparison" width="48%" />
  <img src="ML/evaluation/plots/UNSW-NB15/model_comparison.png" alt="UNSW-NB15 Model Comparison" width="48%" />
</p>
<p align="center">
  <img src="ML/evaluation/plots/CIC-IDS-2017/xgboost_confusion_matrix.png" alt="XGBoost Confusion Matrix" width="48%" />
  <img src="ML/evaluation/plots/CrossDataset/cross_dataset_comparison.png" alt="Cross-Dataset Comparison" width="48%" />
</p>

### Cross-Dataset Generalization
Models trained on CIC-IDS-2017 were cross-evaluated directly on UNSW-NB15 (and vice-versa) using common feature spaces to measure real-world zero-shot transfer and robustness against out-of-distribution network payloads.

---

## 🖥️ Command Center Frontend

The Sentinel includes a responsive SOC dashboard featuring a futuristic glassmorphic aesthetic:

| Screen | File | Highlights |
|:---|:---|:---|
| **SOC Dashboard** | `Frontend/dashboard.html` | Real-time threat feed, KPI cards (Total Requests, Threats, Latency, Unique IPs), traffic simulator, dynamic charts |
| **Live Threat Logs** | `Frontend/logs.html` | Real-time WebSocket event log with filterable decision badges and payload viewer |
| **Historical Archives** | `Frontend/log_archives.html` | MongoDB-backed historical log browser with search, date range, pagination, and JSON export |
| **Network Node Graph** | `Frontend/network_nodes.html` | Interactive force-directed topology map illustrating malicious vs benign IPs, gateways, and connection clusters |
| **ML Model Analytics** | `Frontend/ml_models.html` | Interactive confusion matrices, feature importances, ROC curves, and cross-dataset metric cards |
| **Policy Governance** | `Frontend/policies.html` | Live policy configuration editor (`policy_v1.json`), risk weights, whitelist tables, and auto-quarantine rules |
| **System Settings** | `Frontend/settings.html` | AI Core provider switcher (Groq/Gemini/OpenRouter), MongoDB data retention policy controls, profile security |

---

## 📁 Repository Structure

```
AGENTIC-AI-CYBERSECURITY/
├── .env.example                     # Environment variables configuration template
├── .gitignore                       # Production-grade gitignore
├── Dockerfile                       # Multi-stage container definition
├── requirements.txt                 # Pinned Python package dependencies
├── run_sentinel.ps1                 # One-click Windows startup PowerShell script
├── test_db.py                       # MongoDB connection & Atlas troubleshooter
├── PROJECT_CONTEXT.md               # Technical project context & architectural notes
│
├── Backend/
│   └── app/
│       ├── main.py                  # FastAPI application entrypoint & lifecycle
│       ├── agent/
│       │   ├── langchain_decision_engine.py  # LangGraph ReAct agent & tool orchestrator
│       │   ├── agent_tools.py       # 8 investigative tool implementations
│       │   ├── llm_config.py        # Multi-provider LLM factory (Groq, Gemini, OpenRouter)
│       │   ├── memory.py            # In-process Short-Term Memory sliding window
│       │   ├── long_term_memory.py  # Persistent MongoDB Long-Term Memory
│       │   ├── decision_engine.py   # Rule-based fallback decision engine
│       │   └── test_sentinel.py     # Backend test suite
│       ├── api/
│       │   ├── predict.py           # Real-time traffic inference endpoints
│       │   ├── ingest.py            # High-throughput batch telemetry ingestion
│       │   ├── metrics.py           # Real-time dashboard performance metrics
│       │   ├── evaluation.py        # Model benchmarking & provider-switching APIs
│       │   ├── auth.py              # User authentication & session handling
│       │   └── websocket.py         # Bi-directional WebSocket stream (/ws/feed)
│       ├── core/
│       │   ├── model_registry.py    # Model artifact loader & inference registry
│       │   └── policy_loader.py     # Policy manager (policy_v1.json)
│       ├── policies/
│       │   └── policy_v1.json       # Thresholds, weights, and governance rules
│       ├── schemas/
│       │   └── requests.py          # Pydantic validation schemas
│       └── services/
│           ├── prediction_service.py# End-to-end telemetry pipeline
│           └── evaluation_service.py# Statistical aggregations & diagnostics
│
├── Frontend/
│   ├── dashboard.html               # Main SOC Bento Dashboard
│   ├── logs.html                    # Real-time WebSocket threat monitor
│   ├── log_archives.html            # MongoDB historical audit logs
│   ├── network_nodes.html           # D3 Force-Directed Network Graph
│   ├── ml_models.html               # Model metrics & benchmark dashboard
│   ├── policies.html                # Interactive policy configuration editor
│   ├── settings.html                # LLM switcher & retention controls
│   ├── login.html                   # Authentication portal
│   └── signup.html                  # User registration
│
├── ML/
│   ├── evaluation/
│   │   ├── metrics/                 # JSON evaluation summaries & benchmarks
│   │   └── plots/                   # Confusion matrices, latency curves, ROC plots
│   ├── preprocessing/
│   │   └── custom_transformers.py   # Custom scikit-learn feature transformers
│   └── sentinel_ml_gpu_final.ipynb  # Model training & cross-evaluation notebook
│
└── Docs/
    ├── Metheodology.png             # Full system methodology architecture diagram
    └── ML_Documentation_Agentic_AI_IDS.docx # Comprehensive research documentation
```

---

## ⚡ Quickstart & Installation

### Prerequisites

- **Python:** 3.10 or 3.11+
- **Database:** MongoDB (Local instance via Compass/mongod or a free [MongoDB Atlas](https://www.mongodb.com/cloud/atlas) cluster)
- **API Keys (at least one):**
  - [Groq Cloud API Key](https://console.groq.com/keys) *(Recommended for near-instant latency)*
  - [Google AI Studio Gemini API Key](https://aistudio.google.com/app/apikey)
  - [OpenRouter API Key](https://openrouter.ai/keys)

### 1. Clone & Environment Setup

```bash
git clone https://github.com/Muhammad-Ameen86/Agentic-AI-Cybersecurity.git
cd Agentic-AI-Cybersecurity

# Create and activate virtual environment
python -m venv venv

# Windows:
venv\Scripts\activate

# Linux / macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Environment (.env)

Copy the provided `.env.example` to `.env` and insert your credentials:

```bash
cp .env.example .env
```

Open `.env` in your text editor:

```env
SENTINEL_LLM_PROVIDER=groq
GROQ_API_KEY=gsk_your_groq_api_key_here
GROQ_LLM_MODEL=llama-3.3-70b-versatile

GEMINI_API_KEY=AIzaSy_your_gemini_api_key_here
GEMINI_LLM_MODEL=gemini-2.0-flash

MONGO_URI=mongodb://localhost:27017
```

Validate your MongoDB connection:
```bash
python test_db.py
```

### 3. Start MongoDB

If using local MongoDB, ensure your MongoDB service is running on `27017`.  
If using MongoDB Atlas, make sure your current IP address is whitelisted in Atlas Network Access.

### 4. Launch Backend & Frontend

**Terminal 1 — FastAPI Backend:**
```bash
uvicorn Backend.app.main:app --reload --host 127.0.0.1 --port 8000
```
- API Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`

**Terminal 2 — Frontend Server:**
```bash
cd Frontend
python -m http.server 5500
```
- Command Center: `http://localhost:5500/dashboard.html`

---

### 🖱️ One-Click Windows Startup

If you are running on Windows, launch both the backend, frontend, and open the dashboard with one command:

```powershell
.\run_sentinel.ps1
```

---

### 🐳 Docker Deployment

You can build and run The Sentinel via Docker:

```bash
# Build the Docker image
docker build -t the-sentinel .

# Run the container (pass .env variables)
docker run -p 8000:8000 --env-file .env the-sentinel
```

---

## 📡 API Reference

Interactive Swagger documentation is available out of the box at `http://localhost:8000/docs`.

### Key Endpoints

| Method | Route | Description |
|:---|:---|:---|
| `POST` | `/predict/` | Ingests a single network packet/flow, runs ML inference + Agentic reasoning |
| `POST` | `/ingest/` | High-throughput batch ingestion for external network tap sensors |
| `GET` | `/predict/ip/{srcip}` | Retrieves real-time threat profile, prior history, and verdict logs for an IP |
| `GET` | `/metrics/` | Aggregated SOC operational statistics (events, threats, active blocks) |
| `GET` | `/evaluation/models/available` | Lists available ML models and active LLM configuration |
| `POST` | `/evaluation/switch-model` | Dynamically switches LLM engine (Groq, Gemini, OpenRouter) |
| `GET` | `/evaluation/retention` | Queries or updates MongoDB log retention policy (3h, 8h, 24h, 7d) |
| `WS` | `/ws/feed` | Bi-directional WebSocket stream for live threat events and telemetry |

---

## 🧪 Testing & Diagnostics

A test suite is included to validate the complete API pipeline, ML inference, and LangGraph agent responses:

```bash
# Ensure uvicorn is running on port 8000, then execute:
python Backend/app/agent/test_sentinel.py
```

To test and diagnose your MongoDB Atlas connection:
```bash
python test_db.py
```

---

## 📜 License & Acknowledgments

This project is licensed under the [MIT License](LICENSE).

- **Datasets:** Canadian Institute for Cybersecurity (CIC-IDS-2017) & Cyber Range Lab of UNSW Canberra (UNSW-NB15).
- **Frameworks:** [FastAPI](https://fastapi.tiangolo.com/), [LangChain / LangGraph](https://www.langchain.com/), [Scikit-learn](https://scikit-learn.org/), [XGBoost](https://xgboost.readthedocs.io/).
- **Developed by:** [Muhammad Ameen](https://github.com/Muhammad-Ameen86)