# 🛡️ THE SENTINEL: Autonomous SOC Command Center
### *Agentic AI Network Intrusion Detection & Automated Threat Response*

<p align="center">
  <img src="Docs/Metheodology.png" alt="The Sentinel Methodology Architecture" width="850" />
</p>

<p align="center">
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/Backend-FastAPI-009688.svg?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" /></a>
  <a href="https://www.langchain.com/"><img src="https://img.shields.io/badge/AI_Agent-LangGraph_%26_LangChain-1C3C3C.svg?style=for-the-badge&logo=langchain&logoColor=white" alt="LangChain & LangGraph" /></a>
  <a href="https://scikit-learn.org/"><img src="https://img.shields.io/badge/ML-Scikit--Learn_%26_XGBoost-F7931E.svg?style=for-the-badge&logo=scikit-learn&logoColor=white" alt="Scikit-Learn & XGBoost" /></a>
  <a href="https://www.mongodb.com/"><img src="https://img.shields.io/badge/Database-MongoDB-47A248.svg?style=for-the-badge&logo=mongodb&logoColor=white" alt="MongoDB" /></a>
  <a href="#"><img src="https://img.shields.io/badge/LLM-Gemini_%7C_Groq_%7C_OpenRouter-8A2BE2.svg?style=for-the-badge" alt="LLMs" /></a>
  <a href="#"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="License" /></a>
</p>

---

## 📌 Executive Summary

**The Sentinel** is an agent-driven Security Operations Center (SOC) prototype for network intrusion detection and automated threat response.

Traditional Intrusion Detection Systems (IDS) overwhelm analysts with isolated alerts and high false-positive rates. **The Sentinel** combines **multi-model Machine Learning classifiers** (Random Forest, XGBoost, Logistic Regression, trained on **CIC-IDS-2017** and **UNSW-NB15**) with a **LangGraph tool-calling agent**.

For each flow predicted as an attack, the agent retrieves the source IP's history from short-term memory, maps the attack probability to a severity level, and executes one proportionate action (`ALLOW`, `MONITOR`, `ALERT`, `BLOCK`). If the LLM is unavailable or returns no action, a deterministic, policy-governed fallback (`policy_v1.json`, policy version 2.0) makes the decision. Every decision is logged with its reasoning for auditability.

> **Note:** response actions are currently simulated (they update state and are logged; there is no live firewall or SIEM integration).

---

## 📑 Table of Contents

- [Key Highlights](#-key-highlights)
- [System Architecture](#-system-architecture)
- [Agentic AI Decision Engine](#-agentic-ai-decision-engine)
- [Machine Learning & Benchmarks](#-machine-learning--benchmarks)
- [Command Center Frontend](#-command-center-frontend)
- [Repository Structure](#-repository-structure)
- [Quickstart & Installation](#-quickstart--installation)
- [API Reference](#-api-reference)
- [Testing & Diagnostics](#-testing--diagnostics)
- [Limitations](#-limitations)
- [License & Acknowledgments](#-license--acknowledgments)

---

## 🚀 Key Highlights

- **🧠 Two-Stage Pipeline:** ML classification followed by LangGraph agent reasoning. Flows predicted as Normal take a fast path that skips the LLM.
- **⚡ Hot-Swappable LLM Provider:** Switch between **Google Gemini** (default `gemini-3.1-flash-lite`), **Groq** (`llama-3.3-70b-versatile`), and **OpenRouter** (other models, including Claude) at runtime without restarting the backend.
- **🛠️ 8-Tool Agent:** 3 investigation tools (`get_ip_history`, `assess_threat`, `check_escalation`) and 5 action tools (`allow_traffic`, `monitor_ip`, `rate_limit_ip`, `alert_soc`, `block_ip`).
- **🌐 SOC Interface:** Real-time WebSocket threat stream, D3 network node graph, ML model analytics, and audit log archives.
- **🛡️ Policy Governance:** Configurable risk thresholds and weights (`policy_v1.json`), operator false-positive feedback, force-isolate, and configurable log retention.
- **💾 Dual-Tier Memory:** In-process short-term memory per source IP, plus durable MongoDB logs.

---

## 🏛️ System Architecture

```
                  ┌─────────────────────────────────────────────────────────┐
                  │                 RAW NETWORK TELEMETRY                   │
                  │      Flow records posted to /predict/ and /ingest/      │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 1: PREPROCESSING & INFERENCE             │
                  │   - Serialized pipeline: IP hashing, median imputation, │
                  │     StandardScaler, One-Hot Encoding                    │
                  │   - Random Forest, XGBoost & Logistic Regression        │
                  │   - Normal predictions take a fast path (no LLM call)   │
                  └────────────────────────────┬────────────────────────────┘
                                               │ (flows predicted as Attack)
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 2: AGENT (LANGGRAPH)                     │
                  │   Tool-calling loop, max 3 steps (Gemini/Groq/OpenRouter)│
                  │   ┌─────────────────────────────────────────────────┐   │
                  │   │ Investigation tools:                            │   │
                  │   │ • get_ip_history  • assess_threat               │   │
                  │   │ • check_escalation                              │   │
                  │   │ Action tools (one per decision):                │   │
                  │   │ • allow_traffic • monitor_ip • rate_limit_ip    │   │
                  │   │ • alert_soc     • block_ip                      │   │
                  │   └─────────────────────────────────────────────────┘   │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                                               ▼
                  ┌─────────────────────────────────────────────────────────┐
                  │          STAGE 3: DECISION, MEMORY & GOVERNANCE         │
                  │   - Deterministic fallback: policy_v1.json thresholds   │
                  │   - Actions: [ALLOW | MONITOR | ALERT | BLOCK]          │
                  │   - Short-term memory & MongoDB decision log            │
                  └────────────────────────────┬────────────────────────────┘
                                               │
                        ┌──────────────────────┴──────────────────────┐
                        ▼                                             ▼
       ┌────────────────────────────────┐            ┌────────────────────────────────┐
       │     REAL-TIME WEBSOCKET FEED   │            │       SOC DASHBOARD            │
       │   Broadcasts threat events &   │            │   - Live Threat Feed           │
       │   agent reasoning traces       │            │   - Network Node Graph         │
       │                                │            │   - ML Model Analytics         │
       └────────────────────────────────┘            └────────────────────────────────┘
```

---

## 🤖 Agentic AI Decision Engine

For flows classified as attacks, The Sentinel runs a **LangGraph** tool-calling agent (temperature 0, 10 s timeout, no retries, at most 3 reasoning steps). The prompted protocol is: `get_ip_history` → `assess_threat` → execute **one** action tool.

### Tools

| Tool | Type | Purpose |
|:---|:---|:---|
| `get_ip_history` | Investigation | Per-source history: requests, attacks, blocks, alerts, attack types, mean attack probability, false-positive feedback, escalation flag |
| `assess_threat` | Investigation | Maps the attack probability (and attack type) to a threat severity level |
| `check_escalation` | Investigation | Request-rate and escalation check for the source (bound to the agent; not part of the prompted protocol) |
| `allow_traffic` | Action → `ALLOW` | Allow the flow |
| `monitor_ip` | Action → `MONITOR` | Keep watching the source |
| `rate_limit_ip` | Action → `MONITOR` | Rate-limit the source (logged as `MONITOR`) |
| `alert_soc` | Action → `ALERT` | Raise an alert to the SOC |
| `block_ip` | Action → `BLOCK` | Block the source (simulated) |

### Decision rules

**LLM path** (rules given in the system prompt, `p` = attack probability): `p > 0.85` with at least two prior blocks → `block_ip`; `p > 0.85` → `alert_soc`; `0.65 ≤ p ≤ 0.85` → `rate_limit_ip`; `p < 0.65` → `monitor_ip`; more than 50 requests in 5 minutes → `block_ip`.

**Deterministic fallback** (used when the agent cannot run, or the LLM returns no action): risk score `R = 0.60·p + 0.25·min(prior attacks, 10) + 0.15·min(prior blocks, 10)`; `BLOCK` if `R ≥ 0.8` or prior blocks ≥ 3, `ALERT` if `R ≥ 0.6`, `MONITOR` if `R ≥ 0.4`, otherwise `ALLOW`. If the LLM finishes without calling an action tool, the action is chosen from `p` alone (`≥ 0.8` BLOCK, `≥ 0.6` ALERT, otherwise MONITOR).

### Hot-Swappable LLM Provider

```http
POST /evaluation/switch-model
Content-Type: application/json

{
  "provider": "groq",
  "model": "llama-3.3-70b-versatile"
}
```

| Provider | Default model |
|:---|:---|
| `google` (default) | `gemini-3.1-flash-lite` |
| `groq` | `llama-3.3-70b-versatile` |
| `openrouter` | `google/gemma-4-26b-a4b-it:free` (other models, including Claude, can be selected) |

---

## 📊 Machine Learning & Benchmarks

Datasets:
1. **CIC-IDS-2017** (Canadian Institute for Cybersecurity): 2,159,004 flow records (8 CSV files).
2. **UNSW-NB15** (UNSW Canberra): 2,059,415 flow records (4 CSV files).

Each dataset was split 80/20 (stratified, `random_state=42`) and the models were trained and evaluated **independently** on each dataset. Test sets: 411,883 samples (UNSW-NB15) and 431,800 samples (CIC-IDS-2017).

### Performance Comparison

| Dataset | Model | Accuracy | Precision | Recall | F1-Score |
|:---|:---|:---:|:---:|:---:|:---:|
| **UNSW-NB15** | **Random Forest** | **99.49%** | **94.76%** | **94.73%** | **94.74%** |
| UNSW-NB15 | XGBoost | 99.42% | 94.57% | 93.29% | 93.93% |
| UNSW-NB15 | Logistic Regression | 98.81% | 84.36% | 92.63% | 88.30% |
| **CIC-IDS-2017** | **XGBoost** | **99.92%** | **99.76%** | **99.74%** | **99.75%** |
| CIC-IDS-2017 | Random Forest | 99.88% | 99.71% | 99.53% | 99.62% |
| CIC-IDS-2017 | Logistic Regression | 97.21% | 96.53% | 85.06% | 90.43% |

### Inference Latency (single-sample classifier call, 1,000 UNSW-NB15 samples)

| Model | Mean | P95 | P99 |
|:---|:---:|:---:|:---:|
| Logistic Regression | 0.11 ms | 1.00 ms | 1.16 ms |
| XGBoost | 1.41 ms | 2.49 ms | 3.01 ms |
| Random Forest | 93.60 ms | 117.49 ms | 134.76 ms |

These figures cover the classifier call only. They exclude preprocessing, the agent (including LLM calls), database logging, and network overhead. End-to-end latency of the LLM path has not been benchmarked.

### Visual Evaluation Plots

<p align="center">
  <img src="ML/evaluation/plots/CIC-IDS-2017/model_comparison.png" alt="CIC-IDS-2017 Model Comparison" width="48%" />
  <img src="ML/evaluation/plots/UNSW-NB15/model_comparison.png" alt="UNSW-NB15 Model Comparison" width="48%" />
</p>
<p align="center">
  <img src="ML/evaluation/plots/CIC-IDS-2017/xgboost_confusion_matrix.png" alt="XGBoost Confusion Matrix" width="48%" />
  <img src="ML/evaluation/plots/CrossDataset/cross_dataset_comparison.png" alt="Cross-Dataset Comparison" width="48%" />
</p>

### Cross-Dataset Comparison
The cross-dataset plot and `cross_dataset_evaluation.json` place the independent results of the two datasets side by side. Models trained on one dataset were **not** tested on the other, so no cross-dataset generalization is claimed.

---

## 🖥️ Command Center Frontend

| Screen | File | Highlights |
|:---|:---|:---|
| **SOC Dashboard** | `Frontend/dashboard.html` | Real-time threat feed, KPI cards, traffic simulator, charts |
| **Live Threat Logs** | `Frontend/logs.html` | Real-time WebSocket event log with filterable decision badges |
| **Historical Archives** | `Frontend/log_archives.html` | MongoDB-backed log browser with search, date range, pagination, and JSON export |
| **Network Node Graph** | `Frontend/network_nodes.html` | Force-directed map of malicious and benign IPs |
| **ML Model Analytics** | `Frontend/ml_models.html` | Confusion matrices, feature importances, and cross-dataset metric cards |
| **Policy Governance** | `Frontend/policies.html` | Policy configuration editor (`policy_v1.json`) |
| **System Settings** | `Frontend/settings.html` | LLM provider switcher, data retention controls |

---

## 📁 Repository Structure

```
AGENTIC-AI-CYBERSECURITY/
├── .env.example
├── Dockerfile
├── requirements.txt
├── run_sentinel.ps1
├── test_db.py
├── PROJECT_CONTEXT.md
│
├── Backend/app/
│   ├── main.py                      # FastAPI entrypoint
│   ├── agent/
│   │   ├── langchain_decision_engine.py  # LangGraph agent, fallback logic
│   │   ├── agent_tools.py           # 8 agent tools (3 investigation, 5 action)
│   │   ├── llm_config.py            # Multi-provider LLM factory
│   │   ├── memory.py                # In-process short-term memory
│   │   ├── long_term_memory.py      # MongoDB long-term memory
│   │   ├── decision_engine.py       # Threshold-based decision engine
│   │   └── test_sentinel.py         # Backend test script
│   ├── api/                         # predict, ingest, metrics, evaluation, auth, dashboard_api, websocket
│   ├── core/                        # model_registry.py, policy_loader.py
│   ├── policies/policy_v1.json      # Thresholds, weights, governance rules (policy version 2.0)
│   ├── schemas/requests.py
│   └── services/                    # prediction_service.py, evaluation_service.py
│
├── Frontend/                        # HTML dashboards (see table above)
├── ML/
│   ├── evaluation/{metrics,plots}/  # JSON summaries and plots
│   ├── preprocessing/custom_transformers.py
│   └── sentinel_ml_gpu_final.ipynb  # Training and evaluation notebook
└── Docs/                            # Methodology diagram, ML documentation
```

---

## ⚡ Quickstart & Installation

### Prerequisites

- **Python:** 3.10 or 3.11+
- **Database:** MongoDB (local instance or a free [MongoDB Atlas](https://www.mongodb.com/cloud/atlas) cluster)
- **API key (at least one):** [Gemini](https://aistudio.google.com/app/apikey), [Groq](https://console.groq.com/keys), or [OpenRouter](https://openrouter.ai/keys)

### 1. Clone & Environment Setup

```bash
git clone https://github.com/Muhammad-Ameen86/Agentic-AI-Cybersecurity.git
cd Agentic-AI-Cybersecurity
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
```

### 2. Configure Environment (.env)

```bash
cp .env.example .env
```

```env
SENTINEL_LLM_PROVIDER=google
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_LLM_MODEL=gemini-3.1-flash-lite

GROQ_API_KEY=your_groq_api_key_here
GROQ_LLM_MODEL=llama-3.3-70b-versatile

MONGO_URI=mongodb://localhost:27017
```

Validate your MongoDB connection:
```bash
python test_db.py
```

### 3. Start MongoDB
Ensure MongoDB is running on `27017`, or whitelist your IP in MongoDB Atlas.

### 4. Launch Backend & Frontend

```bash
# Terminal 1 - backend
uvicorn Backend.app.main:app --reload --host 127.0.0.1 --port 8000
# Terminal 2 - frontend
cd Frontend
python -m http.server 5500
```
- API docs: `http://localhost:8000/docs`
- Health check: `http://localhost:8000/health`
- Command Center: `http://localhost:5500/dashboard.html`

### One-Click Windows Startup
```powershell
.\run_sentinel.ps1
```

### Docker Deployment
```bash
docker build -t the-sentinel .
docker run -p 8000:8000 --env-file .env the-sentinel
```

---

## 📡 API Reference

Interactive Swagger documentation: `http://localhost:8000/docs`.

| Method | Route | Description |
|:---|:---|:---|
| `POST` | `/predict/` | Scores a single flow and runs the agentic decision layer |
| `POST` | `/ingest/` | Ingests raw flow records for agentic monitoring |
| `GET` | `/predict/ip/{srcip}` | Threat profile and history for an IP |
| `GET` | `/metrics/` | Aggregated operational statistics |
| `GET` | `/evaluation/models/available` | Available ML models and active LLM configuration |
| `POST` | `/evaluation/switch-model` | Switch LLM provider/model at runtime |
| `POST` | `/evaluation/feedback/false-positive/{srcip}` | Record operator false-positive feedback |
| `POST` | `/evaluation/feedback/isolate/{srcip}` | Force-isolate a source |
| `WS` | `/ws/feed` | WebSocket stream of live threat events |

---

## 🧪 Testing & Diagnostics

```bash
# With uvicorn running on port 8000:
python Backend/app/agent/test_sentinel.py
python test_db.py
```

---

## ⚠️ Limitations

- Response actions are simulated; there is no firewall, SDN, or SIEM integration.
- Reported latencies cover the classifier call only; end-to-end latency of the LLM path has not been benchmarked.
- Decision thresholds are configured values and have not been calibrated against labeled outcomes; the LLM-path prompt cut-offs (0.85 / 0.65) differ from the fallback policy cut-offs (0.8 / 0.6 / 0.4).
- The decision layer has been demonstrated functionally but not evaluated quantitatively.
- Each dataset was evaluated with a single stratified split and without cross-dataset testing.
- Source IP, predicted label, attack probability, and attack category are sent to the external LLM provider.

---

## 📜 License & Acknowledgments

This project is licensed under the [MIT License](LICENSE).

- **Datasets:** Canadian Institute for Cybersecurity (CIC-IDS-2017) & UNSW Canberra Cyber Range Lab (UNSW-NB15).
- **Frameworks:** [FastAPI](https://fastapi.tiangolo.com/), [LangChain / LangGraph](https://www.langchain.com/), [Scikit-learn](https://scikit-learn.org/), [XGBoost](https://xgboost.readthedocs.io/).
- **Developed by:** [Muhammad Ameen](https://github.com/Muhammad-Ameen86)
