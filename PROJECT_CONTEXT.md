# THE SENTINEL — Complete Project Context Document
> Use this file to brief an AI assistant on the full project so work can resume immediately.
> Last updated: June 2026. All issues resolved. Project is clean and working.

---

## What This Project Is

**The Sentinel** is an Autonomous SOC (Security Operations Center) Command Center built as a Final Year Project (FYP). It is NOT a production/industry system — it is a research and demonstration project.

It does three things:
1. Takes raw network traffic features as input
2. Runs them through trained ML models to detect if traffic is an attack or normal
3. Passes the result to an AI agent (LangGraph) that decides what action to take (ALLOW / MONITOR / ALERT / BLOCK)

Everything is displayed on a live web dashboard.

---

## Project Location

```
d:\AGENTIC-AI-CYBERSECURITY\
```

---

## How to Run the Project

**Step 1 — Start the backend:**
```bash
cd d:\AGENTIC-AI-CYBERSECURITY
uvicorn Backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

**Step 2 — Start the frontend (separate terminal):**
```bash
cd d:\AGENTIC-AI-CYBERSECURITY\Frontend
python -m http.server 5500
```

**Step 3 — Open browser:**
- Dashboard: http://localhost:5500/dashboard.html
- API docs: http://localhost:8000/docs

**One-click Windows startup:**
```powershell
.\run_sentinel.ps1
```

**MongoDB must be running locally** on port 27017 (MongoDB Compass or mongod service).

---

## Full Directory Structure

```
d:\AGENTIC-AI-CYBERSECURITY\
│
├── Backend/
│   └── app/
│       ├── main.py                    # FastAPI app entry point, startup sequence
│       ├── agent/
│       │   ├── llm_config.py          # LLM provider factory (Groq / Gemini / OpenRouter)
│       │   ├── langchain_decision_engine.py  # LangGraph ReAct agent (PRIMARY decision engine)
│       │   ├── agent_tools.py         # 8 LangChain @tool definitions
│       │   ├── memory.py              # ShortTermMemory (in-process, per-IP tracking)
│       │   ├── long_term_memory.py    # LongTermMemory (MongoDB persistence)
│       │   ├── decision_engine.py     # Rule-based fallback engine (kept as backup)
│       │   └── test_sentinel.py       # 9-section integration test suite
│       ├── api/
│       │   ├── predict.py             # POST /predict/, GET /predict/ip/{srcip}
│       │   ├── ingest.py              # POST /ingest/ (high-volume sensor endpoint)
│       │   ├── metrics.py             # GET /metrics/, /metrics/latency, /metrics/accuracy
│       │   ├── evaluation.py          # GET/POST/DELETE /evaluation/* endpoints
│       │   ├── websocket.py           # WebSocket /ws/feed (real-time threat events)
│       │   └── auth.py                # POST /auth/register, /auth/login
│       ├── core/
│       │   ├── model_registry.py      # Loads inference_registry.pkl at startup, serves models
│       │   └── policy_loader.py       # Loads policy_v1.json (thresholds + governance rules)
│       ├── services/
│       │   ├── prediction_service.py  # Main pipeline: preprocess → infer → agent → memory → WS
│       │   └── evaluation_service.py  # Aggregates MongoDB stats for dashboard
│       ├── schemas/
│       │   └── requests.py            # PredictRequest, PredictResponse Pydantic models
│       └── policies/
│           └── policy_v1.json         # Decision thresholds and governance rules
│
├── Frontend/
│   ├── dashboard.html                 # Main SOC command center (stats, live feed, charts)
│   ├── logs.html                      # Real-time threat log via WebSocket
│   ├── log_archives.html              # Historical logs from MongoDB with filters
│   ├── network_nodes.html             # Force-directed IP threat visualization graph
│   ├── ml_models.html                 # Model metrics, confusion matrices, feature importance
│   ├── policies.html                  # Threshold/weight/governance policy editor
│   ├── settings.html                  # AI Core switcher, data retention, profile
│   ├── login.html                     # Login form → POST /auth/login
│   └── signup.html                    # Registration form → POST /auth/register
│
├── ML/
│   ├── sentinel_ml_gpu_final.ipynb    # 15-cell training notebook (run once to generate models)
│   ├── preprocessing/
│   │   ├── custom_transformers.py     # IPHasher + FullPipeline sklearn-compatible classes
│   │   ├── UNSW-NB15/
│   │   │   ├── preprocessing_pipeline.pkl   # Fitted pipeline for UNSW dataset
│   │   │   └── feature_columns.joblib       # UNSW feature column names
│   │   └── CIC-IDS-2017/
│   │       ├── preprocessing_pipeline.pkl   # Fitted pipeline for CIC dataset
│   │       └── feature_columns.joblib       # CIC feature column names
│   ├── models/
│   │   ├── UNSW-NB15/
│   │   │   ├── random_forest.pkl            # 99.49% accuracy
│   │   │   ├── xgboost.pkl                  # 99.42% accuracy
│   │   │   └── logistic_regression.pkl      # 98.81% accuracy
│   │   └── CIC-IDS-2017/
│   │       ├── random_forest.pkl            # 99.88% accuracy
│   │       ├── xgboost.pkl                  # 99.92% accuracy
│   │       └── logistic_regression.pkl      # 97.21% accuracy
│   ├── inference_models/
│   │   └── inference_registry.pkl     # All 6 model+pipeline combos bundled — loaded by backend
│   └── evaluation/
│       ├── metrics/                   # JSON files: per-dataset, cross-dataset, latency, master
│       └── plots/                     # PNG files: confusion matrices, feature importance, comparison
│
├── Data/
│   ├── raw/UNSW-NB15/                 # 4 CSV files, 2,059,415 network flow records
│   ├── raw/CIC-IDS-2017/              # 8 CSV files, 2,159,004 network flow records (Latin-1 encoded)
│   └── clean/                         # Preprocessed CSVs output by notebook
│
├── .env                               # API keys + MongoDB URI (DO NOT commit to public repo)
├── requirements.txt                   # All Python dependencies
├── Dockerfile                         # Containerizes uvicorn backend
└── run_sentinel.ps1                   # Windows: one-click startup script
```

---

## Complete Tech Stack

### Machine Learning
| Tool | Version | Purpose |
|---|---|---|
| scikit-learn | 1.7.2 | Random Forest, Logistic Regression, StandardScaler, OneHotEncoder, pipelines |
| XGBoost | latest | XGBoost classifier (GPU-accelerated during training) |
| pandas | >=2.2.0 | Data loading, cleaning, feature engineering |
| numpy | >=1.26.0 | Array operations |
| joblib | >=1.3.2 | Model serialization/deserialization (.pkl files) |

### Backend / API
| Tool | Version | Purpose |
|---|---|---|
| FastAPI | >=0.110.0 | REST API + WebSocket server |
| uvicorn | >=0.27.0 | ASGI server |
| pydantic | >=2.6.0 | Request/response schema validation |
| python-dotenv | >=1.0.1 | Load .env file |

### Agent / LLM
| Tool | Version | Purpose |
|---|---|---|
| langchain | >=0.3.0 | Core orchestration |
| langchain-core | >=0.3.0 | @tool decorator, message types |
| langgraph | >=0.3.0 | StateGraph ReAct agent |
| langchain-openai | >=0.3.0 | OpenRouter access (Claude 3.7) |
| langchain-google-genai | >=2.0.0 | Gemini 2.0 Flash |
| langchain-groq | >=0.2.0 | Llama 4 Scout via Groq |

### Database
| Tool | Version | Purpose |
|---|---|---|
| MongoDB | local:27017 | Persistent decision log + user accounts |
| pymongo | >=4.6.0 | Synchronous MongoDB driver |
| motor | >=3.3.0 | Async driver (installed, pymongo used in practice) |

### Frontend
| Tool | Purpose |
|---|---|
| HTML5 + Vanilla JS (ES6) | All 10 pages, no framework |
| Tailwind CSS (CDN) | Styling |
| ApexCharts (CDN) | Charts (pie, bar, line, heatmap) |
| Native WebSocket API | Real-time threat feed |
| Native fetch() | All REST API calls |

---

## Environment Variables (.env)

```env
# Active LLM provider — options: openrouter, google, groq
SENTINEL_LLM_PROVIDER=openrouter

# Groq (Llama 4 Scout — fastest)
GROQ_API_KEY=<your_key>
GROQ_LLM_MODEL=meta-llama/llama-4-scout-17b-16e-instruct

# Google Gemini 2.0 Flash
GEMINI_API_KEY=<your_key>
GEMINI_LLM_MODEL=gemini-2.0-flash

# OpenRouter → Claude 3.7 Sonnet (default, most capable)
OPENROUTER_API_KEY=<your_key>
OPENROUTER_LLM_MODEL=anthropic/claude-3.7-sonnet

# MongoDB (local)
MONGO_URI=mongodb://localhost:27017
```

**Three providers are active:** OpenRouter (Claude 3.7), Google (Gemini 2.0 Flash), Groq (Llama 4).
**No Azure OpenAI.** The direct Anthropic provider was removed — Claude is accessed through OpenRouter.

---

## How a Request Flows Through the System

```
POST /predict/  ← raw network packet features + dataset name
      │
      ▼
prediction_service.predict_flow()
      │
      ├─ 1. ISOLATED CHECK — if IP was previously force-isolated, return immediately
      │
      ├─ 2. PREPROCESS — ModelRegistry fetches pipeline for dataset (UNSW or CIC)
      │       FullPipeline.transform():
      │         a) IPHasher: convert srcip/dstip strings → MD5 integer
      │         b) factorize high-cardinality ports/protocol columns
      │         c) StandardScaler + OneHotEncoder via ColumnTransformer
      │
      ├─ 3. INFER — all 3 models run on preprocessed features
      │       random_forest → (prediction, probability)
      │       xgboost       → (prediction, probability)
      │       logistic_regression → (prediction, probability)
      │
      ├─ 4. SELECT MODEL — round-robin: RF → XGB → LR → repeat
      │       Every 3rd request: pick highest accuracy-weighted model
      │
      ├─ 5. LANGGRAPH AGENT decides action
      │       System prompt + HumanMessage → StateGraph
      │       Agent calls tools in order:
      │         1. get_ip_history(srcip)    → check past behavior
      │         2. assess_threat(...)       → map confidence to severity
      │         3. check_escalation(srcip)  → burst/escalation detection
      │         4. ONE of: block_ip / alert_soc / rate_limit_ip / monitor_ip / allow_traffic
      │       Result: BLOCK / ALERT / MONITOR / ALLOW
      │       Fallback: rule-based engine in decision_engine.py if LangGraph fails
      │
      ├─ 6. MEMORY UPDATE
      │       ShortTermMemory.update() — in-process dict (fast, session-only)
      │       LongTermMemory.log_decision() — MongoDB insert (persistent, survives restart)
      │
      ├─ 7. WEBSOCKET BROADCAST → all connected dashboard clients receive threat_event JSON
      │
      └─ 8. RETURN PredictResponse
              { srcip, dataset, selected_model, prediction, confidence,
                decision, reason, latency_ms, agent_reasoning }
```

---

## ML Models — Training Summary

### Datasets
| Dataset | Records | Attack Rate | Features | Encoding |
|---|---|---|---|---|
| UNSW-NB15 | 2,059,415 | 0.28% (very imbalanced) | 47 raw → 82 processed | Standard |
| CIC-IDS-2017 | 2,159,004 | 15.48% (balanced) | 78 raw → 78 processed | Latin-1 (Windows) |

**Note on UNSW-NB15 imbalance:** Only 5,776 of 2M records are attacks. Accuracy is high but F1 score (94.7%) is the more meaningful metric. This is a known limitation of the dataset, not a bug.

### Model Performance
| Model | UNSW Accuracy | UNSW F1 | CIC Accuracy | CIC F1 |
|---|---|---|---|---|
| Random Forest | 99.49% | 94.74% | 99.88% | 99.62% |
| XGBoost | 99.42% | 93.93% | 99.92% | 99.75% |
| Logistic Regression | 98.81% | 88.30% | 97.21% | 90.43% |

### Inference Latency (per single sample)
| Model | Mean | P95 | P99 |
|---|---|---|---|
| Random Forest | ~93ms | ~117ms | ~135ms |
| XGBoost | ~1.4ms | ~2.5ms | ~3ms |
| Logistic Regression | ~0.1ms | ~1ms | ~1.2ms |

### Preprocessing Pipeline (UNSW-NB15)
1. `IPHasher` — converts `srcip`, `dstip` IPv4 strings to integer via MD5 mod 10^8
2. `factorize()` — encodes high-cardinality columns: `sport`, `dsport`, `proto`
3. `ColumnTransformer`:
   - `StandardScaler` on 44 numeric columns
   - `OneHotEncoder` on 3 low-cardinality columns: `state`, `service`, `ct_ftp_cmd`

### Preprocessing Pipeline (CIC-IDS-2017)
1. All 78 features are numeric (no IPs in final dataset)
2. `StandardScaler` + `SimpleImputer(median)`
3. Fitted on 200K sample (full 2M causes memory pressure during fit)

### Training Environment
- GPU: NVIDIA GTX 1060 (CUDA used for XGBoost via `tree_method=gpu_hist`)
- Train/test split: 80/20, stratified, `random_state=42`

### ML Artifacts (all pre-trained, ready to use)
- `ML/inference_models/inference_registry.pkl` — loaded at backend startup, contains all 6 model+pipeline combos
- `ML/preprocessing/UNSW-NB15/preprocessing_pipeline.pkl`
- `ML/preprocessing/CIC-IDS-2017/preprocessing_pipeline.pkl`
- `ML/models/UNSW-NB15/*.pkl` and `ML/models/CIC-IDS-2017/*.pkl`
- `ML/evaluation/metrics/*.json` — all benchmark results

---

## Decision Policy (policy_v1.json)

```json
{
  "thresholds": {
    "allow":   0.0,
    "monitor": 0.4,
    "alert":   0.6,
    "block":   0.8
  },
  "risk_weights": {
    "confidence":       0.6,
    "attack_frequency": 0.25,
    "block_history":    0.15
  },
  "governance_rules": {
    "repeat_attack_limit":      2,
    "max_blocks_before_strict": 3,
    "burst_threshold":          100
  }
}
```

**Risk score formula:** `risk = confidence × 0.6 + (attacks/10) × 0.25 + (blocks/5) × 0.15`

**Governance overrides:**
- IP with 2+ prior attacks AND new attack detected → force BLOCK
- IP blocked 3+ times → force BLOCK (strict mode)
- IP sends 100+ requests in 5 min AND attack detected → force BLOCK (DDoS pattern)

---

## LangGraph Agent — How It Works

**Graph structure:**
```
START → agent_node → _should_continue → tools_node → agent_node (loop, max 8 steps)
                                      → END
```

**System prompt tells the agent to always:**
1. Call `get_ip_history` first
2. Call `assess_threat` second
3. Call `check_escalation` if any attacks seen
4. Execute exactly ONE response action

**8 Tools available:**
| Tool | Type | What it does |
|---|---|---|
| `get_ip_history` | Analysis | Reads ShortTermMemory + MongoDB history for the IP |
| `assess_threat` | Analysis | Maps confidence score to severity: CRITICAL/HIGH/MEDIUM/LOW/MINIMAL/NONE |
| `check_escalation` | Analysis | Checks if IP is escalating (3+ threats in last 5 actions) or burst (100+ req/5min) |
| `block_ip` | Action | Simulated block — logs decision as BLOCK |
| `alert_soc` | Action | Simulated alert — logs decision as ALERT |
| `rate_limit_ip` | Action | Simulated rate limit — logs decision as MONITOR |
| `monitor_ip` | Action | Simulated watchlist — logs decision as MONITOR |
| `allow_traffic` | Action | Logs decision as ALLOW |

**Important:** All action tools are simulated (no real firewall/SIEM integration). This is intentional for FYP demo scope. The detection and reasoning are real; the enforcement layer is mocked.

**Fallback:** If LangGraph agent fails for any reason (API key issue, network error, etc.), `decision_engine.py` provides a pure rule-based fallback using the risk formula above. This is kept intentionally as a safety net.

---

## Memory System

### Short-Term Memory (in-process)
- File: `Backend/app/agent/memory.py`
- Python dict keyed by IP address
- Tracks per-IP: requests, attacks, blocks, alerts, action history (last 20), confidence history (last 20), first/last seen
- Lost on server restart — session only
- Used for: burst detection, escalation detection, agent tool responses

### Long-Term Memory (MongoDB)
- File: `Backend/app/agent/long_term_memory.py`
- Database: `The_Sentinel`, Collection: `decisions`
- Every prediction is persisted here
- Survives server restarts
- Used for: log archives page, network nodes page, evaluation summary, IP isolation
- Indexes: `srcip` (ASC), `timestamp` (DESC), `decision` (ASC)

**Schema per record:**
```json
{
  "srcip": "192.168.1.44",
  "model": "random_forest",
  "prediction": "Attack",
  "confidence": 0.984,
  "decision": "BLOCK",
  "reason": "Escalating attack pattern...",
  "raw_data": { ...original packet features... },
  "timestamp": "2026-06-20T..."
}
```

---

## API Endpoints Reference

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Health check |
| GET | `/health` | MongoDB status + agent readiness |
| GET | `/agent/info` | Active LLM provider + tools list |
| POST | `/predict/` | Main prediction endpoint |
| GET | `/predict/ip/{srcip}` | Per-IP behavioral summary |
| POST | `/ingest/` | High-volume sensor ingestion |
| GET | `/metrics/` | All model metrics (UNSW + CIC) |
| GET | `/metrics/latency` | Per-model latency stats |
| GET | `/metrics/accuracy` | Per-model accuracy |
| GET | `/evaluation/summary` | Aggregate stats from MongoDB |
| GET | `/evaluation/memory/active` | Active IP summaries (for network nodes) |
| GET | `/evaluation/decisions` | Recent decision records |
| DELETE | `/evaluation/decisions/purge` | Clear all records |
| DELETE | `/evaluation/decisions/purge-by-age` | Clear records older than N hours |
| POST | `/evaluation/switch-model` | Hot-swap LLM provider at runtime |
| GET | `/evaluation/models/available` | List configured LLM providers |
| POST | `/evaluation/feedback/false-positive/{srcip}` | Mark IP as safe |
| POST | `/evaluation/feedback/isolate/{srcip}` | Force-isolate IP |
| POST | `/auth/register` | Create user account |
| POST | `/auth/login` | Authenticate user |
| POST | `/auth/change-password` | Change password |
| POST | `/auth/update-profile` | Update username |
| GET | `/auth/users` | List all users (admin) |
| WS | `/ws/feed` | Real-time threat event stream |

---

## Frontend Pages

| Page | URL | Purpose |
|---|---|---|
| Dashboard | /dashboard.html | Main SOC view: stats bento grid, live feed, decision/model charts |
| Logs | /logs.html | Real-time scrolling threat log (WebSocket) |
| Log Archives | /log_archives.html | Paginated historical log with filters |
| Network Nodes | /network_nodes.html | Force-directed graph of IP threats |
| ML Models | /ml_models.html | Accuracy, confusion matrices, feature importance, latency |
| Policies | /policies.html | Edit thresholds, weights, governance rules |
| Settings | /settings.html | AI Core switcher, data retention, profile management |
| Login | /login.html | Authentication |
| Sign Up | /signup.html | Registration |

**Frontend tech:** Pure HTML5 + Vanilla JS + Tailwind CSS (CDN) + ApexCharts (CDN). No React, no build step. Open the file and it works.

---

## Known Design Decisions (FYP Context)

1. **Passwords use SHA-256** — no bcrypt/salt. Intentional for FYP simplicity. Not for production.
2. **Session tokens not validated server-side** — login page exists but backend routes don't check tokens. Intentional for FYP demo.
3. **Action tools are simulated** — no real firewall/SIEM calls. Detection and reasoning are real; enforcement is mocked.
4. **UNSW-NB15 is class-imbalanced** — 0.28% attack rate. Known dataset limitation, not a bug. F1 score is the meaningful metric.
5. **Combined dataset has zero shared features** — UNSW (47 features) and CIC (78 features) have completely different schemas. They are trained and evaluated separately. The combined CSV is metadata-only.
6. **`decision_engine.py` kept as backup** — old rule-based engine, not the primary path (LangGraph is), but kept intentionally as a fallback if the LLM agent fails.

---

## Issues Fixed (June 2026)

| Issue | Fix Applied |
|---|---|
| Gemini model `gemini-3-pro-preview` (non-existent) | Changed to `gemini-2.0-flash` in `.env` and `llm_config.py` |
| Anthropic direct provider (no API key, broken) | Removed from `llm_config.py` entirely |
| `flask` in requirements.txt (unused) | Removed |
| `langchain-anthropic` in requirements.txt (unused after above) | Removed |
| Gemini display name showed "Gemini 3" | Fixed to "Gemini 2.0 Flash" in `evaluation.py` |

---

## Research Paper Notes

- **Datasets used:** UNSW-NB15 (2015, UNSW Sydney) and CIC-IDS-2017 (Canadian Institute for Cybersecurity)
- **Total training data:** ~4.2 million network flow records
- **Models:** Random Forest, XGBoost, Logistic Regression — classical ML, no deep learning
- **Novel contribution:** Combining classical ML intrusion detection with an agentic LLM decision layer (LangGraph ReAct) that uses behavioral memory and policy-driven governance
- **Hot-swappable LLMs:** System supports runtime switching between Claude 3.7 (OpenRouter), Gemini 2.0 Flash, and Llama 4 Scout (Groq) without restart
- **Evaluation:** All 6 models evaluated with accuracy, precision, recall, F1, and per-sample inference latency (mean, P50, P95, P99)

---

## Quick Status: Is Everything Ready?

| Component | Status |
|---|---|
| ML models (all 6 .pkl files) | Ready — pre-trained, in ML/models/ and inference_registry.pkl |
| Preprocessing pipelines | Ready — in ML/preprocessing/ |
| Evaluation metrics + plots | Ready — in ML/evaluation/ |
| FastAPI backend | Ready — run with uvicorn |
| LangGraph agent | Ready — uses OpenRouter (Claude 3.7) by default |
| MongoDB | Needs local MongoDB running on port 27017 |
| Frontend | Ready — static files, no build step |
| Environment | Needs .env with valid API keys |
| Dependencies | Install with: `pip install -r requirements.txt` |

**Everything is ready to run. The only external requirements are: MongoDB running locally, and valid API keys in .env.**
