# THE SENTINEL — Project Context Document
> Use this file to brief an AI assistant on the project so work can resume immediately.
> Last updated: December 2026. Synchronised with the code on GitHub `main` (commit `0c49f19`) and with the research paper. Where this file and the code disagree, the code wins.

---

## What This Project Is

**The Sentinel** is an Agentic-AI network intrusion detection and response prototype, built as a Final Year Project (FYP). It is a research and demonstration project, not a production system.

1. Takes raw network-flow features as input.
2. Runs trained ML models (Random Forest, XGBoost, Logistic Regression) to label the flow Attack or Normal.
3. For flows predicted as Attack, a LangGraph tool-calling agent decides the action: ALLOW / MONITOR / ALERT / BLOCK. Flows predicted as Normal take a fast path (ALLOW, no LLM call).

Everything is shown on a live web dashboard. **Response actions are simulated** (logged and stored; no firewall or SIEM integration).

---

## How to Run the Project

```bash
# Terminal 1 - backend
cd d:\AGENTIC-AI-CYBERSECURITY
uvicorn Backend.app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 - frontend
cd d:\AGENTIC-AI-CYBERSECURITY\Frontend
python -m http.server 5500
```
- Dashboard: http://localhost:5500/dashboard.html
- API docs: http://localhost:8000/docs
- One-click (Windows): `.\run_sentinel.ps1`
- MongoDB must be running on port 27017.

---

## Directory Structure (key files)

```
Backend/app/
  main.py                           # FastAPI entry point, startup, /health, /agent/info
  agent/
    llm_config.py                   # LLM provider factory (google / groq / openrouter / threshold)
    langchain_decision_engine.py    # LangGraph agent AND the deterministic fallback (_rule_based_fallback)
    agent_tools.py                  # 8 tools: 3 investigation + 5 action
    memory.py                       # ShortTermMemory (in-process, per source IP)
    long_term_memory.py             # LongTermMemory (MongoDB)
    decision_engine.py              # LEGACY standalone rule engine - not imported by the running app
    test_sentinel.py                # integration test script
  api/  predict, ingest, metrics, evaluation, dashboard_api, websocket, auth
  core/ model_registry.py, policy_loader.py
  services/ prediction_service.py (main pipeline), evaluation_service.py
  policies/policy_v1.json           # thresholds, risk weights, governance rules (policy version 2.0)
Frontend/  dashboard, logs, log_archives, network_nodes, ml_models, policies, settings, login, signup (.html)
ML/
  sentinel_ml_gpu_final.ipynb       # training + evaluation notebook
  preprocessing/custom_transformers.py
  evaluation/metrics/*.json, evaluation/plots/
Docs/  Metheodology.png, ML_Documentation_Agentic_AI_IDS.docx
```
Trained `.pkl` artifacts (`ML/models`, `ML/inference_models/inference_registry.pkl`) are loaded at startup; they are not stored in the GitHub repository.

---

## Tech Stack

- **ML:** scikit-learn, XGBoost (GPU during training), pandas, numpy, joblib.
- **Backend:** FastAPI, uvicorn, pydantic, python-dotenv.
- **Agent/LLM:** langchain, langchain-core, langgraph; providers: langchain-google-genai, langchain-groq, langchain-openai (OpenRouter).
- **Database:** MongoDB (pymongo).
- **Frontend:** HTML5 + vanilla JS, Tailwind (CDN), ApexCharts (CDN), native WebSocket and fetch.

---

## LLM Providers and Environment Variables

Code defaults (`llm_config.py`); values in `.env` override them:

| Provider | Default model |
|---|---|
| `google` (**default provider**) | `gemini-3.1-flash-lite` |
| `groq` | `llama-3.3-70b-versatile` |
| `openrouter` | `google/gemma-4-26b-a4b-it:free` (other models, including Claude, can be selected) |
| `threshold` | no LLM: rule-based decisions only (needs no API key) |

```env
SENTINEL_LLM_PROVIDER=google
GEMINI_API_KEY=<your_key>
GEMINI_LLM_MODEL=gemini-3.1-flash-lite
GROQ_API_KEY=<your_key>
GROQ_LLM_MODEL=llama-3.3-70b-versatile
OPENROUTER_API_KEY=<your_key>
MONGO_URI=mongodb://localhost:27017
```
No Azure OpenAI. The provider can be switched at runtime with `POST /evaluation/switch-model`. The research paper reports behaviour for Gemini 3.1 Flash-Lite.

---

## How a Request Flows Through the System

```
POST /predict/  <- raw flow features + dataset name
  1. ISOLATED check: if the source IP was force-isolated, return immediately (no inference)
  2. PREPROCESS: serialized pipeline (IPHasher MD5 mod 10^8, factorize ports/protocol, median imputation, StandardScaler, OneHotEncoder)
  3. INFER: all 3 classifiers score the flow
  4. SELECT MODEL: round-robin RF -> XGB -> LR; on every 3rd request pick the model with the highest
     (attack probability x benchmark accuracy)
  5. DECIDE:
       - prediction Normal  -> fast path: ALLOW, no LLM call
       - prediction Attack  -> LangGraph agent (temperature 0, 10 s timeout, no retries, max 3 reasoning steps)
            prompted protocol: get_ip_history -> assess_threat -> ONE action tool
            (check_escalation is bound to the agent but is not part of the prompted protocol)
       - agent cannot run (no key / timeout / exception / provider=threshold) or returns no action
            -> deterministic fallback (see Decision Policy)
  6. MEMORY: ShortTermMemory.update() (in-process) and LongTermMemory.log_decision() (MongoDB)
  7. WEBSOCKET broadcast of the threat event
  8. RETURN { srcip, dataset, selected_model, prediction, confidence, decision, reason, latency_ms, agent_reasoning }
```
`latency_ms` in the response is the server-side time of steps 1-6; it excludes HTTP overhead and the WebSocket broadcast.

---

## ML Models — Training Summary

### Datasets
| Dataset | Records | Test set (20%) | Attack share | Notes |
|---|---|---|---|---|
| UNSW-NB15 | 2,059,415 | 411,883 | about 4.8% in the test set (19,929 attacks) | 47 raw -> 82 processed features |
| CIC-IDS-2017 | 2,159,004 | 431,800 | 15.49% (334,362 attacks) | 78 features, Latin-1 CSVs |

The two datasets have different schemas. Models are trained and evaluated **separately**; no cross-dataset transfer was tested. `cross_dataset_evaluation.json` only places the two independent results side by side.

### Performance (from `ML/evaluation/metrics`, identical to the paper's Table II)
| Model | UNSW Acc | UNSW F1 | CIC Acc | CIC F1 |
|---|---|---|---|---|
| Random Forest | 99.49% | 94.74% | 99.88% | 99.62% |
| XGBoost | 99.42% | 93.93% | 99.92% | 99.75% |
| Logistic Regression | 98.81% | 88.30% | 97.21% | 90.43% |

### Inference latency (single sample, 1,000 UNSW-NB15 samples; `latency_benchmark.json`)
| Model | Mean | P95 | P99 |
|---|---|---|---|
| Random Forest | 93.60 ms | 117.49 ms | 134.76 ms |
| XGBoost | 1.41 ms | 2.49 ms | 3.01 ms |
| Logistic Regression | 0.11 ms | 1.00 ms | 1.16 ms |

These cover the classifier call only. (The per-dataset metrics JSON files contain a different latency measurement, about 48 ms mean for Random Forest on UNSW-NB15; the paper uses `latency_benchmark.json`.) End-to-end latency including the agent has not been benchmarked yet.

### Preprocessing
- **UNSW-NB15:** `IPHasher` (srcip/dstip -> MD5 mod 10^8), `factorize()` for sport/dsport/proto, then `ColumnTransformer`: `StandardScaler` on 44 numeric columns and `OneHotEncoder` on `state`, `service`, `ct_ftp_cmd`.
- **CIC-IDS-2017:** 78 numeric features, median imputation and `StandardScaler`; fitted on a 200K sample to limit memory use.
- **Split:** 80/20, stratified, `random_state=42`. Training GPU: NVIDIA GTX 1060 (`tree_method=gpu_hist`).

---

## Decision Policy

`policy_v1.json` (policy version 2.0) holds the fallback thresholds `monitor 0.4 / alert 0.6 / block 0.8`, risk weights `confidence 0.60 / attack_frequency 0.25 / block_history 0.15`, and governance rules (`max_blocks_before_strict: 3`, `repeat_attack_limit: 2`, `burst_threshold: 100`).

**Deterministic fallback** (`_rule_based_fallback`, used when the agent cannot run or returns no action):
```
R = 0.60*p + 0.25*min(prior_attacks, 10) + 0.15*min(prior_blocks, 10)     (p = attack probability; counts are NOT normalised)
BLOCK if prior_blocks >= max_blocks_before_strict (3) or R >= 0.8; ALERT if R >= 0.6; MONITOR if R >= 0.4; else ALLOW
```
If the LLM finishes without calling an action tool, the action comes from p alone: p >= 0.8 BLOCK, p >= 0.6 ALERT, otherwise MONITOR.

**LLM-path rules** (given in the system prompt, attack flows only): p > 0.85 with at least 2 prior blocks -> `block_ip`; p > 0.85 -> `alert_soc`; 0.65 <= p <= 0.85 -> `rate_limit_ip`; p < 0.65 -> `monitor_ip`; more than 50 requests in 5 minutes -> `block_ip`.

Note: the LLM-path cut-offs (0.85 / 0.65) differ from the fallback cut-offs (0.8 / 0.6 / 0.4), and neither set is calibrated against labelled outcomes. The governance overrides "repeat attacker" and "100+ requests" exist only in the legacy `decision_engine.py`, which the running app does not use.

---

## LangGraph Agent

```
START -> agent_node -> _should_continue -> tools_node -> agent_node ... -> END   (hard cap: 3 reasoning steps)
```
| Tool | Type | What it does |
|---|---|---|
| `get_ip_history` | Investigation | Per-source stats from short-term memory (requests, attacks, blocks, alerts, attack types, mean probability, false positives, escalation flag) |
| `assess_threat` | Investigation | Maps the attack probability to a severity level |
| `check_escalation` | Investigation | Escalation (3+ ALERT/BLOCK in the last 5 actions) and request-burst check |
| `block_ip` | Action -> BLOCK | Simulated block |
| `alert_soc` | Action -> ALERT | Simulated alert |
| `rate_limit_ip` | Action -> MONITOR | Simulated rate limit |
| `monitor_ip` | Action -> MONITOR | Simulated watchlist |
| `allow_traffic` | Action -> ALLOW | Allow |

All action tools are simulated. Detection and reasoning are real; enforcement is mocked.

---

## Memory System

- **Short-term (`memory.py`, in-process, lost on restart):** per-IP requests, attacks, blocks, alerts, last 20 actions, last 20 confidences, 5-minute request window, escalation check over the last 5 actions.
- **Long-term (`long_term_memory.py`, MongoDB `The_Sentinel.decisions`):** every decision with its reason and raw data; used for archives, network nodes, evaluation summary, and IP isolation. The agent tools read only the short-term memory.

---

## API Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/`, `/health`, `/agent/info` | Health, MongoDB/agent status, active LLM and tools |
| POST | `/predict/` | Main prediction endpoint |
| GET | `/predict/ip/{srcip}` | Per-IP behavioural summary |
| POST | `/ingest/` | High-volume sensor ingestion |
| GET | `/metrics/`, `/metrics/latency`, `/metrics/accuracy` | Model metrics |
| GET | `/evaluation/summary`, `/evaluation/memory/active`, `/evaluation/decisions` | Aggregates and recent decisions |
| DELETE | `/evaluation/decisions/purge`, `/evaluation/decisions/purge-by-age` | Clear records |
| POST | `/evaluation/switch-model` | Hot-swap LLM provider |
| GET | `/evaluation/models/available` | Configured providers |
| POST | `/evaluation/feedback/false-positive/{srcip}`, `/evaluation/feedback/isolate/{srcip}` | Operator feedback |
| POST/GET | `/auth/register`, `/auth/login`, `/auth/change-password`, `/auth/update-profile`, `/auth/users` | Accounts |
| WS | `/ws/feed` | Real-time threat events |

---

## Known Design Decisions (FYP Scope)

1. Passwords use SHA-256 without salt (FYP simplicity; not for production).
2. Session tokens are not validated server-side (demo scope).
3. Action tools are simulated (no firewall/SIEM).
4. UNSW-NB15 is imbalanced (about 4.8% attacks in the test set), so F1, precision and recall matter more than accuracy there.
5. UNSW-NB15 and CIC-IDS-2017 have different schemas, so they are trained and evaluated separately.
6. `decision_engine.py` is legacy code kept for reference; the live fallback is `_rule_based_fallback` inside `langchain_decision_engine.py`.

---

## Known Inconsistencies To Fix Before Camera-Ready

- `/agent/info` reports `"max_steps": 8`, but the graph stops at 3 steps.
- Two different threshold sets (LLM prompt vs fallback policy) and an un-normalised risk score (see Decision Policy).
- Two different Random Forest latency numbers exist in the metrics folder (see latency note above).
- The repository has no `LICENSE` file although the README links to one.

---

## Research Paper Notes

- **Paper:** "Agentic AI for Network Intrusion Detection and Response: A Comparative Evaluation Using the UNSW-NB15 and CIC-IDS-2017 Benchmarks" (revised version after conference review).
- **Contribution:** classical ML intrusion detection (RF, XGBoost, LR; no deep learning) combined with an agentic LLM decision layer (LangGraph) that uses per-source behavioural memory and a deterministic fallback policy.
- **Recommendation in the paper:** XGBoost as the preferred engine for latency-sensitive deployment (99.92% accuracy and 1.41 ms mean latency on CIC-IDS-2017 / UNSW-NB15 respectively). The prototype itself scores all three models and rotates between them.
- **Evaluation:** accuracy, precision, recall, F1, confusion matrices, feature importance, and per-sample classifier latency (mean, P95, P99). No ROC analysis, no cross-dataset transfer, no quantitative evaluation of the decision layer, and no end-to-end latency measurement yet.

---

## Quick Status

| Component | Status |
|---|---|
| ML models and preprocessing pipelines | Ready (pre-trained, loaded from `inference_registry.pkl`) |
| Evaluation metrics and plots | Ready (`ML/evaluation/`) |
| FastAPI backend, LangGraph agent, frontend | Ready |
| MongoDB | Must be running locally on 27017 |
| `.env` | Needs a valid API key for the chosen provider (not needed for `threshold` mode) |
