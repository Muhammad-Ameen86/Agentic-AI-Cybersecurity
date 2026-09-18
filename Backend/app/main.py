import logging
import os
from dotenv import load_dotenv

# Ensure environment variables are loaded immediately
load_dotenv()

from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Internal Imports
from Backend.app.agent.long_term_memory import LongTermMemory
from Backend.app.agent.langchain_decision_engine import LangChainDecisionEngine
from Backend.app.core.model_registry import ModelRegistry
from Backend.app.core.policy_loader import PolicyLoader

# Router Imports
from Backend.app.api.predict import router as predict_router
from Backend.app.api.ingest import router as ingest_router
from Backend.app.api.metrics import router as metrics_router
from Backend.app.api.evaluation import router as evaluation_router
from Backend.app.api.websocket import router as ws_router
from Backend.app.api.auth import router as auth_router

# Logging Configuration
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("sentinel")

app = FastAPI(title="Sentinel SOC Command Center", version="3.0.0")

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup_event():
    logger.info("Initializing Sentinel Systems...")

    # Load Security Policy
    try:
        policy_path = Path(__file__).resolve().parent / "policies" / "policy_v1.json"
        app.state.policy = PolicyLoader(policy_path)
    except Exception as e:
        logger.error(f"Policy load failed: {e}")
        app.state.policy = None

    # Initialize Long-Term Memory (MongoDB)
    app.state.long_term_memory = LongTermMemory()

    # Preload ML Models
    try:
        ModelRegistry.preload_all()
    except Exception as e:
        logger.error(f"Model preload failed: {e}")

    # Initialize Agentic AI Engine
    try:
        if app.state.policy:
            app.state.agent = LangChainDecisionEngine(
                model_accuracy=ModelRegistry.get_model_accuracy(),
                thresholds=app.state.policy.get_thresholds(),
                weights=app.state.policy.get_weights(),
                governance_rules=app.state.policy.get_governance_rules(),
            )
            logger.info("Agentic AI Engine: ONLINE")
    except Exception as e:
        logger.error(f"Agent initialization failed: {e}")
        app.state.agent = None

    logger.info("Sentinel v3.0 Ready 🚀")

# Basic Health Endpoints
@app.get("/")
def root():
    return {"status": "online", "system": "Sentinel SOC"}

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "mongo": app.state.long_term_memory.is_connected,
        "agent": hasattr(app.state, "agent") and app.state.agent is not None
    }

@app.get("/agent/info")
def agent_info():
    if not hasattr(app.state, "agent") or app.state.agent is None:
        return {"error": "Agent not initialized"}
    return app.state.agent.get_agent_info()

# Register API Routers
app.include_router(predict_router, prefix="/predict", tags=["Prediction"])
app.include_router(ingest_router, prefix="/ingest", tags=["Ingestion"])
app.include_router(metrics_router, prefix="/metrics", tags=["Metrics"])
app.include_router(evaluation_router, prefix="/evaluation", tags=["Evaluation"])
app.include_router(ws_router, tags=["WebSocket"])
app.include_router(auth_router, prefix="/auth", tags=["Auth"])