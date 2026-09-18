import logging
import os
from collections import Counter
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
from fastapi import APIRouter, Request, HTTPException, Query
from pydantic import BaseModel

load_dotenv()
logger = logging.getLogger("sentinel.evaluation")
router = APIRouter()


class SwitchModelRequest(BaseModel):
    provider: str


@router.post("/switch-model")
async def switch_model(body: SwitchModelRequest, request: Request):
    """
    Hot-swap the LangChain LLM provider at runtime.
    Called when the user saves AI Core settings in the frontend.
    """
    agent = getattr(request.app.state, "agent", None)
    if agent is None:
        raise HTTPException(status_code=503, detail="Agent not initialized")

    if not hasattr(agent, "switch_model"):
        raise HTTPException(status_code=501, detail="Agent does not support hot-swap")

    try:
        info = agent.switch_model(body.provider)
        return {
            "status": "switched",
            "provider": info["provider"],
            "model": info["model"],
            "ready": info["ready"]
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Switch failed: {e}")
        raise HTTPException(status_code=500, detail=f"Switch failed: {e}")


@router.get("/summary")
def evaluation_summary(request: Request):
    """
    Returns an aggregate summary of all agent decisions stored in MongoDB.
    Used by the dashboard for the bento stats grid.
    """
    ltm = request.app.state.long_term_memory
    if ltm is None or not ltm.is_connected:
        # Return empty stats instead of crashing or 503ing if Mongo is down
        # This keeps the dashboard operational in offline mode
        return {
            "total_requests": 0,
            "total_decisions": 0,
            "unique_ips": 0,
            "attack_block_rate": 0,
            "block_rate": 0,
            "avg_confidence": 0,
            "decision_distribution": {},
            "model_distribution": {},
            "top_attack_types": [],
            "offline_mode": True
        }
    
    try:
        # Get all records to aggregate in-memory (small enough for now)
        records = list(ltm.collection.find({}))
        total = len(records)
        
        if total == 0:
            return {
                "total_requests": 0,
                "total_decisions": 0,
                "unique_ips": 0,
                "attack_block_rate": 0,
                "block_rate": 0,
                "avg_confidence": 0,
                "decision_distribution": {},
                "model_distribution": {},
                "top_attack_types": []
            }
            
        # FIX: The field in MongoDB is 'decision', not 'action'
        actions = Counter([r.get("decision") for r in records])
        models  = Counter([r.get("model", "unknown") for r in records])
        ips     = {r.get("srcip") for r in records if r.get("srcip")}
        
        # Only count attacks that were blocked
        attacks = Counter([r.get("attack_type", "Unknown") for r in records if r.get("decision") == "BLOCK"])
        
        confidences = [r.get("confidence", 0) for r in records if "confidence" in r]
        avg_conf = sum(confidences) / len(confidences) if confidences else 0
        
        block_count = actions.get("BLOCK", 0)
        
        return {
            "total_requests": total,
            "total_decisions": total,
            "unique_ips": len(ips),
            "attack_block_rate": round(block_count / total, 3) if total > 0 else 0,
            "block_rate": round((block_count / total) * 100, 1) if total > 0 else 0,
            "avg_confidence": round(avg_conf * 100, 1),
            "decision_distribution": dict(actions),
            "model_distribution": dict(models),
            "top_attack_types": [ {"name": k, "count": v} for k, v in attacks.most_common(5) ]
        }
    except Exception as e:
        logger.error(f"[Evaluation] Summary failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/memory/active")
def get_active_memory(request: Request):
    """
    Returns the current active threats from MongoDB.
    Reconstructs IP summaries across restarts.
    """
    ltm = request.app.state.long_term_memory
    if not ltm or not ltm.is_connected:
        # Fallback to in-memory if DB is offline
        engine = getattr(request.app.state, "agent", None)
        if engine:
            return {"status": "success", "ip_summaries": engine.get_all_ip_summaries()}
        return {"status": "success", "ip_summaries": {}}

    try:
        records = list(ltm.collection.find({}, {"_id": 0}))
    except Exception:
        return {"status": "success", "ip_summaries": {}}

    isolated_ips = set()
    for r in records:
        if r.get("decision") == "ISOLATED":
            isolated_ips.add(r.get("srcip", "unknown"))

    ip_map = {}
    for r in records:
        ip = r.get("srcip", "unknown")
        # If an IP was force isolated, completely hide it from Network Nodes
        if ip in isolated_ips:
            continue
            
        dec = r.get("decision", "")
        if ip not in ip_map:
            ip_map[ip] = {
                "requests": 0, "attacks": 0, "blocks": 0,
                "alerts": 0, "monitors": 0, "allows": 0,
                "confidence_sum": 0.0, "attack_types": set(),
                "models_used": set(), "is_escalating": False,
                "false_positives": 0, "first_seen": None,
                "last_seen": None, "last_reason": "", "last_model": "",
            }
        s = ip_map[ip]
        s["requests"] += 1

        if dec == "BLOCK":
            s["blocks"]   += 1
        elif dec == "ALERT":
            s["alerts"]   += 1
        elif dec == "MONITOR":
            s["monitors"] += 1
        elif dec == "ALLOW":
            s["allows"]   += 1

        if r.get("prediction") == "Attack":
            s["attacks"] += 1

        s["confidence_sum"] += r.get("confidence", 0)

        ts = r.get("timestamp")
        if ts:
            if not s["first_seen"] or ts < s["first_seen"]:
                s["first_seen"] = ts
            if not s["last_seen"] or ts > s["last_seen"]:
                s["last_seen"] = ts

        cat = r.get("raw_data", {}).get("attack_cat", "Unknown")
        if cat and cat != "Unknown":
            s["attack_types"].add(cat)

        m = r.get("model", "")
        if m:
            s["models_used"].add(m)
            s["last_model"] = m

        s["last_reason"]   = r.get("reason", "")
        s["is_escalating"] = s["attacks"] >= 2

    def ts_fmt(t):
        if not t:
            return None
        return t.isoformat() if hasattr(t, "isoformat") else str(t)

    result = {}
    for ip, s in ip_map.items():
        total = max(s["requests"], 1)
        result[ip] = {
            "requests":        s["requests"],
            "attacks":         s["attacks"],
            "blocks":          s["blocks"],
            "alerts":          s["alerts"],
            "monitors":        s["monitors"],
            "allows":          s["allows"],
            "avg_confidence":  round(s["confidence_sum"] / total, 4),
            "attack_types":    list(s["attack_types"]) or ["Unknown"],
            "models_used":     list(s["models_used"]),
            "last_model":      s["last_model"],
            "is_escalating":   s["is_escalating"],
            "false_positives": s["false_positives"],
            "first_seen":      ts_fmt(s["first_seen"]),
            "last_seen":       ts_fmt(s["last_seen"]),
            "last_reason":     s["last_reason"],
        }

    return {"status": "success", "ip_summaries": result}


@router.get("/decisions")
def get_decisions(request: Request, limit: int = 100):
    """
    Retrieves the most recent decision logs from MongoDB.
    """
    ltm = request.app.state.long_term_memory
    if ltm is None or not ltm.is_connected:
        return {
            "total": 0,
            "count": 0,
            "records": [],
            "offline_mode": True
        }
    
    try:
        records = list(ltm.collection.find().sort("timestamp", -1).limit(limit))
        # Convert ObjectId to string for JSON serialization
        for r in records:
            r["_id"] = str(r["_id"])
            if isinstance(r.get("timestamp"), datetime):
                r["timestamp"] = r["timestamp"].isoformat()
        
        total = ltm.collection.count_documents({})
        
        return {
            "total": total,
            "count": len(records),
            "records": records
        }
    except Exception as e:
        logger.error(f"[Evaluation] MongoDB query failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/decisions/purge")
def purge_all_decisions(request: Request):
    """
    Deletes all decision records from the long-term memory (MongoDB).
    Used by the settings dashboard to clear simulation history.
    """
    ltm = request.app.state.long_term_memory
    if ltm is None or not ltm.is_connected:
        raise HTTPException(
            status_code=503,
            detail="Cannot purge database — MongoDB not connected (offline mode)"
        )
    
    try:
        result = ltm.collection.delete_many({})
        logger.info(f"[Evaluation] Purged {result.deleted_count} records from database.")
        return {
            "status": "success",
            "message": f"Successfully deleted {result.deleted_count} records.",
            "deleted_count": result.deleted_count
        }
    except Exception as e:
        logger.error(f"[Evaluation] MongoDB purge failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/decisions/purge-by-age")
def purge_decisions_by_age(request: Request, hours: float = Query(..., gt=0, description="Delete records older than this many hours")):
    """
    Deletes decision records older than the specified number of hours.
    Called when the user sets a data retention policy in Settings > Data & Logs.
    E.g. hours=3 removes everything older than 3 hours from MongoDB.
    """
    ltm = request.app.state.long_term_memory
    if ltm is None or not ltm.is_connected:
        raise HTTPException(
            status_code=503,
            detail="Cannot apply retention policy — MongoDB not connected (offline mode)"
        )
    
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        result = ltm.collection.delete_many({"timestamp": {"$lt": cutoff}})
        logger.info(f"[Evaluation] Purged {result.deleted_count} records older than {hours}h (cutoff={cutoff.isoformat()}).")
        return {
            "status": "success",
            "hours": hours,
            "cutoff": cutoff.isoformat(),
            "message": f"Deleted {result.deleted_count} records older than {hours} hour(s).",
            "deleted_count": result.deleted_count
        }
    except Exception as e:
        logger.error(f"[Evaluation] MongoDB purge-by-age failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/models/available")
async def get_available_models():
    """
    Returns the list of available LLM models configured in the .env file.
    ORDER: 1. Claude, 2. Gemini, 3. Groq
    """
    models = []

    # 1. Rule-Based Threshold System
    models.append({
        "id": "threshold",
        "provider": "Static Fallback",
        "model": "Rule-Based Thresholds",
        "display_name": "Threshold System",
        "description": "Deterministic rule-based engine using confidence scores. No LLM dependency.",
        "env_key": "always_available"
    })

    # 2. Google Gemini
    if os.getenv("GEMINI_API_KEY"):
        gemini_model = os.getenv("GEMINI_LLM_MODEL", "gemini-3.6-flash")
        models.append({
            "id": "google",
            "provider": "Google",
            "model": gemini_model,
            "display_name": "Google Gemini",
            "description": "Advanced multi-modal reasoning and deep PCAP analysis.",
            "env_key": "GEMINI_API_KEY"
        })

    # 3. Groq (Llama)
    if os.getenv("GROQ_API_KEY"):
        groq_model = os.getenv("GROQ_LLM_MODEL", "llama-3.1-8b-instant")
        models.append({
            "id": "groq",
            "provider": "Groq",
            "model": groq_model,
            "display_name": "Groq Llama",
            "description": "Ultra-fast inference using Llama architecture.",
            "env_key": "GROQ_API_KEY"
        })

    # 4. OpenRouter (Claude/Llama)
    if os.getenv("OPENROUTER_API_KEY"):
        openrouter_model = os.getenv("OPENROUTER_LLM_MODEL", "anthropic/claude-3.5-sonnet")
        models.append({
            "id": "openrouter",
            "provider": "OpenRouter",
            "model": openrouter_model,
            "display_name": "OpenRouter",
            "description": "Flexible multi-provider routing (Claude, Llama, etc.).",
            "env_key": "OPENROUTER_API_KEY"
        })

    # Active provider from runtime config
    try:
        from ..agent.llm_config import get_provider_info
        info = get_provider_info()
        active_provider = info["provider"]
        active_model = info["model"]
    except Exception:
        active_provider = os.getenv("SENTINEL_LLM_PROVIDER", "").lower()
        active_model    = os.getenv("SENTINEL_LLM_MODEL", "")

    return {
        "active_provider": active_provider,
        "active_model":    active_model,
        "models":          models
    }

@router.post("/feedback/false-positive/{srcip:path}")
def false_positive(srcip: str, request: Request):
    """
    Marks an IP as a false positive.
    Changes all DB records for this IP to ALLOW to remove it from Active Threats.
    """
    ltm = request.app.state.long_term_memory
    if ltm and ltm.is_connected:
        ltm.collection.update_many(
            {"srcip": srcip},
            {"$set": {"decision": "ALLOW", "prediction": "Normal", "reason": "Marked as Safe by User"}}
        )
    return {"message": f"False positive recorded for {srcip}"}

@router.post("/feedback/isolate/{srcip:path}")
def isolate_ip(srcip: str, request: Request):
    """
    Force isolates an IP.
    Changes its DB records to ISOLATED to remove it from Network Nodes.
    """
    ltm = request.app.state.long_term_memory
    if ltm and ltm.is_connected:
        ltm.collection.update_many(
            {"srcip": srcip},
            {"$set": {"decision": "ISOLATED", "reason": "Force Isolated by User"}}
        )
    return {"message": f"IP {srcip} has been isolated"}