import os
import logging
from datetime import datetime, timezone
from typing import Dict, Any
from urllib.parse import quote_plus, unquote

logger = logging.getLogger("sentinel.long_term_memory")

def sanitize_mongo_uri(uri: str) -> str:
    """
    Automatically URL-encodes usernames and passwords in MongoDB URIs.
    This prevents Authentication Failed errors when passwords contain special characters (@, :, /, etc).
    """
    if not uri:
        return uri
        
    if "<db_password>" in uri or "YOUR_PASSWORD" in uri:
        logger.warning("\n" + "="*70)
        logger.warning("🚨 MONGO_URI uses default placeholder '<db_password>'.")
        logger.warning("Please edit your .env file and replace it with your actual MongoDB Atlas password.")
        logger.warning("="*70 + "\n")
        return uri
        
    try:
        # Expected format: mongodb+srv://username:password@host...
        if "://" in uri:
            scheme, rest = uri.split("://", 1)
            if "@" in rest:
                auth_part, host_part = rest.rsplit("@", 1)
                if ":" in auth_part:
                    username, password = auth_part.split(":", 1)
                    # Decode first to avoid double encoding, then encode
                    username_enc = quote_plus(unquote(username))
                    password_enc = quote_plus(unquote(password))
                    
                    if username != username_enc or password != password_enc:
                        logger.info("[LTM] Automatically URL-encoded special characters in MongoDB credentials.")
                        
                    return f"{scheme}://{username_enc}:{password_enc}@{host_part}"
    except Exception as e:
        logger.error(f"[LTM] Failed to sanitize MONGO_URI: {e}")
        
    return uri


class LongTermMemory:
    """
    Persistent agent memory using MongoDB Atlas.
    Stores every agent decision for audit, analysis, and retraining.
    """

    def __init__(
        self,
        uri: str = None,
        db_name: str = "The_Sentinel",
        collection: str = "decisions",
    ):
        # Support both env names (common deployment issue fix)
        raw_uri = (
            uri
            or os.getenv("MONGO_URI")
            or os.getenv("MONGODB_URI")
        )
        
        self.uri = sanitize_mongo_uri(raw_uri)

        if not self.uri:
            self.uri = "mongodb://localhost:27017"
            logger.warning("[LTM] No MongoDB URI found, using localhost fallback")

        self.db_name = db_name
        self.collection_name = collection

        self._connected = False
        self.collection = None

        try:
            from pymongo import MongoClient, ASCENDING, DESCENDING

            self.client = MongoClient(
                self.uri,
                serverSelectionTimeoutMS=8000,
                connectTimeoutMS=10000,
            )

            self.db = self.client[self.db_name]
            self.collection = self.db[self.collection_name]

            # Verify connection
            self.client.admin.command("ping")

            # Indexes (safe for Atlas, auto-skips if exist)
            self.collection.create_index([("srcip", ASCENDING)])
            self.collection.create_index([("timestamp", DESCENDING)])
            self.collection.create_index([("decision", ASCENDING)])

            self._connected = True
            logger.info(f"[LTM] Connected to MongoDB: {self.db_name}")

        except Exception as e:
            self._connected = False
            self.collection = None
            error_str = str(e).lower()
            
            logger.error("\n" + "="*70)
            logger.error("❌ MongoDB Connection Failed")
            logger.error(f"Error: {e}")
            
            if "timeout" in error_str or "serverselectiontimeouterror" in error_str:
                logger.error("💡 TROUBLESHOOTING: IP Whitelist")
                logger.error("   MongoDB Atlas blocks unknown IPs by default. You must allow your IP.")
                logger.error("   1. Go to MongoDB Atlas > Network Access")
                logger.error("   2. Add IP Address > Allow Access From Anywhere (0.0.0.0/0)")
            elif "auth" in error_str or "authentication failed" in error_str:
                logger.error("💡 TROUBLESHOOTING: Bad Credentials")
                logger.error("   Your username or password in MONGO_URI is incorrect.")
                logger.error("   Check your .env file and ensure the password is correct.")
            
            logger.error("="*70 + "\n")
            logger.warning("[LTM] Running in offline mode (no persistence)")

    def log_decision(
        self,
        srcip: str,
        model: str,
        prediction: str,
        confidence: float,
        decision: str,
        reason: str,
        raw_data: Dict[str, Any],
    ) -> bool:
        if not self._connected or self.collection is None:
            return False

        record = {
            "srcip": srcip,
            "model": model,
            "prediction": prediction,
            "confidence": confidence,
            "decision": decision,
            "reason": reason,
            "raw_data": raw_data,
            "timestamp": datetime.now(timezone.utc),
        }

        try:
            self.collection.insert_one(record)
            return True
        except Exception as e:
            logger.warning(f"[LTM] Insert failed: {e}")
            return False

    def get_history(self, srcip: str, limit: int = 100):
        if not self._connected:
            return []

        try:
            return list(
                self.collection.find(
                    {"srcip": srcip},
                    {"_id": 0}
                ).sort("timestamp", -1).limit(limit)
            )
        except Exception as e:
            logger.warning(f"[LTM] get_history failed: {e}")
            return []

    def get_all(self, limit: int = 10000):
        if not self._connected:
            return []

        try:
            return list(
                self.collection.find(
                    {},
                    {"_id": 0}
                ).sort("timestamp", -1).limit(limit)
            )
        except Exception as e:
            logger.warning(f"[LTM] get_all failed: {e}")
            return []

    def get_stats(self) -> Dict[str, Any]:
        if not self._connected:
            return {"connected": False}

        try:
            return {
                "connected": True,
                "total_decisions": self.collection.count_documents({}),
                "total_attacks": self.collection.count_documents({"prediction": "Attack"}),
                "total_blocked": self.collection.count_documents({"decision": "BLOCK"}),
            }
        except Exception as e:
            return {"connected": False, "error": str(e)}

    @property
    def is_connected(self) -> bool:
        return self._connected