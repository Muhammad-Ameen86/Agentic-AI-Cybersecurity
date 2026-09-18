"""
=============================================================
  THE SENTINEL — LLM Provider Configuration

  Providers supported (configure via .env):
    - groq        -> GROQ_API_KEY  / GROQ_LLM_MODEL
    - google      -> GEMINI_API_KEY / GEMINI_LLM_MODEL
    - openrouter  -> OPENROUTER_API_KEY / OPENROUTER_LLM_MODEL

  Hot-swap at runtime: call switch_active_provider(provider)
  or POST /evaluation/switch-model from the frontend Settings.
=============================================================
"""
# Note: the "anthropic" direct provider has been removed.
# Claude is accessed via OpenRouter (provider="openrouter").

import os
import logging
from dotenv import load_dotenv
from typing import Optional


logger = logging.getLogger("sentinel.llm")

# The globally active provider
_active_provider = os.getenv("SENTINEL_LLM_PROVIDER", "google").lower()

# Map each provider to its per-provider model env key
_PROVIDER_MODEL_ENVS = {
    "google":     ("GEMINI_LLM_MODEL",     "gemini-3.1-flash-lite"),
    "groq":       ("GROQ_LLM_MODEL",       "llama-3.3-70b-versatile"),
    "openrouter": ("OPENROUTER_LLM_MODEL", "google/gemma-4-26b-a4b-it:free"),
    "threshold":  ("ALWAYS_AVAILABLE",     "Confidence Thresholds"),
}

def _model_for(provider: str) -> str:
    if provider not in _PROVIDER_MODEL_ENVS:
        return "unknown"
    env_key, default_val = _PROVIDER_MODEL_ENVS[provider]
    return os.getenv(env_key, default_val)

def set_active_provider(provider: str):
    """Dynamically switch the active LLM provider."""
    global _active_provider
    provider = provider.lower()
    if provider not in _PROVIDER_MODEL_ENVS:
        raise ValueError(f"Unknown provider '{provider}'. Valid: {list(_PROVIDER_MODEL_ENVS.keys())} ")
    _active_provider = provider
    logger.info(f"[LLM] Switched active provider to: {_active_provider}")
    return _active_provider

def get_active_provider() -> str:
    return _active_provider

def get_llm(temperature: float = 0.0, max_tokens: int = 2048, provider: Optional[str] = None):
    """
    Returns an instantiated LangChain ChatModel based on the selected provider.
    If 'provider' is None, uses the globally active provider.
    """
    use_provider = (provider or _active_provider).lower()
    
    if use_provider == "threshold":
        return None # Handled explicitly by LangChainDecisionEngine as fallback

    if use_provider == "google":
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError:
            raise RuntimeError("langchain-google-genai not installed. Run: pip install langchain-google-genai")
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY not set in .env")
        model_name = _model_for("google")
        llm = ChatGoogleGenerativeAI(model=model_name, google_api_key=api_key, temperature=temperature, max_output_tokens=min(max_tokens, 512), max_retries=0, timeout=10.0)
        logger.info(f"[LLM] Using Google Gemini: {model_name}")
        return llm

    elif use_provider == "groq":
        try:
            from langchain_groq import ChatGroq
        except ImportError:
            raise RuntimeError("langchain-groq not installed. Run: pip install langchain-groq")
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise RuntimeError("GROQ_API_KEY not set in .env")
        model_name = _model_for("groq")
        llm = ChatGroq(model_name=model_name, groq_api_key=api_key, temperature=temperature, max_tokens=max_tokens, max_retries=0)
        logger.info(f"[LLM] Using Groq: {model_name}")
        return llm

    elif use_provider == "openrouter":
        try:
            from langchain_openai import ChatOpenAI
        except ImportError:
            raise RuntimeError("langchain-openai not installed. Run: pip install langchain-openai")
        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            raise RuntimeError("OPENROUTER_API_KEY not set in .env")
        model_name = _model_for("openrouter")
        llm = ChatOpenAI(base_url="https://openrouter.ai/api/v1", api_key=api_key, model=model_name, temperature=temperature, max_tokens=max_tokens, max_retries=0)
        logger.info(f"[LLM] Using OpenRouter: {model_name}")
        return llm

    else:
        # Fallback to threshold
        logger.warning(f"[LLM] Provider {use_provider} unsupported. Falling back to threshold.")
        return None

def get_provider_info() -> dict:
    """Returns the currently active LLM provider info."""
    key_map = {
        "google":     "GEMINI_API_KEY",
        "groq":       "GROQ_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "threshold":  "always_available"
    }
    return {
        "provider": _active_provider,
        "model":    _model_for(_active_provider),
        "ready":    True if _active_provider == "threshold" else bool(os.getenv(key_map.get(_active_provider, ""), "")),
    }