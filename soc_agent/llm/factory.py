"""Pick LLM implementation from Settings."""

from __future__ import annotations

from soc_agent.config.settings import LLMBackend, Settings
from soc_agent.llm.base import LLMChatClient
from soc_agent.llm.gemini_client import GeminiClient
from soc_agent.llm.groq_client import GroqClient
from soc_agent.llm.ollama_client import OllamaClient


def create_llm_chat_client(settings: Settings) -> LLMChatClient:
    if settings.llm_backend == LLMBackend.gemini:
        return GeminiClient(settings)
    if settings.llm_backend == LLMBackend.groq:
        return GroqClient(settings)
    return OllamaClient(settings)
