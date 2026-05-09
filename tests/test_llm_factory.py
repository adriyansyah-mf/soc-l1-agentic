"""LLM backend selection."""

from unittest.mock import MagicMock

from soc_agent.config.settings import LLMBackend
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.llm.gemini_client import GeminiClient
from soc_agent.llm.groq_client import GroqClient
from soc_agent.llm.ollama_client import OllamaClient


def test_factory_picks_ollama():
    s = MagicMock()
    s.llm_backend = LLMBackend.ollama
    assert isinstance(create_llm_chat_client(s), OllamaClient)


def test_factory_picks_gemini_when_backend_set():
    s = MagicMock()
    s.llm_backend = LLMBackend.gemini
    assert isinstance(create_llm_chat_client(s), GeminiClient)


def test_factory_picks_groq_when_backend_set():
    s = MagicMock()
    s.llm_backend = LLMBackend.groq
    assert isinstance(create_llm_chat_client(s), GroqClient)
