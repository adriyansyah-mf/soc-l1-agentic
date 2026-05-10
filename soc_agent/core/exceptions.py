"""Application-specific exceptions."""


class SOCAgentError(Exception):
    """Base error for soc-agent."""

    def __init__(self, message: str, *, details: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


class ConfigurationError(SOCAgentError):
    """Invalid or missing configuration."""


class SiemAPIError(SOCAgentError):
    """SIEM / alert-source HTTP or query failure (Wazuh indexer, OpenSearch, etc.)."""


class IocSearchError(SiemAPIError):
    """Invalid IOC input or unusable IOC query constraints."""


class WazuhAPIError(SiemAPIError):
    """Wazuh API or indexer communication failure."""


class OllamaError(SOCAgentError):
    """Ollama API failure."""


class GeminiError(SOCAgentError):
    """Google Gemini API failure."""


class GroqError(SOCAgentError):
    """Groq Cloud LLM API failure."""

    def __init__(
        self,
        message: str,
        *,
        details: str | None = None,
        retry_after_s: float | None = None,
    ) -> None:
        super().__init__(message, details=details)
        self.retry_after_s = retry_after_s


class TriageValidationError(SOCAgentError):
    """LLM output failed Pydantic validation or schema rules."""


class ThreatIntelError(SOCAgentError):
    """Threat intelligence provider failure."""


class SIRPNexusError(SOCAgentError):
    """SIRPNexus / API gateway failure."""


class TicketingError(SOCAgentError):
    """Case / ticketing integration failure (generic SIRP or ITSM adapter)."""
