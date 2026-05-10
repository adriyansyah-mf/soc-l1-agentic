"""Typed configuration via environment variables and optional .env file."""

from __future__ import annotations

import os
from enum import Enum
from pathlib import Path

from pydantic import Field, HttpUrl, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _candidate_project_root() -> Path | None:
    """When running from editable checkout, locate repo dir (contains pyproject.toml)."""
    here = Path(__file__).resolve().parent  # .../soc_agent/config
    root = here.parent.parent
    if (root / "pyproject.toml").is_file() and (root / "soc_agent").is_dir():
        return root
    return None


def _resolve_dotenv_path() -> Path | None:
    """
    Locate `.env`:
    1) SOC_AGENT_ENV_FILE — explicit path (highest precedence)
    2) `./.env` relative to cwd when present — operator-local override
    3) `soc-agent/.env` beside this checkout — allows running CLI from any cwd (e.g. ~/go/bin)
    """
    explicit = os.environ.get("SOC_AGENT_ENV_FILE", "").strip()
    if explicit:
        candidate = Path(explicit).expanduser()
        return candidate if candidate.is_file() else None
    cwd_file = Path.cwd() / ".env"
    if cwd_file.is_file():
        return cwd_file
    proj = _candidate_project_root()
    if proj is not None:
        fallback = proj / ".env"
        if fallback.is_file():
            return fallback
    return None


_DOTENV_PATH = _resolve_dotenv_path()


class WazuhBackend(str, Enum):
    """How to fetch normalized alerts (legacy; use with :class:`SiemConnector`)."""

    indexer = "indexer"  # OpenSearch / Wazuh Indexer
    manager_events = "manager_events"  # Experimental: manager API if available
    mock = "mock"


class SiemConnector(str, Enum):
    """Which alert-ingestion backend implements :class:`soc_agent.siem.protocol.AlertSource`."""

    wazuh = "wazuh"  # Wazuh indexer (or mock) via :class:`soc_agent.wazuh.client.WazuhClient`
    opensearch = (
        "opensearch"  # Generic OpenSearch/Elasticsearch index (SIEM_* env) — Wazuh-shaped or ECS
    )


class TicketingPlatform(str, Enum):
    """Case management / SIRP integration."""

    sirpnexus = "sirpnexus"  # SIRPNexus gateway (:class:`soc_agent.sirpnexus.client.SIRPNexusClient`)
    none = "none"  # Disable outbound ticketing


class LLMBackend(str, Enum):
    """Which LLM stack answers triage/investigator prompts."""

    ollama = "ollama"
    gemini = "gemini"
    groq = "groq"


class SIRPNexusCaseMode(str, Enum):
    """How to open a case ticket against the deployed SIRPNexus / gateway."""

    cases_from_alert = "cases_from_alert"  # POST …/cases/cases/from-alert + JSON body
    alert_escalate = "alert_escalate"  # POST /…/alerts/alerts/{id}/escalate (many UIs)
    cases_create = "cases_create"  # POST /…/cases/cases (UI-style manual create JSON)


class SIRPNexusJWTDelivery(str, Enum):
    """Match how the gateway expects the session JWT (browser often uses cookie only)."""

    bearer = "bearer"
    cookie = "cookie"  # Cookie: sirp_token=<jwt>
    both = "both"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_DOTENV_PATH,
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    log_level: str = Field(default="INFO", alias="SOC_AGENT_LOG_LEVEL")
    session_advice_on_exit: bool = Field(
        default=True,
        alias="SOC_SESSION_ADVICE_ON_EXIT",
        description="After watch/operator stops, print heuristic tuning / ops recommendations (no extra LLM).",
    )

    # SIEM / alert source (internal model is always :class:`~soc_agent.models.alerts.NormalizedAlert`)
    siem_connector: SiemConnector = Field(default=SiemConnector.wazuh, alias="SOC_SIEM_CONNECTOR")
    siem_opensearch_url: HttpUrl | None = Field(default=None, alias="SIEM_OPENSEARCH_URL")
    siem_opensearch_user: str = Field(default="", alias="SIEM_OPENSEARCH_USER")
    siem_opensearch_password: SecretStr = Field(
        default=SecretStr(""),
        alias="SIEM_OPENSEARCH_PASSWORD",
    )
    siem_alerts_index: str = Field(default="wazuh-alerts-*", alias="SIEM_ALERTS_INDEX")
    siem_timestamp_field: str = Field(default="@timestamp", alias="SIEM_TIMESTAMP_FIELD")
    siem_rule_id_field: str = Field(default="rule.id", alias="SIEM_RULE_ID_FIELD")
    # Comma-separated OpenSearch field paths for host filter (tried as match_phrase + .keyword)
    siem_hostname_fields: str = Field(default="agent.name,host.name", alias="SIEM_HOSTNAME_FIELDS")
    siem_document_profile: str = Field(
        default="wazuh",
        alias="SIEM_DOCUMENT_PROFILE",
        description="Document parser: wazuh (Wazuh-shaped _source) | ecs (Elastic Common Schema lite)",
    )

    # Wazuh (when SOC_SIEM_CONNECTOR=wazuh or default)
    wazuh_backend: WazuhBackend = Field(default=WazuhBackend.mock, alias="WAZUH_BACKEND")
    wazuh_api_url: HttpUrl = Field(
        default="https://localhost:55000",
        alias="WAZUH_URL",
    )
    wazuh_api_user: str = Field(default="wazuh-wui", alias="WAZUH_USER")
    wazuh_api_password: SecretStr = Field(default=SecretStr("changeme"), alias="WAZUH_PASSWORD")
    wazuh_indexer_url: HttpUrl | None = Field(default=None, alias="WAZUH_INDEXER_URL")
    wazuh_indexer_user: str = Field(default="admin", alias="WAZUH_INDEXER_USER")
    wazuh_indexer_password: SecretStr = Field(
        default=SecretStr("changeme"),
        alias="WAZUH_INDEXER_PASSWORD",
    )
    wazuh_alerts_index_pattern: str = Field(default="wazuh-alerts-*", alias="WAZUH_ALERTS_INDEX")
    wazuh_indexer_timeout_seconds: float = Field(
        default=90.0,
        ge=5.0,
        le=600.0,
        alias="WAZUH_INDEXER_TIMEOUT_SECONDS",
        description="HTTP timeout for Wazuh Indexer/OpenSearch _search (connect + read)",
    )

    # IOC hunt in SIEM index (bounded time window + structured bool query — no wildcards from user)
    siem_ioc_search_max_size: int = Field(
        default=50,
        ge=1,
        le=200,
        alias="SIEM_IOC_SEARCH_MAX_SIZE",
    )
    siem_ioc_search_lookback_hours: float = Field(
        default=168.0,
        ge=1.0,
        le=720.0,
        alias="SIEM_IOC_SEARCH_LOOKBACK_HOURS",
        description="Default lookback when --since-hours not passed (caps index scan cost).",
    )
    siem_ioc_search_full_log: bool = Field(
        default=True,
        alias="SIEM_IOC_SEARCH_FULL_LOG",
        description="Add match_phrase on full_log/message (noisier but catches IOC only in raw text).",
    )

    # LLM
    llm_backend: LLMBackend = Field(default=LLMBackend.ollama, alias="SOC_LLM_BACKEND")
    ollama_url: HttpUrl = Field(default="http://127.0.0.1:11434", alias="OLLAMA_URL")
    ollama_model: str = Field(default="qwen2.5:latest", alias="OLLAMA_MODEL")
    ollama_timeout_seconds: float = Field(default=120.0, alias="OLLAMA_TIMEOUT_SECONDS")
    ollama_stream_chunks: bool = Field(default=True, alias="OLLAMA_STREAM")

    gemini_api_key: SecretStr | None = Field(default=None, alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-2.0-flash", alias="GEMINI_MODEL")
    gemini_timeout_seconds: float = Field(default=120.0, alias="GEMINI_TIMEOUT_SECONDS")
    gemini_api_base: HttpUrl | str = Field(
        default="https://generativelanguage.googleapis.com/v1beta",
        alias="GEMINI_API_BASE",
    )

    groq_api_key: SecretStr | None = Field(default=None, alias="GROQ_API_KEY")
    groq_model: str = Field(default="llama-3.3-70b-versatile", alias="GROQ_MODEL")
    groq_timeout_seconds: float = Field(default=120.0, alias="GROQ_TIMEOUT_SECONDS")
    groq_api_base: HttpUrl | str = Field(
        default="https://api.groq.com/openai/v1",
        alias="GROQ_API_BASE",
    )

    # Ticketing / SIRP (pluggable — see :mod:`soc_agent.ticketing.factory`)
    ticketing_platform: TicketingPlatform = Field(
        default=TicketingPlatform.sirpnexus,
        alias="SOC_TICKETING_PLATFORM",
        description="sirpnexus | none — extensible for additional SIRP/ITSM adapters",
    )

    # SIRPNexus (API Gateway)
    sirpnexus_base_url: HttpUrl = Field(
        default="http://localhost:8000",
        alias="SIRPNEXUS_URL",
    )
    sirpnexus_jwt: SecretStr | None = Field(default=None, alias="SIRPNEXUS_JWT")
    sirpnexus_internal_token: SecretStr | None = Field(
        default=None,
        alias="SIRPNEXUS_INTERNAL_TOKEN",
    )
    sirpnexus_case_mode: SIRPNexusCaseMode = Field(
        default=SIRPNexusCaseMode.cases_from_alert,
        alias="SIRPNEXUS_CASE_MODE",
        description="cases_create | cases_from_alert | alert_escalate — see README",
    )
    sirpnexus_alerts_api_prefix: str = Field(
        default="",
        alias="SIRPNEXUS_ALERTS_PREFIX",
        description=(
            "Gateway path prefix without slashes, e.g. sirp-api → /sirp-api/cases/cases … ; "
            "empty = bare /cases/… (legacy gateways)"
        ),
    )
    sirpnexus_jwt_delivery: SIRPNexusJWTDelivery = Field(
        default=SIRPNexusJWTDelivery.bearer,
        alias="SIRPNEXUS_JWT_DELIVERY",
        description="bearer | cookie | both — browsers often use cookie sirp_token only",
    )
    sirpnexus_case_initial_tasks: bool = Field(
        default=True,
        alias="SIRPNEXUS_CASE_INITIAL_TASKS",
        description="After create case (when case id returned), POST …/cases/cases/{id}/tasks",
    )
    sirpnexus_case_initial_task_titles: str = Field(
        default="Investigasi",
        alias="SIRPNEXUS_CASE_INITIAL_TASK_TITLES",
        description="Pipe-separated task titles (e.g. Investigasi|Paket bukti)",
    )

    # Threat intel
    abuseipdb_api_key: SecretStr | None = Field(default=None, alias="ABUSEIPDB_API_KEY")
    virustotal_api_key: SecretStr | None = Field(default=None, alias="VIRUSTOTAL_API_KEY")
    otx_api_key: SecretStr | None = Field(default=None, alias="OTX_API_KEY")
    whois_rdap_timeout_seconds: float = Field(
        default=28.0,
        ge=5.0,
        le=180.0,
        alias="WHOIS_RDAP_TIMEOUT_SECONDS",
    )
    geoip_internal_isp_keywords: str = Field(
        default="",
        alias="SOC_GEOIP_INTERNAL_ISP",
        description=(
            "Comma/pipe-separated ISP substrings from GeoIP; matching bullets are tagged org-internal "
            "and get triage hints (corporate carrier / known ASN-of-record)"
        ),
    )

    # SearXNG (optional JSON meta-search context for enrichment)
    searxng_base_url: HttpUrl | None = Field(default=None, alias="SEARXNG_URL")
    searxng_enrich_alerts: bool = Field(
        default=False,
        alias="SEARXNG_ENRICH_ALERTS",
        description="Attach top SearXNG hits (JSON API) into TI bullets for eligible alerts",
    )
    searxng_min_alert_severity: str = Field(
        default="medium",
        alias="SEARXNG_MIN_SEVERITY",
        description="minimum SIEM severity to call SearXNG",
    )
    searxng_timeout_seconds: float = Field(default=18.0, ge=2.0, le=180.0, alias="SEARXNG_TIMEOUT_SECONDS")
    searxng_http_user_agent: str | None = Field(
        default=None,
        alias="SEARXNG_USER_AGENT",
        description='Optional User-Agent for SearXNG (bot detection); default mimics a common browser',
    )
    searxng_max_results: int = Field(default=5, ge=1, le=15, alias="SEARXNG_MAX_RESULTS")
    searxng_max_query_chars: int = Field(default=480, ge=10, le=1500)
    searxng_max_answer_chars: int = Field(default=2800, ge=200, le=20000)

    searxng_fetch_pages: bool = Field(
        default=False,
        alias="SOC_SEARXNG_FETCH_PAGES",
        description="GET first SearXNG result URLs; strip HTML to text for LLM (optional, SSRF-guarded)",
    )
    searxng_fetch_max_urls: int = Field(default=2, ge=0, le=6, alias="SOC_SEARXNG_FETCH_MAX_URLS")
    searxng_fetch_max_chars: int = Field(default=2400, ge=400, le=15000, alias="SOC_SEARXNG_FETCH_MAX_CHARS")
    searxng_fetch_timeout_seconds: float = Field(
        default=12.0,
        ge=3.0,
        le=60.0,
        alias="SOC_SEARXNG_FETCH_TIMEOUT_SECONDS",
    )

    searxng_compose_path: Path | None = Field(default=None, alias="SOC_AGENT_SEARXNG_COMPOSE")
    searxng_compose_auto: bool = Field(
        default=False,
        alias="SOC_SEARXNG_COMPOSE_AUTO",
        description="Attempt ``docker compose up -d`` for SearXNG at operator bootstrap",
    )
    alert_search_keywords_llm: bool = Field(
        default=False,
        alias="SOC_ALERT_SEARCH_KEYWORDS_LLM",
        description="Ask the LLM for a short SearXNG query before TI (needs SearXNG enabled)",
    )

    # Operational
    poll_interval_seconds: float = Field(default=15.0, alias="SOC_POLL_INTERVAL_SECONDS")
    severity_threshold: str = Field(default="medium", alias="SOC_SEVERITY_THRESHOLD")
    auto_ticket_on_watch: bool = Field(default=False, alias="SOC_WATCH_AUTO_TICKET")

    operator_auto_ticket: bool = Field(default=False, alias="SOC_OPERATOR_AUTO_TICKET")
    operator_ticket_min_severity: str = Field(
        default="high",
        alias="SOC_OPERATOR_TICKET_MIN_SEVERITY",
        description="low|medium|high|critical minimum AI severity for auto-case policy",
    )
    operator_ticket_max_fp_probability: float = Field(
        default=0.52,
        ge=0.0,
        le=1.0,
        alias="SOC_OPERATOR_TICKET_MAX_FP_PROBABILITY",
    )
    operator_alert_batch_size: int = Field(
        default=40,
        ge=1,
        le=500,
        alias="SOC_OPERATOR_ALERT_BATCH_SIZE",
    )
    operator_prefetch_seen: int = Field(
        default=200,
        ge=0,
        le=10_000,
        alias="SOC_OPERATOR_PREFETCH_SEEN",
    )
    operator_enable_narration: bool = Field(
        default=False,
        alias="SOC_OPERATOR_NARRATE_LLM",
    )
    operator_enrich_min_severity: str = Field(
        default="medium",
        alias="SOC_OPERATOR_ENRICH_MIN_SEVERITY",
        description="low|medium|high|critical — SIEM/rule severity floor for external TI + LLM triage",
    )

    database_path: Path = Field(default=Path(".soc_agent_memory.sqlite"), alias="SOC_AGENT_DB")

    learning_in_triage: bool = Field(
        default=True,
        alias="SOC_LEARNING_IN_TRIAGE",
        description="Inject prior analyst verdicts (SQLite) into LLM triage prompts",
    )
    learning_max_hints: int = Field(default=6, ge=0, le=25, alias="SOC_LEARNING_MAX_HINTS")

    # HTTP
    http_verify_tls: bool = Field(default=True, alias="HTTP_VERIFY_TLS")

    @field_validator(
        "http_verify_tls",
        "searxng_enrich_alerts",
        "searxng_compose_auto",
        "alert_search_keywords_llm",
        "auto_ticket_on_watch",
        "operator_auto_ticket",
        "operator_enable_narration",
        "sirpnexus_case_initial_tasks",
        "learning_in_triage",
        "searxng_fetch_pages",
        mode="before",
    )
    @classmethod
    def _coerce_env_bool(cls, v: object) -> object:
        """Accept common .env typos (e.g. ``tru``) and yes/no variants."""
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, str):
            t = v.strip().lower()
            if t in {"", "0", "false", "no", "off", "n", "disable"}:
                return False
            if t in {"1", "true", "yes", "on", "y", "enable"}:
                return True
            if t.startswith("tru") and len(t) <= 5:
                return True
            if t.startswith("fal") and len(t) <= 6:
                return False
        return v

    @field_validator(
        "operator_ticket_min_severity",
        "operator_enrich_min_severity",
        "searxng_min_alert_severity",
        mode="before",
    )
    @classmethod
    def _norm_op_severity_tiers(cls, v: object) -> str:
        if not isinstance(v, str):
            raise TypeError("severity tier must be a string")
        s = v.strip().lower()
        if s not in {"low", "medium", "high", "critical"}:
            raise ValueError("severity tier must be low|medium|high|critical")
        return s

    @property
    def triage_severity_order(self) -> dict[str, int]:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}

    @field_validator("siem_connector", mode="before")
    @classmethod
    def _norm_siem_connector(cls, v: object) -> object:
        if isinstance(v, SiemConnector):
            return v
        if not isinstance(v, str):
            return v
        s = v.strip().lower()
        aliases = {
            "elastic": SiemConnector.opensearch,
            "elasticsearch": SiemConnector.opensearch,
            "wazuh": SiemConnector.wazuh,
        }
        return aliases.get(s, v)

    @field_validator("ticketing_platform", mode="before")
    @classmethod
    def _norm_ticketing_platform(cls, v: object) -> object:
        if isinstance(v, TicketingPlatform):
            return v
        if not isinstance(v, str):
            return v
        s = v.strip().lower().replace("-", "_")
        aliases = {
            "sirpnexus": TicketingPlatform.sirpnexus,
            "sirp": TicketingPlatform.sirpnexus,
            "nexus": TicketingPlatform.sirpnexus,
            "none": TicketingPlatform.none,
            "off": TicketingPlatform.none,
            "disabled": TicketingPlatform.none,
        }
        return aliases.get(s, v)

    @field_validator("siem_document_profile", mode="before")
    @classmethod
    def _norm_siem_document_profile(cls, v: object) -> str:
        if not isinstance(v, str):
            return "wazuh"
        s = v.strip().lower()
        if s not in {"wazuh", "ecs"}:
            raise ValueError("SIEM_DOCUMENT_PROFILE must be wazuh|ecs")
        return s

    @field_validator("llm_backend", mode="before")
    @classmethod
    def _norm_llm_backend(cls, v: object) -> LLMBackend:
        if isinstance(v, LLMBackend):
            return v
        if not isinstance(v, str):
            raise TypeError("SOC_LLM_BACKEND must be ollama|gemini|groq")
        s = v.strip().lower()
        if s == "ollama":
            return LLMBackend.ollama
        if s == "gemini":
            return LLMBackend.gemini
        if s == "groq":
            return LLMBackend.groq
        raise ValueError("SOC_LLM_BACKEND must be ollama|gemini|groq")

    @staticmethod
    def _secret_nonempty(secret: SecretStr | None) -> bool:
        if secret is None:
            return False
        return bool(secret.get_secret_value().strip())

    @field_validator("sirpnexus_alerts_api_prefix", mode="before")
    @classmethod
    def _norm_alerts_prefix(cls, v: object) -> str:
        if not isinstance(v, str):
            return ""
        trimmed = "/".join(
            seg for seg in v.replace("\\", "/").strip("/").split("/") if seg.strip()
        )
        return trimmed

    @field_validator("sirpnexus_case_mode", mode="before")
    @classmethod
    def _norm_sirpnexus_case_mode(cls, v: object) -> object:
        if isinstance(v, SIRPNexusCaseMode):
            return v
        if not isinstance(v, str):
            return v
        s = v.strip().lower().replace("-", "_")
        aliases = {
            "cases_from_alert": SIRPNexusCaseMode.cases_from_alert,
            "from_alert": SIRPNexusCaseMode.cases_from_alert,
            "alert_escalate": SIRPNexusCaseMode.alert_escalate,
            "escalate": SIRPNexusCaseMode.alert_escalate,
            "sirp_escalate": SIRPNexusCaseMode.alert_escalate,
            "cases_create": SIRPNexusCaseMode.cases_create,
            "post_cases": SIRPNexusCaseMode.cases_create,
            "cases_post": SIRPNexusCaseMode.cases_create,
            "sirp_cases": SIRPNexusCaseMode.cases_create,
        }
        return aliases.get(s, v)

    @field_validator("sirpnexus_jwt_delivery", mode="before")
    @classmethod
    def _norm_sirpnexus_jwt_delivery(cls, v: object) -> object:
        if isinstance(v, SIRPNexusJWTDelivery):
            return v
        if not isinstance(v, str):
            return v
        s = v.strip().lower()
        aliases = {
            "bearer": SIRPNexusJWTDelivery.bearer,
            "cookie": SIRPNexusJWTDelivery.cookie,
            "sirp_token": SIRPNexusJWTDelivery.cookie,
            "browser": SIRPNexusJWTDelivery.cookie,
            "both": SIRPNexusJWTDelivery.both,
        }
        return aliases.get(s, v)

    @model_validator(mode="after")
    def _anchor_relative_database_path(self) -> Settings:
        """
        Relative ``SOC_AGENT_DB`` is resolved against the loaded ``.env`` directory,
        then the checkout root (``pyproject.toml``), then :func:`Path.cwd`.
        Avoids ``unable to open database file`` when the CLI is invoked from a
        parent folder that is not writable.
        """
        p = self.database_path
        if p.is_absolute():
            return self
        if _DOTENV_PATH is not None:
            base = _DOTENV_PATH.expanduser().resolve().parent
        else:
            root = _candidate_project_root()
            base = root.resolve() if root is not None else Path.cwd().resolve()
        object.__setattr__(self, "database_path", (base / p).resolve())
        return self

    @model_validator(mode="after")
    def _llm_credentials(self) -> Settings:
        if self.llm_backend == LLMBackend.gemini and not self._secret_nonempty(self.gemini_api_key):
            raise ValueError("GEMINI_API_KEY required when SOC_LLM_BACKEND=gemini")
        if self.llm_backend == LLMBackend.groq and not self._secret_nonempty(self.groq_api_key):
            raise ValueError("GROQ_API_KEY required when SOC_LLM_BACKEND=groq")
        return self


def load_settings() -> Settings:
    return Settings()
