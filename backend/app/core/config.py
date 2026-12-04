"""Runtime configuration of the Passive Scan origin (Pydantic Settings).

Values come from ``backend/.env`` (git-ignored, local development) and from
environment variables (which win over the file, e.g. Docker/systemd injection).
Field names map case-insensitively: ``app_env`` <-> ``APP_ENV``.

The three orthogonal axes of the product are configured here and nowhere else:

1. service tier   — ``enable_t1_billing`` / ``enable_t2_monitoring`` /
                    ``enable_t3_partner_tenants`` (T0 is always on)
2. support        — ``support_level`` (S0 is always on)
3. AI inference   — ``ai_gateway_mode`` (cloud | hybrid | local)

No axis may require another axis: the flags are read but never cross-validated.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

#: ``backend/`` — ``app/`` and the git-ignored ``.env`` live side by side.
BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = BACKEND_DIR / ".env"


def _readable_env_file() -> Path | None:
    """``.env`` only when this process is allowed to read it.

    Production injects configuration as environment variables (Docker/systemd
    ``env_file``, ``/etc/secrets``) and a hardened ``.env`` may belong to another
    user. An unreadable file must never prevent the app from starting, so it is
    simply ignored — environment variables still win and remain the source of
    truth. The file's contents are never inspected here, only its readability.
    """
    try:
        return ENV_FILE if ENV_FILE.is_file() and os.access(ENV_FILE, os.R_OK) else None
    except OSError:  # pragma: no cover - defensive, stat failure is not fatal
        return None


#: Optional absolute path to the repository's ``shared/`` directory.
SHARED_DIR_ENV = "SHARED_DIR"


def resolve_shared_dir() -> Path:
    """Locate ``shared/`` (JSON Schemas + rule dictionary) on host *and* in Docker.

    ``Path(__file__).parents[N]`` is layout-dependent: in a source checkout
    ``app/core/config.py`` sits at ``<repo>/backend/app/core/config.py`` (so
    ``<repo>/shared``), while the image has ``WORKDIR /app`` with ``COPY app ./app``
    — ``/app/app/core/config.py`` — where a fixed index would resolve to
    ``/shared`` instead of the bind-mounted ``/app/shared``.

    ``SHARED_DIR`` wins when it points at an existing directory; otherwise the
    parents of this file are probed from nearest to farthest, which yields
    ``<repo>/shared`` on the host and ``/app/shared`` inside the container.
    """
    searched: list[Path] = []

    override = os.environ.get(SHARED_DIR_ENV, "").strip()
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_dir():
            return candidate
        searched.append(candidate)

    for parent in Path(__file__).resolve().parents:
        candidate = parent / "shared"
        if candidate.is_dir():
            return candidate
        searched.append(candidate)

    raise FileNotFoundError(
        f"{SHARED_DIR_ENV} is unset and no 'shared/' directory was found; "
        "mount it read-only (e.g. ../shared:/app/shared:ro) or set "
        f"{SHARED_DIR_ENV}. Searched: " + ", ".join(str(path) for path in searched)
    )

AppEnv = Literal["development", "staging", "production", "test"]
SupportLevel = Literal["S0", "S1", "S2", "S3"]
AIGatewayMode = Literal["cloud", "hybrid", "local"]

#: Tier -> feature-flag field. ``None`` means "always available" (T0).
TIER_FLAGS: dict[str, str | None] = {
    "T0": None,
    "T1": "enable_t1_billing",
    "T2": "enable_t2_monitoring",
    "T3": "enable_t3_partner_tenants",
}

#: Support channels, escalation order. Enabling SN enables S0..SN.
SUPPORT_LEVELS: tuple[str, ...] = ("S0", "S1", "S2", "S3")


class Settings(BaseSettings):
    """All runtime knobs of the API and of the ARQ worker."""

    model_config = SettingsConfigDict(
        env_file=_readable_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        frozen=True,
    )

    # --- runtime ----------------------------------------------------------
    app_env: AppEnv = "development"
    redis_url: str = "redis://127.0.0.1:6379/0"
    worker_concurrency: int = Field(default=5, ge=1, le=64)
    internal_api_secret: str = Field(default="", repr=False)
    #: Wall-clock budget of one live scan: DNS 4s + HTTP 5s + TLS 5s run
    #: concurrently, and the well-known probes are gathered, so 60s leaves room
    #: for a slow target without ARQ killing the job.
    scan_timeout_seconds: int = Field(default=60, ge=1, le=300)
    result_ttl_seconds: int = Field(default=3600, ge=60, le=604_800)
    #: Production runs the real 20-check engine (``False``). Tests flip this to
    #: ``True`` to run the deterministic mock scanner without network access.
    use_mock_scanner: bool = False
    #: Real passive probes (DNS + one HTTPS GET + TLS handshake) in the worker.
    #: Offline environments (CI, air-gapped demos) set ``PASSIVE_LOOKUPS_ENABLED=false``
    #: to run on the fixed fixture profile instead. Never a synthetic per-domain
    #: profile: the fixture is constant and marked ``source="fixture"``.
    passive_lookups_enabled: bool = True

    # --- axis 1: service tiers (all off by default: T0 only) --------------
    enable_t1_billing: bool = False
    enable_t2_monitoring: bool = False
    enable_t3_partner_tenants: bool = False

    # --- axis 2: support --------------------------------------------------
    support_level: SupportLevel = "S0"

    # --- axis 3: AI gateway (off the scan path) ---------------------------
    ai_gateway_mode: AIGatewayMode = "cloud"
    cloud_ai_base_url: str = ""
    cloud_ai_api_key: str = Field(default="", repr=False)
    local_ai_base_url: str = ""
    ai_fallback_to_cloud: bool = True
    local_ai_timeout_ms: int = Field(default=15_000, ge=100, le=120_000)

    @property
    def is_test(self) -> bool:
        return self.app_env == "test"

    def tier_enabled(self, tier: str) -> bool:
        """True when ``tier`` may be requested (unknown tiers are never enabled)."""
        normalised = str(tier).upper()
        if normalised not in TIER_FLAGS:
            return False
        flag = TIER_FLAGS[normalised]
        return True if flag is None else bool(getattr(self, flag))

    def support_channels(self) -> dict[str, bool]:
        """Channels reachable at the configured ``support_level`` (never leaks AI config)."""
        active = SUPPORT_LEVELS.index(self.support_level)
        return {level: index <= active for index, level in enumerate(SUPPORT_LEVELS)}

    def capabilities(self) -> dict[str, Any]:
        """Public view of the three axes. Contains booleans only — never a secret."""
        return {
            "app_env": self.app_env,
            "tiers": {tier: self.tier_enabled(tier) for tier in TIER_FLAGS},
            "support": {"level": self.support_level, "channels": self.support_channels()},
            "ai_gateway": {
                "mode": self.ai_gateway_mode,
                "cloud_configured": bool(self.cloud_ai_base_url),
                "local_configured": bool(self.local_ai_base_url),
                "fallback_to_cloud": self.ai_fallback_to_cloud,
                "local_ai_timeout_ms": self.local_ai_timeout_ms,
            },
            "scan": {
                "scan_timeout_seconds": self.scan_timeout_seconds,
                "result_ttl_seconds": self.result_ttl_seconds,
                "worker_concurrency": self.worker_concurrency,
            },
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide singleton; tests call ``get_settings.cache_clear()`` when needed."""
    return Settings()
