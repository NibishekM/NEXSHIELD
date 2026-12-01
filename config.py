"""NEXSHIELD application configuration and validation."""

from __future__ import annotations

import ipaddress
import os
import secrets
from typing import Type


class BaseConfig:
    """Base configuration shared across all environments."""

    APP_NAME: str = "NEXSHIELD"
    APP_SHORT_NAME: str = "NEX"
    APP_TAGLINE: str = "See beyond the surface."
    APP_SECONDARY_TAGLINE: str = "Discover. Analyze. Defend."
    APP_VERSION: str = "0.3.0-scanner"

    SECRET_KEY: str | None = (
        os.environ.get("NEXSHIELD_SECRET_KEY")
        or os.environ.get("SECRET_KEY")
    )

    DEBUG: bool = False
    TESTING: bool = False

    # Request and session hardening
    MAX_CONTENT_LENGTH: int = 1 * 1024 * 1024  # 1 MiB request size limit
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    JSON_SORT_KEYS: bool = False

    # Logging
    LOG_LEVEL: str = os.environ.get("NEXSHIELD_LOG_LEVEL", "INFO").upper()

    # Core Scanner Defaults & Hard Limits (Phase 3)
    SCAN_DEFAULT_TIMEOUT: float = 1.5
    SCAN_MAX_TIMEOUT: float = 5.0
    SCAN_MAX_CONCURRENCY: int = 20
    SCAN_MAX_PORTS: int = 100
    SCAN_MAX_DURATION_SECONDS: float = 30.0
    SCAN_MAX_BANNER_BYTES: int = 256
    SCAN_MAX_HISTORY: int = 50
    SCAN_MAX_ACTIVE_SCANS: int = 4
    SCAN_COMMON_PORTS: tuple[int, ...] = (
        21, 22, 25, 53, 80, 110, 143, 443, 587, 993, 995,
        3306, 5432, 6379, 8000, 8080, 8443,
    )

    # Restrictive Target Authorization Policy
    SCAN_ALLOWED_CIDRS: tuple[str, ...] = (
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
    SCAN_ALLOWED_HOSTNAMES: tuple[str, ...] = ("localhost",)
    SCAN_ALLOW_PRIVATE_DNS: bool = True

    @classmethod
    def validate(cls) -> None:
        """Validate critical configuration invariants."""
        if cls.MAX_CONTENT_LENGTH <= 0:
            raise ValueError("MAX_CONTENT_LENGTH must be a positive integer.")
        if cls.LOG_LEVEL not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Unsupported LOG_LEVEL: {cls.LOG_LEVEL}")
        if not (0.1 <= cls.SCAN_DEFAULT_TIMEOUT <= cls.SCAN_MAX_TIMEOUT):
            raise ValueError("SCAN_DEFAULT_TIMEOUT must be between 0.1 and SCAN_MAX_TIMEOUT.")
        if not (1 <= cls.SCAN_MAX_CONCURRENCY <= 50):
            raise ValueError("SCAN_MAX_CONCURRENCY must be between 1 and 50.")
        if not (1 <= cls.SCAN_MAX_PORTS <= 500):
            raise ValueError("SCAN_MAX_PORTS must be between 1 and 500.")
        if cls.SCAN_MAX_DURATION_SECONDS <= 0:
            raise ValueError("SCAN_MAX_DURATION_SECONDS must be positive.")
        if cls.SCAN_MAX_BANNER_BYTES <= 0:
            raise ValueError("SCAN_MAX_BANNER_BYTES must be positive.")
        if not (1 <= cls.SCAN_MAX_ACTIVE_SCANS <= 20):
            raise ValueError("SCAN_MAX_ACTIVE_SCANS must be between 1 and 20.")
        for cidr in cls.SCAN_ALLOWED_CIDRS:
            ipaddress.ip_network(cidr, strict=False)


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG: bool = True
    SECRET_KEY: str = BaseConfig.SECRET_KEY or f"dev-{secrets.token_hex(16)}"


class TestingConfig(BaseConfig):
    """Automated test suite configuration."""

    TESTING: bool = True
    DEBUG: bool = False
    SECRET_KEY: str = "nexshield-testing-ephemeral-key"
    LOG_LEVEL: str = "WARNING"
    SCAN_DEFAULT_TIMEOUT: float = 0.5
    SCAN_MAX_DURATION_SECONDS: float = 10.0


class ProductionConfig(BaseConfig):
    """Production-safe configuration defaults."""

    DEBUG: bool = False
    TESTING: bool = False
    SESSION_COOKIE_SECURE: bool = True

    @classmethod
    def validate(cls) -> None:
        super().validate()
        key = os.environ.get("NEXSHIELD_SECRET_KEY") or os.environ.get("SECRET_KEY") or cls.SECRET_KEY
        if not key or key.startswith("replace-with-"):
            raise RuntimeError(
                "ProductionConfig requires a secure NEXSHIELD_SECRET_KEY environment variable."
            )
        cls.SECRET_KEY = key


CONFIG_MAP: dict[str, Type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None) -> Type[BaseConfig]:
    """Resolve and validate the configuration class for the given environment name."""
    env_name = (config_name or os.environ.get("NEXSHIELD_ENV") or "production").strip().lower()
    config_cls = CONFIG_MAP.get(env_name)
    if config_cls is None:
        raise ValueError(f"Unknown configuration environment: {env_name!r}")
    config_cls.validate()
    return config_cls
