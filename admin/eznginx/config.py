"""Runtime configuration for the eznginx admin container.

Secrets come from files (Docker secrets in /run/secrets), never from the image or
environment variables. Paths can be overridden with EZ_* environment variables.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional

LE_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


class ConfigError(RuntimeError):
    pass


def read_secret(name: str, secrets_dir: Optional[str] = None, min_length: int = 32) -> str:
    """Read a secret file such as /run/secrets/agent_token."""
    base = secrets_dir or os.environ.get("EZ_SECRETS_DIR", "/run/secrets")
    path = os.path.join(base, name)
    try:
        with open(path, encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError as exc:
        raise ConfigError(
            "secret %r is missing at %s; run scripts/setup.sh to create it" % (name, path)
        ) from exc
    if len(value) < min_length:
        raise ConfigError("secret %r must be at least %d characters" % (name, min_length))
    return value


def load_config(overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build the Flask config. Values in overrides win (used by tests)."""
    overrides = dict(overrides or {})
    env = os.environ
    data_dir = overrides.get("EZ_DATA_DIR", env.get("EZ_DATA_DIR", "/var/lib/eznginx"))
    cfg: Dict[str, Any] = {
        "EZ_AGENT_SOCKET": env.get("EZ_AGENT_SOCKET", "/run/eznginx/agent.sock"),
        "EZ_RELEASES_DIR": env.get("EZ_RELEASES_DIR", "/etc/eznginx/releases"),
        "EZ_CERTS_DIR": env.get("EZ_CERTS_DIR", "/etc/eznginx/certs"),
        "EZ_DATA_DIR": data_dir,
        "EZ_KEEP_RELEASES": 20,
        "EZ_NGINX_LOG_DIR": env.get("EZ_NGINX_LOG_DIR", "/var/log/nginx"),
        # ACME directory URLs; EZ_ACME_DIRECTORY_URL forces one (used with Pebble in tests).
        "EZ_ACME_DIRECTORY_URL": env.get("EZ_ACME_DIRECTORY_URL", ""),
        "EZ_ACME_CA_BUNDLE": env.get("EZ_ACME_CA_BUNDLE", ""),
        # Admin sessions
        "EZ_ADMIN_SESSION_IDLE_MINUTES": int(env.get("EZ_ADMIN_SESSION_IDLE_MINUTES", "60")),
        "EZ_ADMIN_SESSION_MAX_HOURS": int(env.get("EZ_ADMIN_SESSION_MAX_HOURS", "12")),
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + os.path.join(data_dir, "eznginx.db"),
        "SQLALCHEMY_ENGINE_OPTIONS": {"connect_args": {"timeout": 15}},
        "SESSION_COOKIE_NAME": "ez_flow",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "WTF_CSRF_TIME_LIMIT": None,  # token lives as long as the (rotated) session
        "WTF_CSRF_HEADERS": ["X-CSRFToken"],
        "MAX_CONTENT_LENGTH": 1024 * 1024,
        "RATELIMIT_HEADERS_ENABLED": False,
    }
    if "SECRET_KEY" not in overrides:
        cfg["SECRET_KEY"] = read_secret("app_secret_key")
    if "EZ_AGENT_TOKEN" not in overrides:
        cfg["EZ_AGENT_TOKEN"] = read_secret("agent_token")
    if "EZ_CREDENTIAL_PEPPER" not in overrides:
        cfg["EZ_CREDENTIAL_PEPPER"] = read_secret("credential_pepper")
    if "EZ_UPDATER_TOKEN" not in overrides:
        try:
            cfg["EZ_UPDATER_TOKEN"] = read_secret("updater_token")
        except ConfigError:  # optional: without it, in-app updates are off
            cfg["EZ_UPDATER_TOKEN"] = ""
    cfg.update(overrides)
    return cfg
