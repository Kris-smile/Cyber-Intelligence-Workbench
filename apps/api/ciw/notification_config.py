"""Fixed deployment destinations and the two independent directions of authentication."""
from functools import lru_cache
import hashlib
import hmac
import re
from urllib.parse import urlsplit

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class NotificationSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CIW_")
    n8n_worker_key_present: str = ""
    n8n_webhook_url: str = ""
    n8n_outbound_secret: SecretStr | None = None
    n8n_callback_secret: SecretStr | None = None
    public_base_url: str = ""


@lru_cache
def configuration():
    return NotificationSettings()


def secret_key(value):
    if value:
        key = value.get_secret_value().encode()
        if len(key) >= 32:
            return key
    return None


def valid_url(value, *, internal=False):
    if not value.isascii() or any(c.isspace() or ord(c) < 32 or c == chr(92) for c in value):
        return False
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    allowed_http = {"localhost", "127.0.0.1", "::1"}
    if internal:
        allowed_http.add("n8n")
    return (bool(parts.hostname) and not (parts.username or parts.password or parts.query or parts.fragment)
            and (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in allowed_http)))


def callback_configured():
    return bool(secret_key(configuration().n8n_callback_secret))


def delivery_configured():
    cfg = configuration()
    return bool(callback_configured() and (cfg.n8n_worker_key_present == "1" or secret_key(cfg.n8n_outbound_secret))
                and valid_url(cfg.n8n_webhook_url, internal=True)
                and (not cfg.public_base_url or valid_url(cfg.public_base_url)))


def outbound_configured():
    cfg = configuration()
    return bool(secret_key(cfg.n8n_outbound_secret) and valid_url(cfg.n8n_webhook_url, internal=True)
                and (not cfg.public_base_url or valid_url(cfg.public_base_url)))


def sign(key, stamp, body):
    return hmac.new(key, stamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def verified(key, stamp, signature, body, now):
    if not key or not re.fullmatch(r"[0-9]{1,12}", stamp) or abs(now - int(stamp)) > 300:
        return False
    return re.fullmatch("[0-9a-f]{64}", signature) and hmac.compare_digest(signature, sign(key, stamp, body))
