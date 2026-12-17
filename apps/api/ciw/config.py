from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from redis import Redis
from sqlalchemy import URL, create_engine


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CIW_")

    db_host: str = "localhost"
    db_port: int = 5432
    db_password: str
    db_user: str = "ciw"
    db_name: str = "ciw"
    redis_url: str = "redis://localhost:6379/0"
    broker_url: str = "redis://localhost:6379/1"
    web_origin: str = "http://localhost:5173,http://localhost:8000"
    cookie_secure: bool = False
    intel_auto_sync: bool = False
    ai_enabled: bool = False
    ai_endpoint: str = ""
    ai_model: str = ""
    ai_api_key: SecretStr | None = None


@lru_cache
def settings() -> Settings:
    return Settings()


@lru_cache
def engine():
    cfg = settings()
    return create_engine(
        URL.create("postgresql+psycopg", username=cfg.db_user, password=cfg.db_password,
                   host=cfg.db_host, port=cfg.db_port, database=cfg.db_name),
        pool_pre_ping=True,
        connect_args={"connect_timeout": 3},
    )


@lru_cache
def cache() -> Redis:
    return Redis.from_url(settings().redis_url, decode_responses=True, socket_timeout=2)
