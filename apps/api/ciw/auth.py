import hashlib
import json
import secrets
import time
from hmac import compare_digest
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select

from ciw.config import cache, engine, settings
from ciw.schema import users

COOKIE = "ciw_session"
IDLE_SECONDS = 30 * 60
MAX_SECONDS = 12 * 60 * 60
hasher = PasswordHasher()
dummy_hash = hasher.hash(secrets.token_urlsafe(32))

TOKEN_BUCKET = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
local capacity = tonumber(ARGV[1])
local period = tonumber(ARGV[2])
local previous = redis.call('HMGET', KEYS[1], 'tokens', 'updated')
local tokens = math.min(capacity, (tonumber(previous[1]) or capacity)
    + math.max(0, now - (tonumber(previous[2]) or now)) * capacity / period)
local wait = 0
if tokens >= 1 then
    tokens = tokens - 1
else
    wait = math.ceil((1 - tokens) * period / capacity)
end
redis.call('HSET', KEYS[1], 'tokens', tokens, 'updated', now)
redis.call('EXPIRE', KEYS[1], period * 2)
return wait
"""


def limit(scope: str, key: str, capacity: int, period: int = 60):
    digest = hashlib.sha256(key.encode()).hexdigest()
    wait = cache().eval(TOKEN_BUCKET, 1, f"ciw:limit:{scope}:{digest}", capacity, period)
    if wait:
        raise HTTPException(429, "rate_limited", headers={"Retry-After": str(wait)})


def session_key(token: str) -> str:
    return "ciw:session:" + hashlib.sha256(token.encode()).hexdigest()


def ip_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def verify_origin(request: Request):
    origins = {item.strip() for item in settings().web_origin.split(",")}
    if request.headers.get("origin") not in origins:
        raise HTTPException(403, "invalid_origin")


def authenticate(login: str, password: str):
    with engine().connect() as connection:
        user = connection.execute(select(users).where(users.c.login_key == login)).mappings().one_or_none()
    password_hash = user["password_hash"] if user and user["active"] else dummy_hash
    try:
        hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return None
    return user if user and user["active"] else None


def create_session(user):
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    record = {"user_id": str(user["id"]), "csrf": csrf, "expires": int(time.time()) + MAX_SECONDS}
    cache().set(session_key(token), json.dumps(record), ex=IDLE_SECONDS)
    return token, csrf


def current_session(request: Request):
    from uuid import UUID

    token = request.cookies.get(COOKIE)
    if not token or len(token) > 64:
        raise HTTPException(401, "session_required")
    key = session_key(token)
    value = cache().get(key)
    if value is None:
        raise HTTPException(401, "session_required")
    session = json.loads(value)
    remaining = session["expires"] - int(time.time())
    if remaining <= 0:
        raise HTTPException(401, "session_expired")
    limit("user", session["user_id"], 120)
    with engine().connect() as connection:
        user = connection.execute(
            select(users).where(users.c.id == UUID(session["user_id"]), users.c.active.is_(True))
        ).mappings().one_or_none()
    if user is None:
        raise HTTPException(401, "session_required")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        verify_origin(request)
        csrf = request.headers.get("x-csrf-token", "")
        if not csrf.isascii() or not compare_digest(csrf, session["csrf"]):
            raise HTTPException(403, "invalid_csrf")
    if not cache().expire(key, min(remaining, IDLE_SECONDS)):
        raise HTTPException(401, "session_required")
    return user, session["csrf"]


def public_user(user):
    return {"id": str(user["id"]), "login": user["login_key"], "role": user["role"]}


def ip_limited(request: Request):
    limit("ip", ip_address(request), 240)


def session(request: Request, _: Annotated[None, Depends(ip_limited)]):
    return current_session(request)
