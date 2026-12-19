import logging
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StringConstraints
from redis.exceptions import RedisError
from sqlalchemy import select, text, update
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from ciw import auth
from ciw.ai_api import router as analysis_router
from ciw.auth import ip_limited, session
from ciw.china_api import router as china_router
from ciw.config import cache, engine, settings
from ciw.notification_api import router as notification_router
from ciw.report_api import router as report_router
from ciw.research_api import router as research_router
from ciw.research_digest import router as digest_router
from ciw.intel_api import router as intelligence_router
from ciw.overview import router as overview_router
from ciw.inventory_rules import router as inventory_router
from ciw.digest_archive import router as digest_export_router
from ciw.schema import users, jobs
from ciw.tasks import submit

log = logging.getLogger(__name__)
app = FastAPI(title="Cyber Intelligence Workbench", version="0.4.2",
              docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(intelligence_router)
app.include_router(overview_router)
app.include_router(inventory_router)
app.include_router(digest_export_router)
app.include_router(china_router)
app.include_router(analysis_router)
app.include_router(research_router)
app.include_router(digest_router)
app.include_router(report_router)
app.include_router(notification_router)


def problem(request, status, code, headers=None):
    return JSONResponse(
        {"error": {"code": code, "message": code.replace("_", " "), "request_id": request.state.request_id}},
        status_code=status, headers=headers,
    )


@app.exception_handler(StarletteHTTPException)
async def http_problem(request, exc):
    code = exc.detail if isinstance(exc.detail, str) and exc.detail.isidentifier() else f"http_{exc.status_code}"
    return problem(request, exc.status_code, code, exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_problem(request, _exc):
    return problem(request, 422, "invalid_input")


@app.middleware("http")
async def request_boundary(request: Request, call_next):
    request.state.request_id = uuid4().hex
    try:
        response = await call_next(request)
    except (RedisError, SQLAlchemyError):
        log.warning("Dependency unavailable for request %s", request.state.request_id)
        response = problem(request, 503, "dependency_unavailable")
    except Exception as exc:
        log.error("Request %s failed with %s", request.state.request_id, type(exc).__name__)
        response = problem(request, 500, "internal_error")
    response.headers["X-Request-ID"] = request.state.request_id
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health/live")
def live():
    return {"status": "ok"}


@app.get("/health/ready")
def ready():
    with engine().connect() as connection:
        revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision != "0012" or not cache().ping():
        raise HTTPException(503, "not_ready")
    return {"status": "ok"}


class Login(BaseModel):
    login: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.-]+$")]
    password: Annotated[str, StringConstraints(min_length=1, max_length=256)]


@app.post("/api/v1/session", dependencies=[Depends(ip_limited)])
def login(body: Login, request: Request, response: Response):
    auth.verify_origin(request)
    login_key = body.login.lower()
    auth.limit("login-ip", auth.ip_address(request), 5, 900)
    auth.limit("login-account", login_key, 5, 900)
    user = auth.authenticate(login_key, body.password)
    if user is None:
        raise HTTPException(401, "invalid_credentials")
    with engine().begin() as connection:
        connection.execute(update(users).where(users.c.id == user["id"]).values(last_login_at=text("now()")))
    previous = request.cookies.get(auth.COOKIE)
    if previous and len(previous) <= 64:
        cache().delete(auth.session_key(previous))
    token, csrf = auth.create_session(user)
    response.set_cookie(auth.COOKIE, token, path="/api/v1", secure=settings().cookie_secure,
                        httponly=True, samesite="lax", max_age=auth.MAX_SECONDS)
    return {"data": {"user": auth.public_user(user), "csrf_token": csrf}}


@app.get("/api/v1/session")
def whoami(current: Annotated[tuple, Depends(session)]):
    user, csrf = current
    return {"data": {"user": auth.public_user(user), "csrf_token": csrf}}


@app.delete("/api/v1/session", status_code=204)
def logout(request: Request, response: Response, _current: Annotated[tuple, Depends(session)]):
    cache().delete(auth.session_key(request.cookies[auth.COOKIE]))
    response.delete_cookie(auth.COOKIE, path="/api/v1", secure=settings().cookie_secure,
                           httponly=True, samesite="lax")


class SyntheticJob(BaseModel):
    mode: Literal["success", "retry_once", "expire_once"] = "success"


@app.post("/api/v1/jobs/synthetic", status_code=202)
def synthetic(body: SyntheticJob, request: Request, response: Response,
              current: Annotated[tuple, Depends(session)],
              key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=120,
                                         pattern=r"^[A-Za-z0-9_.-]+$")]):
    user, _ = current
    if user["role"] != "admin":
        raise HTTPException(403, "admin_required")
    auth.limit("submit", str(user["id"]), 10)
    job_id = submit(user["id"], key, body.mode, request.state.request_id)
    if job_id is None:
        raise HTTPException(409, "idempotency_conflict")
    response.headers["Location"] = f"/api/v1/jobs/{job_id}"
    return {"data": {"job_id": job_id}}


@app.get("/api/v1/jobs/{job_id}")
def job(job_id: UUID, current: Annotated[tuple, Depends(session)]):
    user, _ = current
    columns = (jobs.c.id, jobs.c.state, jobs.c.attempt_count, jobs.c.last_error_code, jobs.c.result_ref,
               jobs.c.run_after, jobs.c.finished_at)
    query = select(*columns).where(jobs.c.id == job_id)
    if user["role"] != "admin":
        query = query.where(jobs.c.requested_by == user["id"])
    with engine().connect() as connection:
        row = connection.execute(query).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, "job_not_found")
    return {"data": dict(row)}
