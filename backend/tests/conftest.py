"""Test fixtures.

Integration tests run against a real PostgreSQL database (TEST_DATABASE_URL, default: the
`identityops_test` database created by infra/postgres/01-create-test-db.sql). The schema is built with
`alembic upgrade head`, so migrations are exercised by every test run.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest

os.environ.setdefault("ENVIRONMENT", "test")
os.environ["COOKIE_SECURE"] = "false"
if "TEST_DATABASE_URL" in os.environ:
    os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]
elif "DATABASE_URL" not in os.environ or not os.environ["DATABASE_URL"].endswith("_test"):
    user = os.environ.get("POSTGRES_USER", "identityops")
    pwd = os.environ.get("POSTGRES_PASSWORD", "")
    port = os.environ.get("DB_PORT", "5433")
    os.environ["DATABASE_URL"] = f"postgresql+psycopg://{user}:{pwd}@127.0.0.1:{port}/identityops_test"
assert os.environ["DATABASE_URL"].endswith("_test"), "Refusing to run tests against a non-test database"

from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from alembic import command  # noqa: E402
from app.api.routers import auth as auth_router  # noqa: E402
from app.db import get_engine, get_sessionmaker  # noqa: E402
from app.demo.generator import generate  # noqa: E402
from app.domain import AssessmentSource, Role  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Assessment, Membership, Tenant, User  # noqa: E402
from app.schemas.collection import CollectionDocument  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.services.ingestion import ingest_collection  # noqa: E402

PASSWORD = "Correct-Horse-Battery-9"
FIXED_NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session", autouse=True)
def _schema() -> Iterator[None]:
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(autouse=True)
def _clean_tables() -> Iterator[None]:
    yield
    from app.services import jobs

    assert jobs.runner().wait_idle(timeout=60), "background ingestion did not finish"
    with get_engine().begin() as conn:
        conn.execute(
            text(
                "TRUNCATE audit_events, finding_status_history, finding_notes, findings, "
                "ad_group_memberships, "
                "ad_computers, ad_groups, ad_identities, ad_organizational_units, assessments, sessions, "
                "memberships, users, tenants RESTART IDENTITY CASCADE"
            )
        )
    auth_router.reset_limiters()


@pytest.fixture
def db() -> Iterator[Session]:
    s = get_sessionmaker()()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture(scope="session")
def app():  # type: ignore[no-untyped-def]
    return create_app()


@dataclass
class TenantFixture:
    tenant: Tenant
    users: dict[Role, User]
    assessment: Assessment | None


def make_tenant(db: Session, slug: str, with_data: bool = True, scale: float = 0.6) -> TenantFixture:
    t = Tenant(slug=slug, name=f"{slug.title()} Test")
    db.add(t)
    db.flush()
    users = {}
    for role in Role:
        u = User(
            email=f"{role.value}@{slug}.example",
            full_name=f"{role.value.title()} {slug}",
            password_hash=hash_password(PASSWORD),
        )
        db.add(u)
        db.flush()
        db.add(Membership(user_id=u.id, tenant_id=t.id, role=role))
        users[role] = u
    db.commit()
    assessment = None
    if with_data:
        raw, _ = generate(domain=f"{slug}.example", seed=len(slug), now=FIXED_NOW, scale=scale)
        assessment = ingest_collection(
            db,
            tenant_id=t.id,
            user_id=users[Role.ADMIN].id,
            doc=CollectionDocument.model_validate(raw),
            source=AssessmentSource.DEMO,
            name="test",
            now=FIXED_NOW,
        )
        db.commit()
    return TenantFixture(t, users, assessment)


@pytest.fixture
def tenant_a(db: Session) -> TenantFixture:
    return make_tenant(db, "alpha")


@pytest.fixture
def tenant_b(db: Session) -> TenantFixture:
    return make_tenant(db, "bravo")


class ApiClient:
    """TestClient wrapper that logs in and sends the CSRF header on unsafe methods."""

    def __init__(self, app, email: str | None = None, password: str = PASSWORD) -> None:  # type: ignore[no-untyped-def]
        self.c = TestClient(app, base_url="http://testserver")
        self.csrf: str | None = None
        if email:
            r = self.login(email, password)
            assert r.status_code == 200, r.text

    def login(self, email: str, password: str = PASSWORD, tenant_slug: str | None = None):  # type: ignore[no-untyped-def]
        body = {"email": email, "password": password}
        if tenant_slug:
            body["tenant_slug"] = tenant_slug
        r = self.c.post("/api/v1/auth/login", json=body)
        self.csrf = self.c.cookies.get("io_csrf")
        return r

    def _h(self, headers: dict[str, str] | None) -> dict[str, str]:
        h = dict(headers or {})
        if self.csrf:
            h.setdefault("X-CSRF-Token", self.csrf)
        return h

    def get(self, url: str, **kw):  # type: ignore[no-untyped-def]
        return self.c.get(url, **kw)

    def post(self, url: str, headers: dict[str, str] | None = None, **kw):  # type: ignore[no-untyped-def]
        return self.c.post(url, headers=self._h(headers), **kw)

    def patch(self, url: str, headers: dict[str, str] | None = None, **kw):  # type: ignore[no-untyped-def]
        return self.c.patch(url, headers=self._h(headers), **kw)


@pytest.fixture
def client_for(app):  # type: ignore[no-untyped-def]
    def _make(user: User | None) -> ApiClient:
        return ApiClient(app, user.email if user else None)

    return _make


def new_id() -> str:
    return str(uuid.uuid4())


def wait_for_assessment(client: ApiClient, assessment_id: str, timeout: float = 60) -> dict:  # type: ignore[type-arg]
    """Poll an assessment until it leaves the `processing` state (background ingestion)."""
    import time

    end = time.monotonic() + timeout
    while True:
        body = client.get(f"/api/v1/assessments/{assessment_id}").json()
        if body["status"] != "processing" or time.monotonic() > end:
            return body
        time.sleep(0.05)
