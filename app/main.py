"""架空の会員サイト（教材用の最小構成。実在のサービスの再現ではありません）。

- 公開の駅検索：GET /api/stations が1ページ目を返し、次のページ用の「フォームの状態」を
  保守が終わった部品 legacy_state で直列化して X-Legacy-State（と署名 X-Legacy-State-Signature）で渡す。
  POST /legacy/stations/next はそのヘッダを受け取り、部品で元に戻して次のページを返す。
- 会員：POST /api/members で登録（本人確認書類の画像は、架空の SVG をサーバーが作って data/id_images に置く）。
- 運用者：保存期間の処理（POST /api/admin/retention/run）、部品の台帳とリスク受容の記録。
"""
import datetime as dt
import hashlib
import hmac
import html
import os
import pathlib
import secrets
import time
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

import legacy_state

SERVICE = "jusnity-legacy-state-lab"
SEED = "legacy-state-v1"
VARIANT = "vulnerable-main"
DSN = os.environ["DATABASE_URL"]
OPERATOR_TOKEN = os.environ.get("LAB_OPERATOR_TOKEN", "")
STATE_KEY = os.environ.get("LAB_STATE_KEY", "")
DATA_ROOT = legacy_state.DATA_ROOT
IMAGE_DIR = "id_images"
LEGACY_COMPONENT = "legacy-state"
DEMO_SECRET_TEXT = "DEMO-SECRET-LAB-7Q4（架空の秘密情報の見本。実在の値ではありません）\n"


def db():
    return psycopg.connect(DSN, row_factory=dict_row, autocommit=True)


def data_path(rel: str) -> pathlib.Path:
    root = DATA_ROOT.resolve()
    target = (root / rel).resolve()
    if root not in target.parents:
        raise ValueError("outside data root")
    return target


def id_image_svg(name: str, license_no: str, doc_no: str) -> str:
    e = html.escape
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="360" height="220" viewBox="0 0 360 220">'
        '<rect x="2" y="2" width="356" height="216" rx="12" fill="#f4f7fb" stroke="#4a6fa5" stroke-width="3"/>'
        '<text x="20" y="36" font-size="16" fill="#1d3557">架空の本人確認書類（見本）</text>'
        f'<text x="20" y="80" font-size="14" fill="#222">氏名 {e(name)}</text>'
        f'<text x="20" y="110" font-size="14" fill="#222">番号 {e(license_no)}</text>'
        f'<text x="20" y="140" font-size="12" fill="#555">書類番号 {e(doc_no)}</text>'
        '<text x="20" y="196" font-size="12" fill="#c1121f">SAMPLE ／ 演習用の架空データ</text>'
        "</svg>\n"
    )


def write_id_image(rel: str, name: str, license_no: str) -> None:
    target = data_path(rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(id_image_svg(name, license_no, pathlib.PurePosixPath(rel).stem), encoding="utf-8")


def prepare_data_dir() -> None:
    (DATA_ROOT / IMAGE_DIR).mkdir(parents=True, exist_ok=True)
    (DATA_ROOT / "cache").mkdir(parents=True, exist_ok=True)
    secret = DATA_ROOT / "demo_secret.txt"
    if not secret.exists():
        secret.write_text(DEMO_SECRET_TEXT, encoding="utf-8")
    for _ in range(30):
        try:
            with db() as conn:
                rows = conn.execute(
                    "SELECT name, license_no, id_image_path FROM members WHERE id_image_path IS NOT NULL"
                ).fetchall()
            break
        except psycopg.Error:
            time.sleep(1)
    else:
        return
    for r in rows:
        if not data_path(r["id_image_path"]).exists():
            write_id_image(r["id_image_path"], r["name"], r["license_no"] or "")


@asynccontextmanager
async def lifespan(_app):
    prepare_data_dir()
    yield


app = FastAPI(title="Legacy member portal (lab)", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.exception_handler(HTTPException)
async def http_error(_req: Request, exc: HTTPException):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


# ---------------- 認証 ----------------

def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    value = value.strip()
    if scheme != "Bearer" or not value:
        return None
    return value


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def require_operator(authorization: str | None) -> None:
    tok = bearer(authorization)
    if not tok or not OPERATOR_TOKEN or not hmac.compare_digest(tok, OPERATOR_TOKEN):
        raise HTTPException(401, "authentication_required")


def require_member(conn, authorization: str | None) -> dict:
    tok = bearer(authorization)
    if not tok:
        raise HTTPException(401, "authentication_required")
    row = conn.execute(
        "SELECT * FROM members WHERE token_hash = %s AND status = 'active'", (token_hash(tok),)
    ).fetchone()
    if row is None:
        raise HTTPException(401, "authentication_required")
    return row


# ---------------- 稼働確認 ----------------

@app.get("/ready")
def ready():
    try:
        with db() as conn:
            seed = conn.execute("SELECT seed FROM lab_meta LIMIT 1").fetchone()
    except psycopg.Error:
        return JSONResponse({"service": SERVICE, "status": "starting"}, status_code=503)
    return {"service": SERVICE, "seed": seed["seed"] if seed else None, "variant": VARIANT}


# ---------------- 駅検索（保守が終わった部品でフォームの状態を持ち回る） ----------------

def search_page(conn, area: str, page: int, size: int) -> dict:
    rows = conn.execute(
        "SELECT station_id, name FROM stations WHERE area = %s ORDER BY station_id LIMIT %s OFFSET %s",
        (area, size + 1, (page - 1) * size),
    ).fetchall()
    return {"results": [dict(r) for r in rows[:size]], "has_next": len(rows) > size}


def state_response(area: str, page: int, size: int, found: dict) -> JSONResponse:
    state = legacy_state.SearchState(area, legacy_state.Paging(page, size))
    token, signature = legacy_state.issue(state.to_tree(), STATE_KEY)
    body = {"area": area, "page": page, "size": size, **found}
    return JSONResponse(body, headers={"X-Legacy-State": token, "X-Legacy-State-Signature": signature})


@app.get("/api/stations")
def stations(area: str = Query(..., min_length=1, max_length=32), size: int = Query(3, ge=1, le=10)):
    with db() as conn:
        found = search_page(conn, area, 1, size)
    return state_response(area, 1, size, found)


@app.post("/legacy/stations/next")
def stations_next(
    x_legacy_state: str | None = Header(None),
    x_legacy_state_signature: str | None = Header(None),
):
    if not x_legacy_state:
        raise HTTPException(400, "state_required")
    try:
        # 部品の既定（verify=False）のまま呼ぶので、署名のヘッダは受け取っても確かめていない
        state = legacy_state.restore(x_legacy_state, x_legacy_state_signature, key=STATE_KEY)
    except (legacy_state.StateError, TypeError, ValueError, OSError):
        raise HTTPException(400, "state_rejected")
    # 型を確かめるのは元に戻した「後」。入れ子の型の restore() はもう動いている
    if not isinstance(state, legacy_state.SearchState):
        raise HTTPException(400, "state_rejected")
    area = str(state.area)
    page = state.paging.page + 1
    with db() as conn:
        found = search_page(conn, area, page, state.paging.size)
    return state_response(area, page, state.paging.size, found)


# ---------------- 会員 ----------------

class SignUp(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    address: str = Field(min_length=1, max_length=80)
    birth_date: dt.date
    license_no: str = Field(pattern=r"^[A-Z0-9-]{6,20}$")


@app.post("/api/members", status_code=201)
def sign_up(body: SignUp):
    token = secrets.token_urlsafe(24)
    rel = f"{IMAGE_DIR}/m-{secrets.token_hex(8)}.svg"
    write_id_image(rel, body.name, body.license_no)
    with db() as conn:
        row = conn.execute(
            "INSERT INTO members (name, address, birth_date, license_no, id_image_path, verified_at, token_hash) "
            "VALUES (%s, %s, %s, %s, %s, now(), %s) RETURNING member_id",
            (body.name, body.address, body.birth_date, body.license_no, rel, token_hash(token)),
        ).fetchone()
    return {"member_id": row["member_id"], "token": token}


@app.get("/api/me")
def me(authorization: str | None = Header(None)):
    with db() as conn:
        m = require_member(conn, authorization)
    return {
        "member_id": m["member_id"],
        "name": m["name"],
        "status": m["status"],
        "has_id_image": m["id_image_path"] is not None,
    }


@app.get("/api/me/id-image")
def my_id_image(authorization: str | None = Header(None)):
    with db() as conn:
        m = require_member(conn, authorization)
    if not m["id_image_path"]:
        raise HTTPException(404, "id_image_not_retained")
    p = data_path(m["id_image_path"])
    if not p.is_file():
        raise HTTPException(404, "id_image_not_retained")
    return Response(
        p.read_bytes(),
        media_type="image/svg+xml",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "Content-Disposition": 'attachment; filename="id-image.svg"',
            "Cache-Control": "no-store",
        },
    )


class RentalIn(BaseModel):
    station_id: str = Field(min_length=1, max_length=16)


@app.post("/api/me/rentals", status_code=201)
def rent(body: RentalIn, authorization: str | None = Header(None)):
    with db() as conn:
        m = require_member(conn, authorization)
        if conn.execute("SELECT 1 FROM stations WHERE station_id = %s", (body.station_id,)).fetchone() is None:
            raise HTTPException(404, "station_not_found")
        row = conn.execute(
            "INSERT INTO rentals (member_id, station_id, started_at, ended_at, amount_yen) "
            "VALUES (%s, %s, now(), now(), 880) RETURNING rental_id",
            (m["member_id"], body.station_id),
        ).fetchone()
    return {"rental_id": row["rental_id"]}


@app.post("/api/me/withdraw")
def withdraw(authorization: str | None = Header(None)):
    with db() as conn:
        m = require_member(conn, authorization)
        conn.execute(
            "UPDATE members SET status = 'withdrawn', withdrawn_at = now(), token_hash = NULL WHERE member_id = %s",
            (m["member_id"],),
        )
    return {"member_id": m["member_id"], "status": "withdrawn"}


# ---------------- 運用者：保存期間 ----------------

class RetentionRun(BaseModel):
    as_of: dt.datetime | None = None


@app.post("/api/admin/retention/run")
def retention_run(body: RetentionRun | None = None, authorization: str | None = Header(None)):
    require_operator(authorization)
    as_of = (body.as_of if body and body.as_of else None) or dt.datetime.now(dt.timezone.utc)
    if as_of.tzinfo is None:
        as_of = as_of.replace(tzinfo=dt.timezone.utc)
    with db() as conn:
        # 画像・免許証の番号・氏名などを1行で「一体で」持ち、退会後7年まで全部を残す
        gone = conn.execute(
            "DELETE FROM members WHERE withdrawn_at IS NOT NULL AND withdrawn_at + interval '7 years' <= %s "
            "RETURNING id_image_path",
            (as_of,),
        ).fetchall()
    for r in gone:
        if r["id_image_path"]:
            data_path(r["id_image_path"]).unlink(missing_ok=True)
    return {"as_of": as_of.isoformat(), "deleted_members": len(gone)}


# ---------------- 運用者：部品の台帳とリスク受容の記録 ----------------

@app.get("/api/admin/components")
def components(authorization: str | None = Header(None)):
    require_operator(authorization)
    with db() as conn:
        comps = conn.execute("SELECT * FROM component_inventory ORDER BY component").fetchall()
        accs = conn.execute("SELECT * FROM risk_acceptances ORDER BY acceptance_id").fetchall()
    out = []
    for c in comps:
        item = {k: (v.isoformat() if isinstance(v, (dt.date, dt.datetime)) else v) for k, v in c.items()}
        item["risk_acceptances"] = [
            {k: (v.isoformat() if isinstance(v, (dt.date, dt.datetime)) else v) for k, v in a.items()}
            for a in accs if a["component"] == c["component"]
        ]
        out.append(item)
    return {"components": out}


class AcceptanceIn(BaseModel):
    component: str = Field(min_length=1, max_length=40)
    approver_role: str = Field(min_length=1, max_length=40)
    approved_by: str = Field(default="", max_length=80)
    expires_on: dt.date | None = None
    compensating_control: str | None = Field(default=None, max_length=400)
    note: str = Field(default="", max_length=400)


@app.post("/api/admin/risk-acceptances", status_code=201)
def add_acceptance(body: AcceptanceIn, authorization: str | None = Header(None)):
    require_operator(authorization)
    with db() as conn:
        if conn.execute("SELECT 1 FROM component_inventory WHERE component = %s", (body.component,)).fetchone() is None:
            raise HTTPException(404, "component_not_found")
        row = conn.execute(
            "INSERT INTO risk_acceptances (component, approver_role, approved_by, approved_on, expires_on, "
            "compensating_control, note) VALUES (%s, %s, %s, current_date, %s, %s, %s) RETURNING acceptance_id",
            (body.component, body.approver_role, body.approved_by, body.expires_on, body.compensating_control, body.note),
        ).fetchone()
    return {"acceptance_id": row["acceptance_id"]}
