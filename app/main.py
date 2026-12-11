"""教材用の会員情報連携 API（架空データのみ）。

連携先（店舗・アプリ側のシステム）が、認証キーを付けて会員情報を取得するための API。
実在のシステムの実装を写したものではありません。
"""
import hashlib
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-member-api-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
KEY_HEADER = "X-Lab-Client-Key"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

MEMBER_SELECT = """
SELECT m.member_no, m.full_name, m.full_name_kana, m.postal_address, m.phone,
       m.birth_date::text AS birth_date, m.gender, m.email, m.status,
       COALESCE(s.order_count, 0) AS order_count, COALESCE(s.total_amount, 0) AS total_amount
FROM lab_members m
LEFT JOIN (
    SELECT member_no, count(*)::int AS order_count, sum(amount)::int AS total_amount
    FROM lab_orders GROUP BY member_no
) s USING (member_no)
"""


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def key_digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def member_out(row: dict) -> dict:
    return {
        "member_no": row["member_no"],
        "full_name": row["full_name"],
        "full_name_kana": row["full_name_kana"],
        "postal_address": row["postal_address"],
        "phone": row["phone"],
        "birth_date": row["birth_date"],
        "gender": row["gender"],
        "email": row["email"],
        "status": row["status"],
        "purchase_stats": {"order_count": row["order_count"], "total_amount": row["total_amount"]},
    }


def find_client(conn: psycopg.Connection, raw_key: str | None) -> dict | None:
    if not raw_key:
        return None
    return conn.execute(
        "SELECT key_id, client_name, status, expires_at, allowed_client FROM api_client_keys WHERE key_digest = %s",
        (key_digest(raw_key),),
    ).fetchone()


def unauthorized() -> JSONResponse:
    return JSONResponse({"detail": "invalid_client_key"}, status_code=401)


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_members").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "members_seeded": n}


@app.get("/", response_class=HTMLResponse)
def top():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモ会員ストア</title></head>"
        "<body><h1>デモ会員ストア（教材用）</h1><p>この画面は架空のお店の入口です。</p></body></html>"
    )


@app.get("/integration/v1/members")
def list_members(request: Request, limit: int = 50, offset: int = 0):
    with db() as conn:
        client = find_client(conn, request.headers.get(KEY_HEADER))
        if client is None:
            return unauthorized()
        rows = conn.execute(MEMBER_SELECT + " ORDER BY m.member_no LIMIT %s OFFSET %s", (limit, offset)).fetchall()
    items = [member_out(r) for r in rows]
    return {"count": len(items), "items": items}


@app.get("/integration/v1/members/{member_no}")
def get_member(member_no: str, request: Request):
    with db() as conn:
        client = find_client(conn, request.headers.get(KEY_HEADER))
        if client is None:
            return unauthorized()
        row = conn.execute(MEMBER_SELECT + " WHERE m.member_no = %s", (member_no,)).fetchone()
    if row is None:
        return JSONResponse({"detail": "member_not_found"}, status_code=404)
    return member_out(row)


@app.post("/integration/v1/members/{member_no}/withdraw")
def withdraw_member(member_no: str, request: Request):
    """連携先から退会の届けを受け取る。"""
    with db() as conn:
        client = find_client(conn, request.headers.get(KEY_HEADER))
        if client is None:
            return unauthorized()
        row = conn.execute(
            "UPDATE lab_members SET status = 'withdrawn', withdrawn_at = now() "
            "WHERE member_no = %s AND status = 'active' RETURNING member_no",
            (member_no,),
        ).fetchone()
    if row is None:
        return JSONResponse({"detail": "member_not_found"}, status_code=404)
    return {"member_no": row["member_no"], "status": "withdrawn"}
