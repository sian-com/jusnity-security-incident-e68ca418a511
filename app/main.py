"""教材用の会員情報連携 API（架空データのみ・多層修正済み）。

連携先（店舗・アプリ側のシステム）が、認証キーを付けて会員情報を取得するための API。
実在のシステムの実装を写したものではありません。

- 層1 キー失効     ：status が active で、有効期限が設定され切れていないキーだけを受け付ける
- 層2 呼び出し元   ：キーごとに許された連携先（allowed_client）の送信元アドレス以外は 403
- 層3 取得量       ：1回の件数の上限と、キーごとの一定時間の取得件数の上限（超えたら 429）
- 層4 退会者データ ：退会者を返さず、退会の届けと定期処理で連絡先などを消す（取引情報は残す）
"""
import hashlib
import os
import re
import socket
import threading
import time
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-member-api-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
KEY_HEADER = "X-Lab-Client-Key"

# 層3：取得量と退会要求の上限
PAGE_LIMIT_MAX = 20
QUOTA_RECORDS = 100
QUOTA_WINDOW_SECONDS = 600
WITHDRAW_QUOTA_REQUESTS = 10

# 層4：返すのは現役の会員だけ。退会者は連絡先などを消す（lab_orders の取引情報は保存対象として残す）
ACTIVE_FILTER = "m.status = 'active'"
ERASE_PII_SET = "full_name = NULL, full_name_kana = NULL, postal_address = NULL, phone = NULL, birth_date = NULL, gender = NULL, email = NULL, pii_erased_at = now()"
PURGE_INTERVAL_SECONDS = int(os.environ.get("LAB_PURGE_INTERVAL_SECONDS", "5"))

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


def purge_withdrawn_pii() -> int:
    """退会済みで、まだ連絡先などが残っている会員の分を消す（取りこぼし用の定期処理）。"""
    with db() as conn:
        cur = conn.execute(f"UPDATE lab_members SET {ERASE_PII_SET} WHERE status = 'withdrawn' AND pii_erased_at IS NULL")
        return cur.rowcount


def purge_loop(stop: threading.Event) -> None:
    while not stop.wait(PURGE_INTERVAL_SECONDS):
        try:
            purge_withdrawn_pii()
        except psycopg.Error:
            pass  # 次の周期でやり直す


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # 起動時に1回消し終えてから受け付けを始める（ready はこのあとにしか応答しない）
    for _ in range(30):
        try:
            purge_withdrawn_pii()
            break
        except psycopg.OperationalError:
            time.sleep(1)
    else:
        raise RuntimeError("database is not reachable")
    stop = threading.Event()
    worker = threading.Thread(target=purge_loop, args=(stop,), daemon=True)
    worker.start()
    yield
    stop.set()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class ApiDenied(Exception):
    def __init__(self, status: int, detail: str, headers: dict | None = None):
        self.status, self.detail, self.headers = status, detail, headers


@app.exception_handler(ApiDenied)
def _denied(_request: Request, exc: ApiDenied):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers=exc.headers)


def key_digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def client_ip(request: Request) -> str:
    # 送信元は TCP の相手先だけを見る（X-Forwarded-For などのヘッダーは信用しない）
    return request.client.host if request.client else ""


def allowed_addresses(name: str) -> set[str]:
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(name, None)}
    except (socket.gaierror, UnicodeError):
        return set()


def source_allowed(allowed_client: str | None, source_ip: str) -> bool:
    if not allowed_client or not source_ip:
        return False
    return source_ip in allowed_addresses(allowed_client)


def log_access(conn, key_id, source_ip: str, endpoint: str, target_ref: str, decision: str, returned: int) -> None:
    # キーの値や個人情報は記録しない（key_id・送信元・対象の参照・判定・件数だけ）
    conn.execute(
        "INSERT INTO lab_client_access_log (key_id, source_ip, endpoint, target_ref, decision, returned_count) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (key_id, source_ip, endpoint, target_ref, decision, returned),
    )


def authorize(conn, request: Request, endpoint: str, target_ref: str) -> dict:
    source_ip = client_ip(request)
    raw = request.headers.get(KEY_HEADER)
    row = None
    if raw:
        row = conn.execute(
            "SELECT key_id, allowed_client, "
            "(status = 'active' AND revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at > now()) AS usable "
            "FROM api_client_keys WHERE key_digest = %s",
            (key_digest(raw),),
        ).fetchone()
    if row is None or not row["usable"]:
        log_access(conn, row["key_id"] if row else None, source_ip, endpoint, target_ref, "denied_invalid_key", 0)
        raise ApiDenied(401, "invalid_client_key")
    if not source_allowed(row["allowed_client"], source_ip):
        log_access(conn, row["key_id"], source_ip, endpoint, target_ref, "denied_environment", 0)
        raise ApiDenied(403, "forbidden_environment")
    return {"key_id": row["key_id"], "source_ip": source_ip}


def ensure_quota_available(conn, client: dict, endpoint: str, target_ref: str) -> None:
    """DB クエリ実行前に残クォータを確認し、超過済みなら存在有無を漏らさず 429 を返す。"""
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (client["key_id"],))
        used = conn.execute(
            "SELECT COALESCE(sum(returned_count), 0)::int AS used FROM lab_client_access_log "
            "WHERE key_id = %s AND decision = 'allowed' "
            "AND logged_at > now() - make_interval(secs => %s::double precision)",
            (client["key_id"], QUOTA_WINDOW_SECONDS),
        ).fetchone()["used"]
        if used >= QUOTA_RECORDS:
            log_access(conn, client["key_id"], client["source_ip"], endpoint, target_ref, "denied_rate_limited", 0)
            denied = True
        else:
            denied = False
    if denied:
        raise ApiDenied(429, "rate_limited", {"Retry-After": str(QUOTA_WINDOW_SECONDS)})


def charge_quota(conn, client: dict, endpoint: str, target_ref: str, count: int) -> None:
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (client["key_id"],))
        used = conn.execute(
            "SELECT COALESCE(sum(returned_count), 0)::int AS used FROM lab_client_access_log "
            "WHERE key_id = %s AND decision = 'allowed' "
            "AND logged_at > now() - make_interval(secs => %s::double precision)",
            (client["key_id"], QUOTA_WINDOW_SECONDS),
        ).fetchone()["used"]
        if used + count > QUOTA_RECORDS:
            log_access(conn, client["key_id"], client["source_ip"], endpoint, target_ref, "denied_rate_limited", 0)
            denied = True
        else:
            log_access(conn, client["key_id"], client["source_ip"], endpoint, target_ref, "allowed", count)
            denied = False
    if denied:
        raise ApiDenied(429, "rate_limited", {"Retry-After": str(QUOTA_WINDOW_SECONDS)})


def parse_int(raw: str) -> int | None:
    raw = raw.strip()
    if not re.fullmatch(r"-?[0-9]{1,9}", raw):
        return None
    return int(raw)


def member_ref(member_no: str) -> str:
    return "member:" + "".join(c for c in member_no[:32] if c.isalnum() or c == "-")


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
def list_members(request: Request, limit: str = "20", offset: str = "0"):
    lim, off = parse_int(limit), parse_int(offset)
    target = f"list:limit={lim},offset={off}"
    with db() as conn:
        client = authorize(conn, request, "member_list", target)
        if lim is None or not 1 <= lim <= PAGE_LIMIT_MAX:
            log_access(conn, client["key_id"], client["source_ip"], "member_list", target, "denied_bad_request", 0)
            raise ApiDenied(422, "limit_out_of_range")
        if off is None or off < 0:
            log_access(conn, client["key_id"], client["source_ip"], "member_list", target, "denied_bad_request", 0)
            raise ApiDenied(422, "offset_out_of_range")
        ensure_quota_available(conn, client, "member_list", target)
        rows = conn.execute(
            MEMBER_SELECT + f" WHERE {ACTIVE_FILTER} ORDER BY m.member_no LIMIT %s OFFSET %s", (lim, off)
        ).fetchall()
        charge_quota(conn, client, "member_list", target, len(rows))
    items = [member_out(r) for r in rows]
    return {"count": len(items), "items": items}


@app.get("/integration/v1/members/{member_no}")
def get_member(member_no: str, request: Request):
    target = member_ref(member_no)
    with db() as conn:
        client = authorize(conn, request, "member_get", target)
        ensure_quota_available(conn, client, "member_get", target)
        row = conn.execute(MEMBER_SELECT + f" WHERE {ACTIVE_FILTER} AND m.member_no = %s", (member_no,)).fetchone()
        if row is None:
            log_access(conn, client["key_id"], client["source_ip"], "member_get", target, "not_found", 0)
            raise ApiDenied(404, "member_not_found")
        charge_quota(conn, client, "member_get", target, 1)
    return member_out(row)


@app.post("/integration/v1/members/{member_no}/withdraw")
def withdraw_member(member_no: str, request: Request):
    """連携先から退会の届けを受け取り、その場で連絡先などを消す。"""
    target = member_ref(member_no)
    with db() as conn:
        client = authorize(conn, request, "member_withdraw", target)
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(%s::bigint)", (client["key_id"],))
            used = conn.execute(
                "SELECT count(*)::int AS used FROM lab_client_access_log "
                "WHERE key_id = %s AND endpoint = 'member_withdraw' AND decision IN ('allowed', 'not_found') "
                "AND logged_at > now() - make_interval(secs => %s::double precision)",
                (client["key_id"], QUOTA_WINDOW_SECONDS),
            ).fetchone()["used"]
            if used >= WITHDRAW_QUOTA_REQUESTS:
                log_access(conn, client["key_id"], client["source_ip"], "member_withdraw", target, "denied_rate_limited", 0)
                denied = True
                row = None
            else:
                denied = False
                row = conn.execute(
                    f"UPDATE lab_members SET status = 'withdrawn', withdrawn_at = now(), {ERASE_PII_SET} "
                    "WHERE member_no = %s AND status = 'active' RETURNING member_no",
                    (member_no,),
                ).fetchone()
                if row is None:
                    log_access(conn, client["key_id"], client["source_ip"], "member_withdraw", target, "not_found", 0)
                else:
                    log_access(conn, client["key_id"], client["source_ip"], "member_withdraw", target, "allowed", 0)
        if denied:
            raise ApiDenied(429, "rate_limited", {"Retry-After": str(QUOTA_WINDOW_SECONDS)})
        if row is None:
            raise ApiDenied(404, "member_not_found")
    return {"member_no": row["member_no"], "status": "withdrawn"}
