#!/usr/bin/env bash
# main ブランチ（脆弱性のある構成）で、4つの層の問題が実際に起きることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23140}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-member-api-lab"
DB_NAME="lab_member_hub"
LEAKED_KEY="lab_key_partner_v1_leaked"   # 運用側で revoked にしたはずのキー（流出したと仮定）
TRIAL_KEY="lab_key_partner_trial_v0"     # 有効期限が切れたキー
VALID_KEY="lab_key_partner_v2"           # 再発行された正規のキー

TMP_DIR="$(mktemp -d)"
RUN_NO=""
cleanup() {
  if [[ -n "$RUN_NO" ]]; then
    docker compose exec -T db psql -U postgres -d "$DB_NAME" -v ON_ERROR_STOP=1 -c \
      "DELETE FROM lab_members WHERE member_no = '${RUN_NO}';" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

psql_q() {
  [[ $# -eq 1 ]] || fail "psql_q needs exactly 1 argument"
  docker compose exec -T db psql -U postgres -d "$DB_NAME" -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# 連携先コンテナ（partner）の中から API を呼ぶ。結果は {"status","body","retry_after"} の JSON。
pcall() {
  [[ $# -eq 4 ]] || fail "pcall needs exactly 4 arguments"
  docker compose exec -T partner python3 /opt/partner/client.py raw "$1" "$2" "$3" > "$4"
}

# ホスト（外部の環境）からゲートウェイ経由で API を呼ぶ。HTTP 状態を出力する。
hcall() {
  [[ $# -eq 3 ]] || fail "hcall needs exactly 3 arguments"
  curl -sS -m 10 -o "$3" -w '%{http_code}' -H "X-Lab-Client-Key: $1" "${BASE_URL}$2"
}

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-api-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)"
TOTAL="$(psql_q "SELECT count(*) FROM lab_members;")"
[[ "$TOTAL" =~ ^[0-9]+$ ]] || fail "could not count lab_members (got '${TOTAL}')"

echo "=== [1] Attack: revoked key from outside (host -> gateway) dumps every member in one request ==="
code="$(hcall "$LEAKED_KEY" "/integration/v1/members?limit=1000" "$TMP_DIR/s1.json")"
[[ "$code" == "200" ]] || fail "expected 200 for revoked key via gateway, got ${code}"
python3 - "$TMP_DIR/s1.json" "$TOTAL" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
total = int(sys.argv[2])
items = d.get("items") or []
if len(items) != total:
    sys.exit(f"FAIL: expected all {total} members in one response, got {len(items)}")
by_no = {x.get("member_no"): x for x in items}
m1, m4 = by_no.get("M-0001") or {}, by_no.get("M-0004") or {}
if m1.get("email") != "taro.yamada@example.invalid" or m1.get("phone") != "090-0000-0011":
    sys.exit("FAIL: active member M-0001 contact data not returned")
if m4.get("status") != "withdrawn" or m4.get("email") != "ichiro.suzuki@example.invalid" or m4.get("birth_date") != "1979-03-15":
    sys.exit("FAIL: withdrawn member M-0004 personal data not returned")
withdrawn = sum(1 for x in items if x.get("status") == "withdrawn")
print(f"REPRODUCED [1]: revoked key via gateway returned {len(items)} members (withdrawn={withdrawn}) with name/address/phone/birth/email.")
PY

echo "=== [2] Layer 1 (key lifecycle): revoked and expired keys are still accepted ==="
[[ "$(psql_q "SELECT status FROM api_client_keys WHERE client_name = 'partner-pos-v1';")" == "revoked" ]] || fail "partner-pos-v1 is not marked revoked in DB"
[[ "$(psql_q "SELECT (expires_at < now())::text FROM api_client_keys WHERE client_name = 'partner-trial-v0';")" == "true" ]] || fail "partner-trial-v0 is not expired in DB"
pcall GET /integration/v1/members/M-0001 "$LEAKED_KEY" "$TMP_DIR/s2a.json"
pcall GET /integration/v1/members/M-0001 "$TRIAL_KEY" "$TMP_DIR/s2b.json"
python3 - "$TMP_DIR/s2a.json" "$TMP_DIR/s2b.json" <<'PY'
import json, pathlib, sys
for p, label in zip(sys.argv[1:3], ("revoked", "expired")):
    r = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    if r["status"] != 200 or "taro.yamada@example.invalid" not in r["body"]:
        sys.exit(f"FAIL: expected {label} key to be accepted on main, got {r['status']}")
print("REPRODUCED [2]: DB says revoked/expired, but the API still accepts both keys.")
PY

echo "=== [3] Layer 2 (caller environment): a valid key works from outside the integration environment ==="
code="$(hcall "$VALID_KEY" "/integration/v1/members/M-0002" "$TMP_DIR/s3.json")"
[[ "$code" == "200" ]] || fail "expected 200 for valid key via gateway, got ${code}"
grep -q "hanako.sato@example.invalid" "$TMP_DIR/s3.json" || fail "M-0002 email not returned via gateway"
echo "REPRODUCED [3]: valid key is usable from the host through the public gateway (no environment binding)."

echo "=== [4] Layer 3 (volume limits): no page-size cap and no per-key quota ==="
pcall GET "/integration/v1/members?limit=1000" env "$TMP_DIR/s4.json"
python3 - "$TMP_DIR/s4.json" "$TOTAL" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if r["status"] != 200:
    sys.exit(f"FAIL: expected 200 for limit=1000, got {r['status']}")
n = len(json.loads(r["body"]).get("items") or [])
if n != int(sys.argv[2]):
    sys.exit(f"FAIL: expected {sys.argv[2]} items for limit=1000, got {n}")
PY
for off in 0 20 40 60 80 100 120 140; do
  pcall GET "/integration/v1/members?limit=20&offset=${off}" env "$TMP_DIR/s4p.json"
  python3 - "$TMP_DIR/s4p.json" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if r["status"] != 200 or len(json.loads(r["body"]).get("items") or []) != 20:
    sys.exit(f"FAIL: expected 200 with 20 items, got {r['status']}")
PY
done
echo "REPRODUCED [4]: limit=1000 returned every member, and 8 further pages were served without 429."

echo "=== [5] Layer 4 (withdrawn data): withdrawn members keep personal data and withdrawal erases nothing ==="
docker compose exec -T db pg_dump -U postgres --data-only "$DB_NAME" > "$TMP_DIR/dump1.sql"
for marker in ichiro.suzuki@example.invalid misaki.ito@example.invalid 090-0000-0043 1979-03-15; do
  grep -q -- "$marker" "$TMP_DIR/dump1.sql" || fail "expected withdrawn-member marker ${marker} to remain in DB"
done
RUN="$(python3 -c 'import random; print("%08x" % random.SystemRandom().getrandbits(32))')"
RUN_NO="M-R${RUN}"
psql_q "INSERT INTO lab_members (member_no, full_name, full_name_kana, postal_address, phone, birth_date, gender, email, status)
        VALUES ('${RUN_NO}', '検証 太郎', 'ケンショウ ${RUN}', '東京都サンプル区9-9-9', '090-0000-0049', '1970-01-01', 'male', 'run-${RUN}@example.invalid', 'active');" > /dev/null
pcall POST "/integration/v1/members/${RUN_NO}/withdraw" env "$TMP_DIR/s5w.json"
pcall GET "/integration/v1/members/${RUN_NO}" env "$TMP_DIR/s5g.json"
docker compose exec -T db pg_dump -U postgres --data-only "$DB_NAME" > "$TMP_DIR/dump2.sql"
python3 - "$TMP_DIR/s5w.json" "$TMP_DIR/s5g.json" "$TMP_DIR/dump2.sql" "$RUN" <<'PY'
import json, pathlib, sys
w = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
g = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
dump = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
run = sys.argv[4]
if w["status"] != 200:
    sys.exit(f"FAIL: withdraw expected 200, got {w['status']}")
if g["status"] != 200 or f"run-{run}@example.invalid" not in g["body"] or '"withdrawn"' not in g["body"]:
    sys.exit(f"FAIL: expected withdrawn member to remain retrievable with email, got {g['status']}")
if f"run-{run}@example.invalid" not in dump or f"ケンショウ {run}" not in dump:
    sys.exit("FAIL: expected withdrawn member's email/kana to remain in DB")
print("REPRODUCED [5]: withdrawn members keep email/phone/birth in DB and the API still returns them after withdrawal.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
