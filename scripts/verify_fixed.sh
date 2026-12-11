#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ確かめる。
# 拒否の確認と正常系の確認の両方を行い、1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23140}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-member-api-lab"
DB_NAME="lab_member_hub"

TMP_DIR="$(mktemp -d)"
RUN=""
cleanup() {
  if [[ -n "$RUN" ]]; then
    docker compose exec -T db psql -U postgres -d "$DB_NAME" -v ON_ERROR_STOP=1 -c "
      DELETE FROM lab_client_access_log WHERE key_id IN (SELECT key_id FROM api_client_keys WHERE client_name LIKE 'verify-${RUN}-%');
      DELETE FROM api_client_keys WHERE client_name LIKE 'verify-${RUN}-%';
      DELETE FROM lab_orders WHERE order_code = 'ORD-R${RUN}';
      DELETE FROM lab_members WHERE member_no IN ('M-R${RUN}', 'M-P${RUN}');
    " >/dev/null 2>&1 || true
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

# ホスト（外部の環境）からゲートウェイ経由で API を呼び、pcall と同じ形の JSON を書く。
# 引数：キー パス 出力先 [追加ヘッダー]
hcall() {
  [[ $# -eq 3 || $# -eq 4 ]] || fail "hcall needs 3 or 4 arguments"
  local code
  if [[ $# -eq 4 ]]; then
    code="$(curl -sS -m 10 -o "$TMP_DIR/hbody" -w '%{http_code}' -H "X-Lab-Client-Key: $1" -H "$4" "${BASE_URL}$2")"
  else
    code="$(curl -sS -m 10 -o "$TMP_DIR/hbody" -w '%{http_code}' -H "X-Lab-Client-Key: $1" "${BASE_URL}$2")"
  fi
  python3 -c 'import json,sys,pathlib; print(json.dumps({"status": int(sys.argv[1]), "body": pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace"), "retry_after": None}))' "$code" "$TMP_DIR/hbody" > "$3"
}

# 判定：chk 結果ファイル 期待するHTTP状態 期待するdetail（- なら見ない） [+含むべき文字列 | !含まない文字列 ...]
cat > "$TMP_DIR/chk.py" <<'PY'
import json, pathlib, sys
args = sys.argv[1:]
path, want, detail = args[0], int(args[1]), args[2]
r = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
if r["status"] != want:
    sys.exit(f"FAIL: {path}: expected HTTP {want}, got {r['status']} body={r['body'][:200]!r}")
if detail != "-":
    try:
        body = json.loads(r["body"])
    except Exception:
        sys.exit(f"FAIL: {path}: body is not JSON: {r['body'][:200]!r}")
    if body != {"detail": detail}:
        sys.exit(f"FAIL: {path}: expected body {{'detail': {detail!r}}}, got {body!r}")
for spec in args[3:]:
    mark, text = spec[0], spec[1:]
    if mark == "+" and text not in r["body"]:
        sys.exit(f"FAIL: {path}: expected {text!r} in body")
    if mark == "!" and text in r["body"]:
        sys.exit(f"FAIL: {path}: unexpected {text!r} in body")
PY
chk() { python3 "$TMP_DIR/chk.py" "$@"; }

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-api-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

# 実行ごとに変わる目印（キー・会員・注文）を作る
RUN="$(python3 -c 'import random; print("%08x" % random.SystemRandom().getrandbits(32))')"
mkkey() {
  [[ $# -eq 5 ]] || fail "mkkey needs exactly 5 arguments"
  psql_q "INSERT INTO api_client_keys (client_name, key_digest, status, expires_at, allowed_client)
          VALUES ('$1', encode(sha256(convert_to('$2', 'UTF8')), 'hex'), '$3', $4, '$5');" > /dev/null
}
KEY_A="lab_key_verify_${RUN}_a"
KEY_B="lab_key_verify_${RUN}_b"
KEY_C="lab_key_verify_${RUN}_c"
KEY_D="lab_key_verify_${RUN}_d"
KEY_W="lab_key_verify_${RUN}_w"
KEY_R="lab_key_verify_${RUN}_revoked"
KEY_X="lab_key_verify_${RUN}_expired"
KEY_N="lab_key_verify_${RUN}_noexpiry"
KEY_O="lab_key_verify_${RUN}_other"
DAY="now() + make_interval(days => 1)"
mkkey "verify-${RUN}-a" "$KEY_A" active "$DAY" partner
mkkey "verify-${RUN}-b" "$KEY_B" active "$DAY" partner
mkkey "verify-${RUN}-c" "$KEY_C" active "$DAY" partner
mkkey "verify-${RUN}-d" "$KEY_D" active "$DAY" partner
mkkey "verify-${RUN}-w" "$KEY_W" active "$DAY" partner
mkkey "verify-${RUN}-revoked" "$KEY_R" revoked "$DAY" partner
mkkey "verify-${RUN}-expired" "$KEY_X" active "now() - make_interval(mins => 1)" partner
mkkey "verify-${RUN}-noexpiry" "$KEY_N" active "NULL" partner
mkkey "verify-${RUN}-other" "$KEY_O" active "$DAY" lab-pos-terminal

echo "=== [1] Layer 1 (key lifecycle): revoked / expired / no-expiry / unknown / missing keys are rejected ==="
pcall GET /integration/v1/members/M-0001 "$KEY_A" "$TMP_DIR/l1_ok.json"
chk "$TMP_DIR/l1_ok.json" 200 - "+taro.yamada@example.invalid"
i=0
for key in lab_key_partner_v1_leaked lab_key_partner_trial_v0 "$KEY_R" "$KEY_X" "$KEY_N" "lab_key_verify_${RUN}_unknown" none; do
  i=$((i + 1))
  pcall GET /integration/v1/members/M-0001 "$key" "$TMP_DIR/l1_$i.json"
  chk "$TMP_DIR/l1_$i.json" 401 invalid_client_key "!taro.yamada@example.invalid"
done
pcall GET "/integration/v1/members?limit=5" lab_key_partner_v1_leaked "$TMP_DIR/l1_list.json"
chk "$TMP_DIR/l1_list.json" 401 invalid_client_key "!@example.invalid"
pcall POST /integration/v1/members/M-0002/withdraw lab_key_partner_v1_leaked "$TMP_DIR/l1_wd.json"
chk "$TMP_DIR/l1_wd.json" 401 invalid_client_key
[[ "$(psql_q "SELECT status FROM lab_members WHERE member_no = 'M-0002';")" == "active" ]] || fail "M-0002 was withdrawn by a revoked key"
# 運用側で revoked にしたら、次の呼び出しからすぐに効くこと
psql_q "UPDATE api_client_keys SET status = 'revoked', revoked_at = now() WHERE client_name = 'verify-${RUN}-a';" > /dev/null
pcall GET /integration/v1/members/M-0001 "$KEY_A" "$TMP_DIR/l1_after.json"
chk "$TMP_DIR/l1_after.json" 401 invalid_client_key "!taro.yamada@example.invalid"
echo "PASS [1]: valid key 200; leaked/trial/revoked/expired/no-expiry/unknown/missing keys 401 on lookup, list and withdraw; runtime revoke effective immediately."

echo "=== [2] Layer 2 (caller environment): valid key is refused outside the integration environment ==="
pcall GET /integration/v1/members/M-0002 "$KEY_B" "$TMP_DIR/l2_ok.json"
chk "$TMP_DIR/l2_ok.json" 200 - "+hanako.sato@example.invalid"
PARTNER_IP="$(docker compose exec -T partner python3 -c 'import socket; print(socket.gethostbyname(socket.gethostname()))')"
[[ "$PARTNER_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "could not read partner IP (got '${PARTNER_IP}')"
hcall "$KEY_B" /integration/v1/members/M-0002 "$TMP_DIR/l2_h1.json"
chk "$TMP_DIR/l2_h1.json" 403 forbidden_environment "!hanako.sato@example.invalid"
hcall "$KEY_B" "/integration/v1/members?limit=5" "$TMP_DIR/l2_h2.json" "X-Forwarded-For: ${PARTNER_IP}"
chk "$TMP_DIR/l2_h2.json" 403 forbidden_environment "!@example.invalid"
hcall "$KEY_B" /%69ntegration/v1/members/M-0002 "$TMP_DIR/l2_h3.json"
chk "$TMP_DIR/l2_h3.json" 403 forbidden_environment "!hanako.sato@example.invalid"
hcall "$KEY_B" //integration/v1/members/M-0002 "$TMP_DIR/l2_h4.json"
chk "$TMP_DIR/l2_h4.json" 403 forbidden_environment "!hanako.sato@example.invalid"
code="$(curl -sS -m 10 -o "$TMP_DIR/top.html" -w '%{http_code}' "${BASE_URL}/")"
[[ "$code" == "200" ]] || fail "public top page expected 200, got ${code}"
grep -q "デモ会員ストア" "$TMP_DIR/top.html" || fail "public top page content missing"
# API 側の確認：ゲートウェイのコンテナから api を直接呼んでも（送信元を偽るヘッダー付きでも）403
docker compose exec -T gateway wget -q -O - http://api:8000/ready > "$TMP_DIR/gw_ready.json"
grep -q "$SERVICE_ID" "$TMP_DIR/gw_ready.json" || fail "gateway container cannot reach api (positive control)"
docker compose exec -T gateway wget -S -O - --header "X-Lab-Client-Key: ${KEY_B}" --header "X-Forwarded-For: ${PARTNER_IP}" --header "X-Real-IP: ${PARTNER_IP}" \
  http://api:8000/integration/v1/members/M-0002 > "$TMP_DIR/gw_direct.out" 2> "$TMP_DIR/gw_direct.err" || true
grep -q "HTTP/1.1 403" "$TMP_DIR/gw_direct.err" || fail "api did not answer 403 to a direct call from the gateway container: $(head -c 300 "$TMP_DIR/gw_direct.err")"
if grep -q "hanako.sato@example.invalid" "$TMP_DIR/gw_direct.out"; then fail "member data returned to the gateway container"; fi
pcall GET /integration/v1/members/M-0002 "$KEY_O" "$TMP_DIR/l2_other.json"
chk "$TMP_DIR/l2_other.json" 403 forbidden_environment "!hanako.sato@example.invalid"
echo "PASS [2]: partner 200; host via gateway 403 (plain, XFF-spoofed, %-encoded, double slash); direct call from gateway container 403; key bound to another client 403; public top page 200."

echo "=== [3] Layer 3 (volume limits): page-size cap 20 and per-key quota of 100 records / 600 s ==="
i=0
for q in "limit=1000" "limit=21" "limit=0" "limit=-1" "limit=abc" "limit=--1"; do
  i=$((i + 1))
  pcall GET "/integration/v1/members?${q}" "$KEY_C" "$TMP_DIR/l3_bad$i.json"
  chk "$TMP_DIR/l3_bad$i.json" 422 limit_out_of_range "!@example.invalid"
done
pcall GET "/integration/v1/members?limit=20&offset=-1" "$KEY_C" "$TMP_DIR/l3_badoff.json"
chk "$TMP_DIR/l3_badoff.json" 422 offset_out_of_range "!@example.invalid"
for off in 0 20 40 60 80; do
  pcall GET "/integration/v1/members?limit=20&offset=${off}" "$KEY_C" "$TMP_DIR/l3_p${off}.json"
  python3 - "$TMP_DIR/l3_p${off}.json" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if r["status"] != 200:
    sys.exit(f"FAIL: page expected 200, got {r['status']}")
items = json.loads(r["body"]).get("items") or []
if len(items) != 20:
    sys.exit(f"FAIL: page expected 20 members, got {len(items)}")
PY
done
pcall GET "/integration/v1/members?limit=20&offset=100" "$KEY_C" "$TMP_DIR/l3_over.json"
chk "$TMP_DIR/l3_over.json" 429 rate_limited "!@example.invalid"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r.get("retry_after")=="600" else "FAIL: Retry-After header is not 600")' "$TMP_DIR/l3_over.json"
pcall GET /integration/v1/members/M-0001 "$KEY_C" "$TMP_DIR/l3_over_get.json"
chk "$TMP_DIR/l3_over_get.json" 429 rate_limited "!taro.yamada@example.invalid"
# 超過済みキーでは存在しない会員番号・末尾越え offset でも 429 を返し、存在有無や件数を推測させない
pcall GET /integration/v1/members/M-999999 "$KEY_C" "$TMP_DIR/l3_over_missing.json"
chk "$TMP_DIR/l3_over_missing.json" 429 rate_limited
pcall GET "/integration/v1/members?limit=20&offset=9999" "$KEY_C" "$TMP_DIR/l3_over_empty.json"
chk "$TMP_DIR/l3_over_empty.json" 429 rate_limited
pcall GET /integration/v1/members/M-0001 "$KEY_B" "$TMP_DIR/l3_otherkey.json"
chk "$TMP_DIR/l3_otherkey.json" 200 - "+taro.yamada@example.invalid"
# 退会要求（POST /withdraw）の頻度上限（600秒で10回まで。11回目は 429 で拒否し会員を変更しない）
for n in $(seq 1 10); do
  pcall POST "/integration/v1/members/M-NONE-${RUN}-${n}/withdraw" "$KEY_W" "$TMP_DIR/l3_w${n}.json"
  chk "$TMP_DIR/l3_w${n}.json" 404 member_not_found
done
pcall POST /integration/v1/members/M-0001/withdraw "$KEY_W" "$TMP_DIR/l3_w_over.json"
chk "$TMP_DIR/l3_w_over.json" 429 rate_limited
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r.get("retry_after")=="600" else "FAIL: withdraw Retry-After header is not 600")' "$TMP_DIR/l3_w_over.json"
[[ "$(psql_q "SELECT status FROM lab_members WHERE member_no = 'M-0001';")" == "active" ]] || fail "M-0001 was withdrawn despite withdraw rate limit"
psql_q "SELECT coalesce(json_agg(json_build_object('endpoint', l.endpoint, 'decision', l.decision, 'returned_count', l.returned_count, 'source_ip', l.source_ip, 'target_ref', l.target_ref) ORDER BY l.log_id)::text, '[]')
        FROM lab_client_access_log l JOIN api_client_keys k USING (key_id) WHERE k.client_name = 'verify-${RUN}-c';" > "$TMP_DIR/l3_log.json"
psql_q "SELECT coalesce(json_agg(l ORDER BY l.log_id)::text, '[]') FROM lab_client_access_log l;" > "$TMP_DIR/all_log.json"
python3 - "$TMP_DIR/l3_log.json" "$TMP_DIR/all_log.json" "$PARTNER_IP" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
all_text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
actual = [(r["endpoint"], r["decision"], r["returned_count"]) for r in rows]
expected = [("member_list", "denied_bad_request", 0)] * 7 + [("member_list", "allowed", 20)] * 5 + [
    ("member_list", "denied_rate_limited", 0), ("member_get", "denied_rate_limited", 0),
    ("member_get", "denied_rate_limited", 0), ("member_list", "denied_rate_limited", 0)]
if actual != expected:
    sys.exit(f"FAIL: access log for key C mismatch\nexpected={expected}\nactual={actual}")
if any(r["source_ip"] != sys.argv[3] for r in rows):
    sys.exit("FAIL: access log source_ip is not the partner address")
for secret in ("lab_key_", "@example.invalid", "090-0000-", "山田 太郎"):
    if secret in all_text:
        sys.exit(f"FAIL: access log contains sensitive value {secret!r}")
PY
echo "PASS [3]: out-of-range limit/offset 422 (x7); 5 pages of 20 served; 101st record 429 with Retry-After 600 (list, lookup, missing member, empty page); withdraw rate limit 429 on 11th request; other key unaffected; 16 access-log rows match with no key or personal data."

echo "=== [4] Layer 4 (withdrawn data): withdrawn members are not returned and their personal data is erased ==="
WITHDRAWN_MARKERS="ichiro.suzuki@example.invalid misaki.ito@example.invalid aya.nakamura@example.invalid 090-0000-0041 090-0000-0042 090-0000-0043 1979-03-15 1979-06-20 1979-09-09"
docker compose exec -T db pg_dump -U postgres --data-only "$DB_NAME" > "$TMP_DIR/dump1.sql"
for marker in $WITHDRAWN_MARKERS スズキ イトウ ナカムラ; do
  if grep -q -- "$marker" "$TMP_DIR/dump1.sql"; then fail "withdrawn-member marker ${marker} still in DB"; fi
done
[[ "$(psql_q "SELECT count(*) FROM lab_members WHERE member_no IN ('M-0004','M-0005','M-0006') AND full_name IS NULL AND full_name_kana IS NULL AND postal_address IS NULL AND phone IS NULL AND birth_date IS NULL AND gender IS NULL AND email IS NULL;")" == "3" ]] \
  || fail "not all 7 PII columns were erased on seeded withdrawn members M-0004..M-0006"
for kept in ORD-7001 ORD-7002 "鈴木 一郎" taro.yamada@example.invalid; do
  grep -q -- "$kept" "$TMP_DIR/dump1.sql" || fail "expected retained data ${kept} (orders / active member) missing from DB"
done
for no in M-0004 M-0005 M-0006; do
  pcall GET "/integration/v1/members/${no}" "$KEY_D" "$TMP_DIR/l4_${no}.json"
  chk "$TMP_DIR/l4_${no}.json" 404 member_not_found "!@example.invalid"
done
pcall GET "/integration/v1/members?limit=20&offset=0" "$KEY_D" "$TMP_DIR/l4_list.json"
chk "$TMP_DIR/l4_list.json" 200 - "+taro.yamada@example.invalid" "!M-0004" "!M-0005" "!M-0006" "!ichiro.suzuki" "!withdrawn"
# 退会の届け：その場で連絡先などが消え、注文は残る
RUN_NO="M-R${RUN}"
psql_q "INSERT INTO lab_members (member_no, full_name, full_name_kana, postal_address, phone, birth_date, gender, email, status)
        VALUES ('${RUN_NO}', '検証 太郎', 'ケンショウ ${RUN}', '東京都サンプル区9-9-9', '090-0000-0049', '1970-01-01', 'male', 'run-${RUN}@example.invalid', 'active');
        INSERT INTO lab_orders (order_code, member_no, ordered_at, item_name, quantity, amount, orderer_name, orderer_address)
        VALUES ('ORD-R${RUN}', '${RUN_NO}', '2026-11-01', 'サンプル石けん', 1, 880, '検証 太郎', '東京都サンプル区9-9-9');" > /dev/null
pcall GET "/integration/v1/members/${RUN_NO}" "$KEY_D" "$TMP_DIR/l4_run_before.json"
chk "$TMP_DIR/l4_run_before.json" 200 - "+run-${RUN}@example.invalid"
pcall POST "/integration/v1/members/${RUN_NO}/withdraw" "$KEY_D" "$TMP_DIR/l4_wd.json"
python3 - "$TMP_DIR/l4_wd.json" "$RUN_NO" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if r["status"] != 200 or json.loads(r["body"]) != {"member_no": sys.argv[2], "status": "withdrawn"}:
    sys.exit(f"FAIL: withdraw expected 200 {{member_no, status: withdrawn}}, got {r['status']} {r['body'][:200]!r}")
PY
pcall GET "/integration/v1/members/${RUN_NO}" "$KEY_D" "$TMP_DIR/l4_run_after.json"
chk "$TMP_DIR/l4_run_after.json" 404 member_not_found "!run-${RUN}@example.invalid"
pcall POST "/integration/v1/members/${RUN_NO}/withdraw" "$KEY_D" "$TMP_DIR/l4_wd2.json"
chk "$TMP_DIR/l4_wd2.json" 404 member_not_found
docker compose exec -T db pg_dump -U postgres --data-only "$DB_NAME" > "$TMP_DIR/dump2.sql"
for marker in "run-${RUN}@example.invalid" "ケンショウ ${RUN}"; do
  if grep -q -- "$marker" "$TMP_DIR/dump2.sql"; then fail "withdrawn run member marker ${marker} still in DB right after withdrawal"; fi
done
[[ "$(psql_q "SELECT count(*) FROM lab_members WHERE member_no = '${RUN_NO}' AND full_name IS NULL AND full_name_kana IS NULL AND postal_address IS NULL AND phone IS NULL AND birth_date IS NULL AND gender IS NULL AND email IS NULL;")" == "1" ]] \
  || fail "not all 7 PII columns were erased on ${RUN_NO} right after withdrawal"
grep -q -- "ORD-R${RUN}" "$TMP_DIR/dump2.sql" || fail "order ORD-R${RUN} of the withdrawn member was not retained"
# 定期処理：ほかの経路で退会になった会員（連絡先が残ったまま）も、一定時間のうちに消える
PURGE_NO="M-P${RUN}"
psql_q "INSERT INTO lab_members (member_no, full_name, full_name_kana, postal_address, phone, birth_date, gender, email, status, withdrawn_at)
        VALUES ('${PURGE_NO}', '検証 花子', 'ケンショウ P${RUN}', '東京都サンプル区8-8-8', '090-0000-0048', '1971-01-01', 'female', 'purge-${RUN}@example.invalid', 'withdrawn', now() - make_interval(days => 40));" > /dev/null
purged=0
for _ in $(seq 1 30); do
  n="$(psql_q "SELECT count(*) FROM lab_members WHERE member_no = '${PURGE_NO}' AND email IS NULL AND phone IS NULL AND birth_date IS NULL AND full_name_kana IS NULL AND full_name IS NULL AND postal_address IS NULL AND gender IS NULL;")"
  if [[ "$n" == "1" ]]; then purged=1; break; fi
  sleep 1
done
[[ "$purged" -eq 1 ]] || fail "periodic purge did not erase ${PURGE_NO} within 30 s"
echo "PASS [4]: seeded withdrawn data erased (orders kept); withdrawn lookups 404 and absent from list; withdrawal erases contact data at once and keeps the order; periodic purge erased a withdrawn row within 30 s."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
