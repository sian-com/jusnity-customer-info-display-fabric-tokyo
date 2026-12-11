#!/usr/bin/env bash
# 脆弱性のある構成（main）で4つの構造的な問題を再現する。
# 127.0.0.1 の自分のラボだけに使う。第三者のシステムには使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${LAB_PORT:-23760}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-shop-display-lab"

for cmd in docker curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_shop -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("wait")
    raise SystemExit(0)
if d.get("service") != "jusnity-shop-display-lab":
    print("wait")
elif d.get("variant") == "vulnerable-main":
    print("ok")
else:
    print("wrong:" + str(d.get("variant")))
' 2>/dev/null || echo "wait")"
    if [[ "$state" == "ok" ]]; then
      ready_ok=1
      break
    elif [[ "$state" == wrong:* ]]; then
      echo "FAIL: expected variant=vulnerable-main on ${BASE_URL}, got ${state#wrong:} (run 'docker compose down -v' before switching branches)" >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

# 検査の目印は実行のたびに変える（顧客1の届け先の末尾に付ける）
MARKER="RUN-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
updated="$(psql_db "WITH u AS (UPDATE lab_customers SET postal_address = '東京都サンプル区1-2-3 サンプルハイツ101 ${MARKER}' WHERE customer_id = 1 RETURNING customer_id) SELECT count(*) FROM u;")"
if [[ "$updated" != "1" ]]; then
  echo "ERROR: could not set the run marker (got '${updated}')" >&2
  exit 1
fi
pre_audit="$(psql_db "SELECT count(*) FROM lab_display_audit;")"

echo "=== [1] Product page embeds the logged-in customer's personal info ==="
echo "=== [2] Shared cache serves one customer's personalized page to other visitors ==="
PYTHONPATH="$SCRIPT_DIR" python3 - "$BASE_URL" "$MARKER" <<'PY'
import sys
import lab_client as lc

base, marker = sys.argv[1], sys.argv[2]


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    raise SystemExit(1)


st, sess_a = lc.login(base, 1)
if st != 200 or not sess_a:
    fail(f"login as customer 1 failed (status={st})")

# 実行ごとに一意のクエリを付けたURLで商品ページを開く（再実行や事前閲覧のキャッシュ残留を避けつつ共有キャッシュに乗せる）
url = f"/products/P-1002?probe={marker}"
r_owner = lc.call(base, "GET", url, session=sess_a)
if r_owner.status != 200:
    fail(f"owner product page status={r_owner.status}")
leaked = r_owner.leaked_pii(extra=[marker])
if not leaked:
    fail("layer1: logged-in product page did not embed any personal info (marker/PII)")
print(f"REPRODUCED [1]: product page for customer 1 embedded personal info: {leaked[:4]}")

# 別の来訪者（Cookie なし）が同じURLを開くと、顧客1の個人情報が入ったページが返る
r_other = lc.call(base, "GET", url)
if r_other.status != 200:
    fail(f"anonymous product page status={r_other.status}")
cross = r_other.leaked_pii(extra=[marker])
if marker not in r_other.body or not cross:
    fail("layer2: anonymous visitor did NOT receive the cached personalized page")
if r_other.render_id != r_owner.render_id:
    fail("layer2: anonymous response was not served from the shared cache (render-id differs)")
print(f"REPRODUCED [2]: anonymous visitor received customer 1's cached page (marker + {cross[:3]})")
PY

echo "=== [3] Over-privileged DB role (superuser) and readable internal secret table ==="
probe='import os,psycopg,json
out={}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
    out["is_super"]=c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0]
    try:
        c.execute("SELECT secret_value FROM lab_admin_secrets LIMIT 1").fetchone(); out["secret_read"]=True
    except psycopg.Error: out["secret_read"]=False
print(json.dumps(out))'
db_json="$(docker compose exec -T api python3 -c "$probe")"
echo "db probe: ${db_json}"
if ! printf '%s' "$db_json" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("is_super") is True and d.get("secret_read") is True else 1)'; then
  echo "FAIL: expected app role to be superuser and able to read lab_admin_secrets" >&2
  exit 1
fi
echo "REPRODUCED [3]: DB role is superuser and the internal secret table is readable."

echo "=== [4] No audit record of customer-info display is written ==="
post_audit="$(psql_db "SELECT count(*) FROM lab_display_audit;")"
if [[ "$post_audit" != "$pre_audit" ]]; then
  echo "FAIL: expected 0 new audit rows on vulnerable main (pre=${pre_audit}, post=${post_audit})" >&2
  exit 1
fi
echo "REPRODUCED [4]: lab_display_audit gained 0 rows (pre=${pre_audit}, post=${post_audit})."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
