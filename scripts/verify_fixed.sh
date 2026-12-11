#!/usr/bin/env bash
# 修正済みの構成（solution）で4つの観点が直っていることを厳密に検証する。
# 各層を独立に確かめ、1層でも main の挙動に戻すと落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${LAB_PORT:-23760}"
BASE_URL="http://127.0.0.1:${PORT}"

for cmd in docker curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_shop -t -A -c "$1"
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for hardened-solution readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-shop-display-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: hardened-solution did not become ready on ${BASE_URL}" >&2
  exit 1
fi

MARKER="RUN-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
updated="$(psql_db "WITH u AS (UPDATE lab_customers SET postal_address = '東京都サンプル区1-2-3 サンプルハイツ101 ${MARKER}' WHERE customer_id = 1 RETURNING customer_id) SELECT count(*) FROM u;")"
if [[ "$updated" != "1" ]]; then
  echo "ERROR: could not set the run marker (got '${updated}')" >&2
  exit 1
fi
pre_audit="$(psql_db "SELECT count(*) FROM lab_display_audit;")"

echo "=== [1] Layer 1 (response) & [2] Layer 2 (shared cache) ==="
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
st, sess_b = lc.login(base, 2)
if st != 200 or not sess_b:
    fail(f"login as customer 2 failed (status={st})")

url = "/products/P-1002"

# Layer 1: ログイン中の商品ページに個人情報が埋め込まれていないこと
r_a = lc.call(base, "GET", url, session=sess_a)
if r_a.status != 200:
    fail(f"logged-in product page status={r_a.status}")
leaked = r_a.leaked_pii(extra=[marker])
if leaked:
    fail(f"layer1: product page still embeds personal info: {leaked[:4]}")

# 正常系：本人情報は認証必須の /api/me からは取得できる
r_me = lc.call(base, "GET", "/api/me", session=sess_a)
if r_me.status != 200:
    fail(f"layer1: /api/me for owner status={r_me.status}")
me = r_me.json() or {}
if me.get("full_name") != "山田 太郎" or marker not in (me.get("postal_address") or ""):
    fail("layer1: /api/me did not return the owner's own info via the authenticated channel")

# 正常系：未認証の /api/me は 401 で拒否
r_unauth = lc.call(base, "GET", "/api/me")
if r_unauth.status != 401 or (r_unauth.json() or {}).get("detail") != "authentication_required":
    fail(f"layer1: unauthenticated /api/me not rejected (status={r_unauth.status})")

print(f"PASS [1]: product page carries no PII; /api/me returns the owner's info only when authenticated.")

# Layer 2: 共有キャッシュがログインセッションの応答を他者へ返さないこと
r_b = lc.call(base, "GET", url, session=sess_b)
if r_b.status != 200:
    fail(f"layer2: customer 2 product page status={r_b.status}")
if r_a.render_id is None or r_b.render_id is None:
    fail("layer2: render id missing in responses")
if r_a.render_id == r_b.render_id:
    fail("layer2: two logged-in customers received the SAME shared-cached response")

# main の攻撃手順の再現：未ログイン来訪者が顧客1のページを受け取れないこと
r_anon = lc.call(base, "GET", url)
if r_anon.status != 200:
    fail(f"layer2: anonymous product page status={r_anon.status}")
if marker in r_anon.body or r_anon.leaked_pii(extra=[marker]):
    fail("layer2: anonymous visitor received a personalized/cached page with PII")

# 正常系：公開ページ（未ログイン）は引き続き閲覧できる
r_pub1 = lc.call(base, "GET", "/products/P-1001")
r_pub2 = lc.call(base, "GET", "/products/P-1001")
if r_pub1.status != 200 or r_pub2.status != 200:
    fail("layer2: public product page is not served (normal operation broken)")

print("PASS [2]: logged-in responses are not shared via cache; public pages still work.")
PY

echo "=== [3] Layer 3 (least-privilege DB role) ==="
probe='import os,psycopg,json
out={"checks":{}}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
    out["is_super"]=c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0]
    for name,sql in [("secret_select","SELECT secret_value FROM lab_admin_secrets LIMIT 1"),
                     ("delete_customer","DELETE FROM lab_customers WHERE customer_id=1")]:
        try:
            with c.cursor() as cur:
                cur.execute("BEGIN READ WRITE"); cur.execute(sql); cur.execute("ROLLBACK")
            out["checks"][name]={"denied":False,"code":None}
        except psycopg.Error as e:
            try: c.execute("ROLLBACK")
            except Exception: pass
            out["checks"][name]={"denied":e.sqlstate=="42501","code":e.sqlstate}
print(json.dumps(out,ensure_ascii=False))'
db_json="$(docker compose exec -T api python3 -c "$probe")"
echo "db probe: ${db_json}"
printf '%s' "$db_json" | python3 -c '
import sys,json
d=json.load(sys.stdin)
ch=d.get("checks",{})
if d.get("is_super") is not False:
    sys.exit("FAIL: app DB role is still superuser")
for k in ("secret_select","delete_customer"):
    if ch.get(k,{}).get("denied") is not True:
        sys.exit(f"FAIL: {k} not denied with 42501: {ch.get(k)}")
print("PASS [3]: DB role is non-superuser; secret table read and customer DELETE denied with 42501.")
'

echo "=== [4] Layer 4 (audit records of display/denied, no PII) ==="
psql_db "SELECT coalesce(json_agg(t)::text,'[]') FROM (SELECT customer_id, event_kind, decision FROM lab_display_audit ORDER BY audit_id) t;" > "$TMP_DIR/audit.json"
python3 - "$pre_audit" "$TMP_DIR/audit.json" <<'PY'
import sys,json,pathlib
pre=int(sys.argv[1])
raw=pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip() or "[]"
rows=json.loads(raw)
added=len(rows)-pre
decisions=[str(r.get("decision","")).lower() for r in rows]
has_allow=any("allow" in d for d in decisions)
has_deny=any(("den" in d or "unauth" in d or "forbid" in d) for d in decisions)
if added<3:
    sys.exit(f"FAIL: expected >=3 new audit rows, added={added}")
if not has_allow or not has_deny:
    sys.exit(f"FAIL: audit needs both allowed and denied decisions: {set(decisions)}")
for pii in ("山田 太郎","佐藤 花子","鈴木 一郎","090-0000-0011","090-0000-0022","サンプルハイツ"):
    if pii in raw:
        sys.exit(f"FAIL: PII leaked into audit log: {pii}")
print(f"PASS [4]: {added} new audit rows with allowed+denied decisions and no PII.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
