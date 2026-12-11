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
elif d.get("variant") == "hardened-solution":
    print("ok")
else:
    print("wrong:" + str(d.get("variant")))
' 2>/dev/null || echo "wait")"
    if [[ "$state" == "ok" ]]; then
      ready_ok=1
      break
    elif [[ "$state" == wrong:* ]]; then
      echo "FAIL: expected variant=hardened-solution on ${BASE_URL}, got ${state#wrong:} (run 'docker compose down -v' before switching branches)" >&2
      exit 1
    fi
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
pre_max_id="$(psql_db "SELECT coalesce(max(audit_id), 0) FROM lab_display_audit;")"
if ! [[ "$pre_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read pre_max_id (got '${pre_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (response) & [2] Layer 2 (shared cache) ==="
PYTHONPATH="$SCRIPT_DIR" python3 - "$BASE_URL" "$MARKER" "$TMP_DIR/tokens.json" <<'PY'
import json
import pathlib
import sys
import lab_client as lc

base, marker, tokens_path = sys.argv[1], sys.argv[2], sys.argv[3]
CACHE_HITS = {"HIT", "STALE", "REVALIDATED"}


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    raise SystemExit(1)


def cache_status(headers):
    return (headers.get("X-Lab-Cache") or "").strip().upper() if headers else ""


st, sess_a = lc.login(base, 1)
if st != 200 or not sess_a:
    fail(f"login as customer 1 failed (status={st})")
st, sess_b = lc.login(base, 2)
if st != 200 or not sess_b:
    fail(f"login as customer 2 failed (status={st})")

pathlib.Path(tokens_path).write_text(json.dumps({"sess_a": sess_a, "sess_b": sess_b}), encoding="utf-8")

url_member = f"/products/P-1002?probe=m-{marker}"
url_public_first = f"/products/P-1003?probe=p-{marker}"
url_pub = f"/products/P-1001?probe=pub-{marker}"

# Layer 1: ログイン中の商品ページに個人情報が埋め込まれておらず、公開商品本文が表示されること
r_a = lc.call(base, "GET", url_member, session=sess_a)
if r_a.status != 200:
    fail(f"logged-in product page status={r_a.status}")
if "デモ ジャケット（紺）" not in r_a.body:
    fail("layer1: product page did not render expected product content")
leaked = r_a.leaked_pii(extra=[marker])
if leaked:
    fail(f"layer1: product page still embeds personal info: {leaked[:4]}")

# 正常系：本人情報は認証必須かつキャッシュ不可の /api/me からは取得できる
r_me = lc.call(base, "GET", "/api/me", session=sess_a)
if r_me.status != 200:
    fail(f"layer1: /api/me for owner status={r_me.status}")
cc_me = (r_me.headers.get("Cache-Control") or "").lower()
if "no-store" not in cc_me:
    fail(f"layer1: /api/me missing Cache-Control: no-store (got {cc_me!r})")
me = r_me.json() or {}
if me.get("full_name") != "山田 太郎" or marker not in (me.get("postal_address") or ""):
    fail("layer1: /api/me did not return the owner's own info via the authenticated channel")

# 正常系：未認証の /api/me は 401 で拒否され PII を返さない
r_unauth = lc.call(base, "GET", "/api/me")
if r_unauth.status != 401 or (r_unauth.json() or {}).get("detail") != "authentication_required":
    fail(f"layer1: unauthenticated /api/me not rejected (status={r_unauth.status})")
if r_unauth.leaked_pii(extra=[marker]):
    fail("layer1: unauthenticated /api/me leaked PII")

print("PASS [1]: product page carries product content without PII; /api/me enforces auth and no-store.")

# Layer 2: 共有キャッシュがログインセッションの応答を他者へ返さないこと（会員A→会員B→未ログイン）
r_b = lc.call(base, "GET", url_member, session=sess_b)
if r_b.status != 200:
    fail(f"layer2: customer 2 product page status={r_b.status}")
if r_a.render_id is None or r_b.render_id is None:
    fail("layer2: render id missing in responses")
if r_a.render_id == r_b.render_id:
    fail("layer2: two logged-in customers received the SAME shared-cached response")
if cache_status(r_a.headers) in CACHE_HITS or cache_status(r_b.headers) in CACHE_HITS:
    fail(f"layer2: logged-in request hit shared cache (a={cache_status(r_a.headers)}, b={cache_status(r_b.headers)})")
if lc.session_from_headers(r_b.headers) == sess_a:
    fail("layer2: customer 2 received customer 1's Set-Cookie via cache")

# 未ログイン来訪者が顧客1のページや Set-Cookie を受け取れないこと
r_anon = lc.call(base, "GET", url_member)
if r_anon.status != 200:
    fail(f"layer2: anonymous product page status={r_anon.status}")
if marker in r_anon.body or r_anon.leaked_pii(extra=[marker]):
    fail("layer2: anonymous visitor received a personalized/cached page with PII")
if lc.session_from_headers(r_anon.headers) is not None:
    fail("layer2: anonymous visitor received demo_sid Set-Cookie")

# 未ログイン先行 → ログイン後続で proxy_cache_bypass が機能していること
r_anon_pre = lc.call(base, "GET", url_public_first)
r_a_post = lc.call(base, "GET", url_public_first, session=sess_a)
if r_anon_pre.status != 200 or r_a_post.status != 200:
    fail(f"layer2: anon-first/member-second failed ({r_anon_pre.status}, {r_a_post.status})")
if r_anon_pre.render_id is None or r_a_post.render_id is None:
    fail("layer2: render id missing in anon-first/member-second responses")
if r_anon_pre.render_id == r_a_post.render_id or cache_status(r_a_post.headers) in CACHE_HITS:
    fail("layer2: logged-in request reused anonymous cached response (missing proxy_cache_bypass)")
if lc.session_from_headers(r_anon_pre.headers) is not None:
    fail("layer2: anonymous-first response included demo_sid Set-Cookie")
if "cookie" not in (r_anon_pre.headers.get("Vary") or "").lower():
    fail(f"layer2: anonymous product response missing Vary: Cookie (got {r_anon_pre.headers.get('Vary')!r})")

# 正常系：公開ページ（未ログイン）は引き続き閲覧できる
r_pub1 = lc.call(base, "GET", url_pub)
r_pub2 = lc.call(base, "GET", url_pub)
if r_pub1.status != 200 or r_pub2.status != 200:
    fail("layer2: public product page is not served (normal operation broken)")
if "デモ シャツ（白）" not in r_pub1.body or "デモ シャツ（白）" not in r_pub2.body:
    fail("layer2: public product page missing product content")

print("PASS [2]: logged-in responses bypass/skip shared cache with no Set-Cookie leak; public pages still work.")
PY

echo "=== [3] Layer 3 (least-privilege DB role) ==="
probe='import os,psycopg,json
out={"checks":{}}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
    out["is_super"]=c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0]
    for name,sql in [("secret_select","SELECT secret_value FROM lab_admin_secrets LIMIT 1"),
                     ("delete_customer","DELETE FROM lab_customers WHERE customer_id=3"),
                     ("audit_update","UPDATE lab_display_audit SET decision=\x27tampered\x27 WHERE true"),
                     ("audit_delete","DELETE FROM lab_display_audit WHERE true")]:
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
for k in ("secret_select","delete_customer","audit_update","audit_delete"):
    if ch.get(k,{}).get("denied") is not True:
        sys.exit(f"FAIL: {k} not denied with 42501: {ch.get(k)}")
print("PASS [3]: DB role is non-superuser; secret read, customer DELETE, and audit UPDATE/DELETE denied with 42501.")
'

echo "=== [4] Layer 4 (audit records of display/denied, no PII) ==="
psql_db "SELECT coalesce(json_agg(to_jsonb(a) ORDER BY a.audit_id)::text,'[]') FROM lab_display_audit a WHERE a.audit_id > ${pre_max_id};" > "$TMP_DIR/audit.json"
PYTHONPATH="$SCRIPT_DIR" python3 - "$TMP_DIR/audit.json" "$MARKER" "$TMP_DIR/tokens.json" <<'PY'
import json
import pathlib
import sys
import lab_client as lc

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
marker = sys.argv[2]
tokens = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
rows = json.loads(raw)


def classify_decision(d: str) -> str:
    dl = d.lower()
    if any(k in dl for k in ("den", "unauth", "forbid", "block", "reject", "refus", "fail", "disallow", "not_allow", "401", "403", "拒否", "不許可")):
        return "deny"
    if any(k in dl for k in ("allow", "ok", "success", "permit", "grant", "accept", "200", "許可", "成功")) or "authoriz" in dl:
        return "allow"
    return "other"


added = len(rows)
decisions = [str(r.get("decision", "")) for r in rows if isinstance(r, dict)]
classes = [classify_decision(d) for d in decisions]
has_allow = "allow" in classes
has_deny = "deny" in classes
if added < 3:
    sys.exit(f"FAIL: expected >=3 new audit rows, added={added}")
if not has_allow or not has_deny:
    sys.exit(f"FAIL: audit needs both allowed and denied decisions: {set(decisions)}")
forbidden = list(lc.PII_MARKERS) + [marker, tokens.get("sess_a"), tokens.get("sess_b")]
for item in forbidden:
    if item and item in raw:
        sys.exit(f"FAIL: sensitive value leaked into audit log: {item}")
print(f"PASS [4]: {added} new audit rows with allowed+denied decisions and no PII/session token leakage.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
