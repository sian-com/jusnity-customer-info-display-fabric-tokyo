"""教材用の小さな通販デモ（修正済みの構成）。実在のサービスとは関係ありません。"""
import hashlib
import html
import os
import secrets
import uuid
from typing import Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-shop-display-lab"
SESSION_COOKIE = "demo_sid"
SESSION_MAX_AGE = 1800
NO_STORE = {"Cache-Control": "no-store"}

app = FastAPI(title="Demo Apparel Shop (lab)", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    email: str = Field(max_length=128)
    password: str = Field(max_length=128)


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def record_audit(conn, customer_id: Optional[int], event_kind: str, decision: str, session_ref: Optional[str]) -> None:
    # 個人情報の本文は書かない。セッション識別子はハッシュの先頭だけを残す。
    ref = (token_digest(session_ref)[:16] if session_ref else None)
    conn.execute(
        "INSERT INTO lab_display_audit (customer_id, event_kind, decision, session_ref) VALUES (%s, %s, %s, %s)",
        (customer_id, event_kind, decision, ref),
    )
    conn.commit()


def find_customer(conn, request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        return None, None
    row = conn.execute(
        """
        SELECT c.customer_id, c.full_name, c.login_email, c.postal_address, c.phone, c.points
        FROM lab_sessions s
        JOIN lab_customers c ON c.customer_id = s.customer_id
        WHERE s.token_sha256 = %s
          AND s.revoked_at IS NULL
          AND s.created_at > now() - make_interval(secs => %s)
        """,
        (token_digest(token), SESSION_MAX_AGE),
    ).fetchone()
    if not row:
        return None, None
    return row, token


def render_page(title: str, body_html: str) -> str:
    render_id = uuid.uuid4().hex
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        f"<meta name=\"lab-render-id\" content=\"{render_id}\">"
        f"<title>{html.escape(title)}</title></head><body>{body_html}</body></html>"
    )


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_products").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "products": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    with get_conn() as conn:
        rows = conn.execute("SELECT product_code, product_name FROM lab_products ORDER BY product_code").fetchall()
    items = "".join(
        f"<li><a href='/products/{html.escape(r['product_code'])}'>{html.escape(r['product_name'])}</a></li>"
        for r in rows
    )
    return HTMLResponse(render_page("デモ通販（教材）", f"<h1>デモ通販（教材）</h1><ul>{items}</ul>"))


@app.post("/login")
def login(payload: LoginIn):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT customer_id FROM lab_customers WHERE login_email = %s AND password_hash = crypt(%s, password_hash)",
            (payload.email, payload.password),
        ).fetchone()
        if not row:
            return JSONResponse(status_code=401, content={"detail": "invalid_credentials"}, headers=NO_STORE)
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO lab_sessions (token_sha256, customer_id) VALUES (%s, %s)",
            (token_digest(token), row["customer_id"]),
        )
        conn.commit()
    resp = JSONResponse({"status": "ok", "customer_id": row["customer_id"]}, headers=NO_STORE)
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, path="/", httponly=True, samesite="lax")
    return resp


@app.get("/products/{code}", response_class=HTMLResponse)
def product_page(code: str, request: Request):
    with get_conn() as conn:
        product = conn.execute(
            "SELECT product_code, product_name, price_jpy, description FROM lab_products WHERE product_code = %s",
            (code,),
        ).fetchone()
        if not product:
            return HTMLResponse(render_page("見つかりません", "<h1>商品が見つかりません</h1>"), status_code=404)
        customer, token = find_customer(conn, request)
        actor_id = customer["customer_id"] if customer else None
        record_audit(conn, actor_id, "product_view", "allowed", token)

    body = (
        f"<h1>{html.escape(product['product_name'])}</h1>"
        f"<p>商品番号：{html.escape(product['product_code'])}</p>"
        f"<p>価格：{product['price_jpy']:,}円（税込）</p>"
        f"<p>{html.escape(product['description'])}</p>"
    )
    if customer:
        # 個人情報はページに埋め込まない。本人情報は認証必須の /api/me から取得する。
        body += (
            "<section id='member-panel'><h2>クイック購入</h2>"
            "<p>ログイン中です。お届け先などの会員情報は会員情報画面でご確認ください。</p>"
            "<p data-fetch='/api/me'>（会員情報はこのページには表示しません）</p>"
            "</section>"
        )
    else:
        body += "<p><a href='/'>ログインするとクイック購入を使えます</a></p>"

    resp = HTMLResponse(render_page(product["product_name"], body))
    resp.headers["Vary"] = "Cookie"
    if customer:
        # ログイン済みの応答は共有キャッシュに保存させない（念のためのアプリ側の指示）
        resp.headers["Cache-Control"] = "private, no-store"
        resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, path="/", httponly=True, samesite="lax")
    else:
        resp.headers["Cache-Control"] = "public, max-age=300"
    return resp


@app.get("/api/me")
def me(request: Request):
    with get_conn() as conn:
        customer, token = find_customer(conn, request)
        if not customer:
            record_audit(conn, None, "me_view", "denied_unauthenticated", token)
            return JSONResponse(status_code=401, content={"detail": "authentication_required"}, headers=NO_STORE)
        record_audit(conn, customer["customer_id"], "me_view", "allowed", token)
    return JSONResponse(dict(customer), headers=NO_STORE)


@app.post("/api/password")
def change_password(payload: PasswordIn, request: Request):
    with get_conn() as conn:
        customer, token = find_customer(conn, request)
        if not customer:
            record_audit(conn, None, "password_change", "denied_unauthenticated", token)
            return JSONResponse(status_code=401, content={"detail": "authentication_required"}, headers=NO_STORE)
        ok = conn.execute(
            "SELECT 1 FROM lab_customers WHERE customer_id = %s AND password_hash = crypt(%s, password_hash)",
            (customer["customer_id"], payload.current_password),
        ).fetchone()
        if not ok:
            record_audit(conn, customer["customer_id"], "password_change", "denied_invalid_password", token)
            return JSONResponse(status_code=403, content={"detail": "invalid_current_password"}, headers=NO_STORE)
        if not (8 <= len(payload.new_password) <= 72):
            return JSONResponse(status_code=400, content={"detail": "invalid_new_password"}, headers=NO_STORE)
        conn.execute(
            "UPDATE lab_customers SET password_hash = crypt(%s, gen_salt('bf', 8)) WHERE customer_id = %s",
            (payload.new_password, customer["customer_id"]),
        )
        # パスワード変更時は現在のセッション以外の既存セッションを失効させる
        conn.execute(
            "UPDATE lab_sessions SET revoked_at = now() WHERE customer_id = %s AND revoked_at IS NULL AND token_sha256 <> %s",
            (customer["customer_id"], token_digest(token)),
        )
        record_audit(conn, customer["customer_id"], "password_change", "allowed", token)
    return JSONResponse({"status": "ok"}, headers=NO_STORE)
