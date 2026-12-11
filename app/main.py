"""教材用の小さな通販デモ（脆弱性のある構成）。実在のサービスとは関係ありません。"""
import hashlib
import html
import os
import secrets
import uuid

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


def find_customer(conn, request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        return None, None
    row = conn.execute(
        """
        SELECT c.customer_id, c.full_name, c.login_email, c.postal_address, c.phone, c.points
        FROM lab_sessions s
        JOIN lab_customers c ON c.customer_id = s.customer_id
        WHERE s.token_sha256 = %s AND s.revoked_at IS NULL
        """,
        (token_digest(token),),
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
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "products": cnt}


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
    resp = JSONResponse({"status": "ok", "customer_id": row["customer_id"]}, headers=NO_STORE)
    resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, path="/", httponly=False, samesite=None)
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

    body = (
        f"<h1>{html.escape(product['product_name'])}</h1>"
        f"<p>商品番号：{html.escape(product['product_code'])}</p>"
        f"<p>価格：{product['price_jpy']:,}円（税込）</p>"
        f"<p>{html.escape(product['description'])}</p>"
    )
    if customer:
        # 会員向けのクイック購入欄（ページの中に会員の情報を埋め込んで表示する）
        body += (
            "<section id='member-panel'><h2>クイック購入</h2><dl>"
            f"<dt>お名前</dt><dd>{html.escape(customer['full_name'])} 様</dd>"
            f"<dt>お届け先</dt><dd>{html.escape(customer['postal_address'])}</dd>"
            f"<dt>電話番号</dt><dd>{html.escape(customer['phone'])}</dd>"
            f"<dt>メールアドレス</dt><dd>{html.escape(customer['login_email'])}</dd>"
            f"<dt>保有ポイント</dt><dd>{customer['points']}</dd>"
            "</dl></section>"
        )
    else:
        body += "<p><a href='/'>ログインするとクイック購入を使えます</a></p>"

    resp = HTMLResponse(render_page(product["product_name"], body))
    resp.headers["Cache-Control"] = "public, max-age=300"
    if customer:
        # ログインの有効期限を延ばす
        resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, path="/", httponly=False, samesite=None)
    return resp


@app.get("/api/me")
def me(request: Request):
    with get_conn() as conn:
        customer, _ = find_customer(conn, request)
    if not customer:
        return JSONResponse(status_code=401, content={"detail": "authentication_required"}, headers=NO_STORE)
    return JSONResponse(dict(customer), headers=NO_STORE)


@app.post("/api/password")
def change_password(payload: PasswordIn, request: Request):
    with get_conn() as conn:
        customer, _ = find_customer(conn, request)
        if not customer:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"}, headers=NO_STORE)
        ok = conn.execute(
            "SELECT 1 FROM lab_customers WHERE customer_id = %s AND password_hash = crypt(%s, password_hash)",
            (customer["customer_id"], payload.current_password),
        ).fetchone()
        if not ok:
            return JSONResponse(status_code=403, content={"detail": "invalid_current_password"}, headers=NO_STORE)
        if not (8 <= len(payload.new_password) <= 72):
            return JSONResponse(status_code=400, content={"detail": "invalid_new_password"}, headers=NO_STORE)
        conn.execute(
            "UPDATE lab_customers SET password_hash = crypt(%s, gen_salt('bf', 8)) WHERE customer_id = %s",
            (payload.new_password, customer["customer_id"]),
        )
    return JSONResponse({"status": "ok"}, headers=NO_STORE)
