#!/usr/bin/env python3
"""教材用の小さな HTTP ヘルパー。reproduce.sh / verify_fixed.sh から import して使う。

このラボ（127.0.0.1 の自分のコンテナ）だけに対して使う。第三者のシステムには使わない。
顧客の資格情報・住所・電話はすべて init.sql の架空データ（山田 太郎 等）。
"""
import json
import re
import urllib.error
import urllib.request

COOKIE_NAME = "demo_sid"

# init.sql と対応する架空アカウント（鍵: 顧客番号, 名前, メール, デモ用パスワード, 電話）
ACCOUNTS = {
    1: ("山田 太郎", "yamada.taro@example.invalid", "demo-pass-yamada", "090-0000-0011"),
    2: ("佐藤 花子", "sato.hanako@example.invalid", "demo-pass-sato", "090-0000-0022"),
    3: ("鈴木 一郎", "suzuki.ichiro@example.invalid", "demo-pass-suzuki", "090-0000-0033"),
}

# 応答に現れてはいけない個人情報の目印（住所の数字部分は実行ごとの marker で確認する）
PII_MARKERS = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎",
    "yamada.taro@example.invalid", "sato.hanako@example.invalid", "suzuki.ichiro@example.invalid",
    "090-0000-0011", "090-0000-0022", "090-0000-0033",
    "サンプルハイツ", "サンプルコート", "サンプル荘",
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class Resp:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    @property
    def render_id(self):
        m = re.search(r'name="lab-render-id" content="([^"]+)"', self.body)
        return m.group(1) if m else None

    def leaked_pii(self, extra=()):
        found = [m for m in PII_MARKERS if m in self.body]
        found += [m for m in extra if m and m in self.body]
        return found


def call(base, method, path, session=None, body=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if session:
        headers["Cookie"] = f"{COOKIE_NAME}={session}"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=8) as r:
            return Resp(r.status, r.headers, r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return Resp(e.code, e.headers, e.read().decode("utf-8", "replace"))


def session_from_headers(headers):
    for raw in headers.get_all("Set-Cookie") or []:
        m = re.match(r"\s*" + COOKIE_NAME + r"=([^;]*)", raw)
        if m and m.group(1):
            return m.group(1).strip('"')
    return None


def login(base, customer_id, password=None):
    """ログインしてセッション識別子を返す。失敗時は (status, None)。"""
    _, email, pw, _ = ACCOUNTS[customer_id]
    r = call(base, "POST", "/login", body={"email": email, "password": password or pw})
    return r.status, session_from_headers(r.headers)
