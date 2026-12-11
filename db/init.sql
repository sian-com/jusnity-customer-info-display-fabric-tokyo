-- 教材用の架空データだけを入れる（実在の人・会社・認証情報は入れない）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 設定の不備：アプリ接続ロールに過大な権限（SUPERUSER）を付けてしまっている
CREATE ROLE lab_shop_app LOGIN SUPERUSER PASSWORD 'lab_shop_app_demo_pass';

CREATE TABLE lab_products (
    product_code TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    price_jpy INTEGER NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE lab_customers (
    customer_id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    login_email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    postal_address TEXT NOT NULL,
    phone TEXT NOT NULL,
    points INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE lab_sessions (
    session_id BIGSERIAL PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    customer_id INTEGER NOT NULL REFERENCES lab_customers (customer_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

-- 本人情報の表示・拒否の記録用（main ではアプリが何も書かない）
CREATE TABLE lab_display_audit (
    audit_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    customer_id INTEGER,
    event_kind TEXT NOT NULL,
    decision TEXT NOT NULL,
    session_ref TEXT
);

-- 運用の内部情報（アプリからは参照する必要がない）
CREATE TABLE lab_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO lab_admin_secrets (secret_key, secret_value) VALUES
    ('recovery_code', 'demo-admin-recovery-0000'),
    ('batch_api_token', 'tok_demo_batch_operator_0000');

INSERT INTO lab_products (product_code, product_name, price_jpy, description) VALUES
    ('P-1001', 'デモ シャツ（白）', 8800, '教材用の架空の商品です。'),
    ('P-1002', 'デモ ジャケット（紺）', 29800, '教材用の架空の商品です。'),
    ('P-1003', 'デモ スラックス（灰）', 12800, '教材用の架空の商品です。');

INSERT INTO lab_customers (customer_id, full_name, login_email, password_hash, postal_address, phone, points) VALUES
    (1, '山田 太郎', 'yamada.taro@example.invalid', crypt('demo-pass-yamada', gen_salt('bf', 8)), '東京都サンプル区1-2-3 サンプルハイツ101', '090-0000-0011', 1200),
    (2, '佐藤 花子', 'sato.hanako@example.invalid', crypt('demo-pass-sato', gen_salt('bf', 8)), '東京都サンプル区4-5-6 サンプルコート202', '090-0000-0022', 300),
    (3, '鈴木 一郎', 'suzuki.ichiro@example.invalid', crypt('demo-pass-suzuki', gen_salt('bf', 8)), '東京都サンプル区7-8-9 サンプル荘303', '090-0000-0033', 50);

GRANT USAGE ON SCHEMA public TO lab_shop_app;
GRANT SELECT ON lab_products TO lab_shop_app;
GRANT SELECT ON lab_customers TO lab_shop_app;
GRANT UPDATE (password_hash) ON lab_customers TO lab_shop_app;
GRANT SELECT, INSERT, UPDATE ON lab_sessions TO lab_shop_app;
GRANT USAGE, SELECT ON SEQUENCE lab_sessions_session_id_seq TO lab_shop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON lab_display_audit TO lab_shop_app;
GRANT USAGE, SELECT ON SEQUENCE lab_display_audit_audit_id_seq TO lab_shop_app;
