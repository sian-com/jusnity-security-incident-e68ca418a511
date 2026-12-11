-- 教材用の会員情報ハブ（架空データのみ）。実在の組織・個人・認証情報とは関係ありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_members (
    member_no       text PRIMARY KEY,
    full_name       text,
    full_name_kana  text,
    postal_address  text,
    phone           text,
    birth_date      date,
    gender          text,
    email           text,
    status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'withdrawn')),
    registered_at   timestamptz NOT NULL DEFAULT now(),
    withdrawn_at    timestamptz,
    pii_erased_at   timestamptz  -- 退会後に連絡先などを消した時刻（層4）
);

-- 取引情報（注文者の氏名・住所は法令上の保存対象という教材上の想定）
CREATE TABLE lab_orders (
    order_code       text PRIMARY KEY,
    member_no        text NOT NULL REFERENCES lab_members (member_no),
    ordered_at       date NOT NULL,
    item_name        text NOT NULL,
    quantity         integer NOT NULL,
    amount           integer NOT NULL,
    orderer_name     text,
    orderer_address  text
);

-- 連携先に発行した認証キー（値そのものではなく SHA-256 の16進表記を保存する）
CREATE TABLE api_client_keys (
    key_id          serial PRIMARY KEY,
    client_name     text NOT NULL UNIQUE,
    key_digest      text NOT NULL UNIQUE,
    status          text NOT NULL CHECK (status IN ('active', 'revoked')),
    issued_at       timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz,
    revoked_at      timestamptz,
    allowed_client  text  -- このキーを使ってよい連携先（Compose のサービス名）
);

-- 層3：キーの利用記録（取得件数の上限の計算と、あとからの調査に使う）。キーの値・個人情報は入れない。
CREATE TABLE lab_client_access_log (
    log_id          bigserial PRIMARY KEY,
    logged_at       timestamptz NOT NULL DEFAULT now(),
    key_id          integer REFERENCES api_client_keys (key_id),
    source_ip       text NOT NULL,
    endpoint        text NOT NULL,
    target_ref      text NOT NULL,
    decision        text NOT NULL CHECK (decision IN ('allowed', 'not_found', 'denied_invalid_key', 'denied_environment', 'denied_bad_request', 'denied_rate_limited')),
    returned_count  integer NOT NULL CHECK (returned_count >= 0)
);
CREATE INDEX lab_client_access_log_key_time ON lab_client_access_log (key_id, logged_at);

INSERT INTO lab_members (member_no, full_name, full_name_kana, postal_address, phone, birth_date, gender, email, status, withdrawn_at) VALUES
    ('M-0001', '山田 太郎', 'ヤマダ タロウ', '東京都サンプル区1-1-1', '090-0000-0011', '1985-04-01', 'male',   'taro.yamada@example.invalid',    'active', NULL),
    ('M-0002', '佐藤 花子', 'サトウ ハナコ', '東京都サンプル区2-2-2', '090-0000-0022', '1990-07-07', 'female', 'hanako.sato@example.invalid',    'active', NULL),
    ('M-0003', '渡辺 健太', 'ワタナベ ケンタ', '東京都サンプル区3-3-3', '090-0000-0033', '1988-12-24', 'male',   'kenta.watanabe@example.invalid', 'active', NULL),
    ('M-0004', '鈴木 一郎', 'スズキ イチロウ', '東京都サンプル区4-4-4', '090-0000-0041', '1979-03-15', 'male',   'ichiro.suzuki@example.invalid',  'withdrawn', now() - make_interval(days => 400)),
    ('M-0005', '伊藤 美咲', 'イトウ ミサキ',   '東京都サンプル区5-5-5', '090-0000-0042', '1979-06-20', 'female', 'misaki.ito@example.invalid',     'withdrawn', now() - make_interval(days => 40)),
    ('M-0006', '中村 彩',   'ナカムラ アヤ',   '東京都サンプル区6-6-6', '090-0000-0043', '1979-09-09', 'female', 'aya.nakamura@example.invalid',   'withdrawn', now() - make_interval(days => 95));

INSERT INTO lab_members (member_no, full_name, full_name_kana, postal_address, phone, birth_date, gender, email, status)
SELECT 'M-' || (1000 + n),
       '架空 会員' || n,
       'カクウ カイイン' || n,
       '東京都サンプル区' || n || '-1',
       '090-0000-00' || lpad(((n % 50) + 50)::text, 2, '0'),
       date '1980-01-01' + n,
       CASE WHEN n % 2 = 0 THEN 'female' ELSE 'male' END,
       'member' || n || '@example.invalid',
       'active'
FROM generate_series(1, 240) AS n;

INSERT INTO lab_orders (order_code, member_no, ordered_at, item_name, quantity, amount, orderer_name, orderer_address) VALUES
    ('ORD-7001', 'M-0004', '2025-08-10', 'サンプル石けん',     2, 1760, '鈴木 一郎', '東京都サンプル区4-4-4'),
    ('ORD-7002', 'M-0005', '2026-09-01', 'サンプルクリーム',   1, 1320, '伊藤 美咲', '東京都サンプル区5-5-5'),
    ('ORD-7003', 'M-0003', '2026-10-05', 'サンプル手ぬぐい',   3, 2970, '渡辺 健太', '東京都サンプル区3-3-3'),
    ('ORD-7004', 'M-0001', '2026-10-12', 'サンプル石けん',     1,  880, '山田 太郎', '東京都サンプル区1-1-1'),
    ('ORD-7005', 'M-0002', '2026-10-20', 'サンプルハンカチ',   4, 1600, '佐藤 花子', '東京都サンプル区2-2-2');

INSERT INTO lab_orders (order_code, member_no, ordered_at, item_name, quantity, amount, orderer_name, orderer_address)
SELECT 'ORD-' || (5000 + n), 'M-' || (1000 + n), date '2026-06-01' + (n % 120), 'サンプル商品', 1, 1000 + n,
       '架空 会員' || n, '東京都サンプル区' || n || '-1'
FROM generate_series(1, 240) AS n;

-- 連携先のキー。運用担当は流出の疑いがある v1 を「revoked」にし、v2 を発行した、という教材上の設定。
INSERT INTO api_client_keys (client_name, key_digest, status, issued_at, expires_at, revoked_at, allowed_client) VALUES
    ('partner-pos-v1',    encode(sha256(convert_to('lab_key_partner_v1_leaked', 'UTF8')), 'hex'), 'revoked',
        now() - make_interval(days => 700), now() + make_interval(days => 30), now() - make_interval(days => 2), 'partner'),
    ('partner-pos-v2',    encode(sha256(convert_to('lab_key_partner_v2', 'UTF8')), 'hex'),        'active',
        now() - make_interval(days => 2),   now() + make_interval(days => 365), NULL, 'partner'),
    ('partner-trial-v0',  encode(sha256(convert_to('lab_key_partner_trial_v0', 'UTF8')), 'hex'),  'active',
        now() - make_interval(days => 900), now() - make_interval(days => 30), NULL, 'partner');

GRANT CONNECT ON DATABASE lab_member_hub TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT, UPDATE ON lab_members TO lab_app;
GRANT SELECT ON lab_orders TO lab_app;
GRANT SELECT ON api_client_keys TO lab_app;
-- 利用記録はアプリから追記と集計だけ（更新・削除はできない）
GRANT SELECT, INSERT ON lab_client_access_log TO lab_app;
GRANT USAGE ON SEQUENCE lab_client_access_log_log_id_seq TO lab_app;
