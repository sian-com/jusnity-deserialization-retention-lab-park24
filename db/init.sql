-- 架空の会員サイトの初期データ（演習用の架空データだけ。実在の人物・事業者・駅とは関係ありません）

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

CREATE TABLE lab_meta (
    seed TEXT NOT NULL
);

CREATE TABLE stations (
    station_id TEXT PRIMARY KEY,
    area TEXT NOT NULL,
    name TEXT NOT NULL
);

-- 会員の情報と本人確認書類の画像を1行で「一体で」管理する（教材の設定）
CREATE TABLE members (
    member_id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    birth_date DATE NOT NULL,
    license_no TEXT,
    id_image_path TEXT,
    verified_at TIMESTAMPTZ,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'withdrawn')),
    withdrawn_at TIMESTAMPTZ,
    token_hash TEXT UNIQUE
);

-- 貸渡しの記録（取引の記録）
CREATE TABLE rentals (
    rental_id SERIAL PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES members (member_id) ON DELETE CASCADE,
    station_id TEXT NOT NULL REFERENCES stations (station_id),
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ NOT NULL,
    amount_yen INTEGER NOT NULL
);

-- 使っている部品の台帳と、保守が終わった部品を使い続けるときのリスク受容の記録
CREATE TABLE component_inventory (
    component TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    description TEXT NOT NULL,
    support_ended_on DATE,
    in_use BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE risk_acceptances (
    acceptance_id SERIAL PRIMARY KEY,
    component TEXT NOT NULL REFERENCES component_inventory (component),
    approver_role TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    approved_on DATE NOT NULL DEFAULT current_date,
    expires_on DATE,
    compensating_control TEXT,
    note TEXT NOT NULL DEFAULT ''
);

INSERT INTO lab_meta (seed) VALUES ('legacy-state-v1');

INSERT INTO stations (station_id, area, name) VALUES
    ('st-n01', 'north', 'サンプル北口ステーション'),
    ('st-n02', 'north', 'サンプル北公園ステーション'),
    ('st-n03', 'north', 'サンプル北通りステーション'),
    ('st-n04', 'north', 'サンプル北台ステーション'),
    ('st-n05', 'north', 'サンプル北の森ステーション'),
    ('st-s01', 'south', 'サンプル南口ステーション'),
    ('st-s02', 'south', 'サンプル南浜ステーション'),
    ('st-e01', 'east', 'サンプル東町ステーション'),
    ('st-e02', 'east', 'サンプル東坂ステーション');

-- 架空の会員（ログイン用のトークンは持たない見本の行。演習では API で会員を登録する）
INSERT INTO members (name, address, birth_date, license_no, id_image_path, verified_at, joined_at, status, withdrawn_at) VALUES
    ('山田 太郎', '東京都サンプル区1-2-3', '1990-04-01', 'LAB-DL-000101', 'id_images/seed-0001.svg',
        now() - interval '2 years', now() - interval '2 years', 'active', NULL),
    ('佐藤 花子', '東京都サンプル区4-5-6', '1985-07-15', 'LAB-DL-000102', 'id_images/seed-0002.svg',
        now() - interval '6 years', now() - interval '6 years', 'withdrawn', now() - interval '3 years'),
    ('鈴木 一郎', '東京都サンプル区7-8-9', '1978-11-30', 'LAB-DL-000103', 'id_images/seed-0003.svg',
        now() - interval '12 years', now() - interval '12 years', 'withdrawn', now() - interval '8 years'),
    ('高橋 美咲', '東京都サンプル区2-4-6', '1999-02-20', 'LAB-DL-000104', 'id_images/seed-0004.svg',
        now() - interval '10 days', now() - interval '10 days', 'active', NULL);

INSERT INTO rentals (member_id, station_id, started_at, ended_at, amount_yen) VALUES
    (1, 'st-n01', now() - interval '20 days', now() - interval '20 days' + interval '3 hours', 2640),
    (2, 'st-s01', now() - interval '4 years', now() - interval '4 years' + interval '2 hours', 1760),
    (2, 'st-e02', now() - interval '3 years 2 days', now() - interval '3 years 2 days' + interval '1 hour', 880),
    (3, 'st-n02', now() - interval '9 years', now() - interval '9 years' + interval '5 hours', 4400),
    (4, 'st-e01', now() - interval '5 days', now() - interval '5 days' + interval '2 hours', 1760);

INSERT INTO component_inventory (component, version, description, support_ended_on, in_use) VALUES
    ('legacy-state', '1.4.2', 'フォームの状態の直列化部品（架空。提供側の保守は終了）', '2012-03-31', true);

-- 継続利用の判断はシステム部門だけで行い、期限も代替措置も記録していない（教材の設定）
INSERT INTO risk_acceptances (component, approver_role, approved_by, approved_on, expires_on, compensating_control, note) VALUES
    ('legacy-state', 'system_dept', '架空のシステム部門', '2022-04-01', NULL, NULL,
        '後継の部品への移行が終わるまで継続利用（期限の定めなし・経営層への付議なし）');

GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_meta, stations, component_inventory TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON members, rentals TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON risk_acceptances TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
