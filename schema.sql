-- =====================================================================
-- TorWatch - Schema PostgreSQL
-- Idempotente: pode ser reaplicado em upgrades (install.sh o executa
-- sempre). Requer PostgreSQL 15+ (Debian 13 traz o 17).
-- =====================================================================

SET client_min_messages = warning;

-- ---------------------------------------------------------------------
-- Usuários, sessões e autenticação
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                    BIGSERIAL PRIMARY KEY,
    username              VARCHAR(64)  NOT NULL,
    full_name             VARCHAR(160) NOT NULL DEFAULT '',
    email                 VARCHAR(254) NOT NULL DEFAULT '',
    password_hash         TEXT         NOT NULL,
    role                  VARCHAR(16)  NOT NULL DEFAULT 'analyst'
                          CHECK (role IN ('admin', 'analyst')),
    active                BOOLEAN      NOT NULL DEFAULT TRUE,
    must_change_password  BOOLEAN      NOT NULL DEFAULT FALSE,
    failed_logins         INTEGER      NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    last_login_at         TIMESTAMPTZ,
    last_login_ip         INET,
    password_changed_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_uq ON users (lower(username));

CREATE TABLE IF NOT EXISTS sessions (
    -- Guardamos apenas o SHA-256 do token; o token em claro só existe no cookie.
    token_hash   CHAR(64)    PRIMARY KEY,
    user_id      BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   CHAR(64)    NOT NULL,
    ip           INET,
    user_agent   VARCHAR(400) NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions (expires_at);

-- Tentativas de login (força bruta por IP e por conta)
CREATE TABLE IF NOT EXISTS login_attempts (
    id         BIGSERIAL PRIMARY KEY,
    ip         INET        NOT NULL,
    username   VARCHAR(64) NOT NULL DEFAULT '',
    success    BOOLEAN     NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS login_attempts_ip_idx ON login_attempts (ip, created_at DESC);

-- Log de auditoria
CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id    BIGINT REFERENCES users(id) ON DELETE SET NULL,
    username   VARCHAR(64) NOT NULL DEFAULT '',
    ip         INET,
    action     VARCHAR(64) NOT NULL,
    details    JSONB       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS audit_log_created_idx ON audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_action_idx ON audit_log (action, created_at DESC);

-- ---------------------------------------------------------------------
-- Configurações (chave/valor editáveis no painel)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS settings (
    key        VARCHAR(64) PRIMARY KEY,
    value      JSONB       NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL
);

INSERT INTO settings (key, value) VALUES
    ('crawler_enabled',          'true'),
    ('discover_new_domains',     'true'),
    ('crawler_workers',          '2'),
    ('log_retention_days',       '7'),
    ('i2p_enabled',              'true'),
    ('smtp_enabled',             'false'),
    ('smtp_port',                '587'),
    ('smtp_security',            '"starttls"'),
    ('smtp_min_severity',        '"medium"'),
    ('smtp_max_per_hour',        '30'),
    ('max_depth_global',         '3'),
    ('request_delay_min',        '5'),
    ('request_delay_max',        '15'),
    ('request_timeout',          '60'),
    ('max_page_bytes',           '2097152'),
    ('max_pages_per_domain',     '500'),
    ('max_retries',              '3'),
    ('user_agent',               '"Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"'),
    ('webhook_enabled',          'false'),
    ('webhook_url',              '""'),
    ('webhook_min_severity',     '"high"'),
    ('session_idle_minutes',     '30')
ON CONFLICT (key) DO NOTHING;

-- ---------------------------------------------------------------------
-- Fontes (seeds), domínios .onion e fila de coleta
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sources (
    id                    BIGSERIAL PRIMARY KEY,
    name                  VARCHAR(160) NOT NULL DEFAULT '',
    url                   TEXT         NOT NULL UNIQUE,
    max_depth             SMALLINT     NOT NULL DEFAULT 1 CHECK (max_depth BETWEEN 0 AND 5),
    same_domain_only      BOOLEAN      NOT NULL DEFAULT TRUE,
    recrawl_hours         INTEGER      NOT NULL DEFAULT 24 CHECK (recrawl_hours >= 1),
    enabled               BOOLEAN      NOT NULL DEFAULT TRUE,
    notes                 TEXT         NOT NULL DEFAULT '',
    last_scheduled_at     TIMESTAMPTZ,
    created_by            BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS domains (
    id             BIGSERIAL PRIMARY KEY,
    host           VARCHAR(70) NOT NULL UNIQUE,
    first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_ok_at     TIMESTAMPTZ,
    blocked        BOOLEAN     NOT NULL DEFAULT FALSE
);

-- Linhas que se repetem entre as páginas do domínio (menu, rodapé...)
ALTER TABLE domains ADD COLUMN IF NOT EXISTS boilerplate TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE domains ADD COLUMN IF NOT EXISTS boilerplate_at TIMESTAMPTZ;
-- onion = descoberto pelo crawler; api = origem virtual de um conector (ransomware.live, OTX...)
ALTER TABLE domains ADD COLUMN IF NOT EXISTS kind VARCHAR(8) NOT NULL DEFAULT 'onion';

CREATE TABLE IF NOT EXISTS crawl_queue (
    id            BIGSERIAL PRIMARY KEY,
    url           TEXT        NOT NULL UNIQUE,
    host          VARCHAR(70) NOT NULL,
    source_id     BIGINT REFERENCES sources(id) ON DELETE CASCADE,
    depth         SMALLINT    NOT NULL DEFAULT 0,
    status        VARCHAR(16) NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'in_progress', 'done', 'error', 'skipped')),
    attempts      SMALLINT    NOT NULL DEFAULT 0,
    last_error    TEXT        NOT NULL DEFAULT '',
    next_run_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at     TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS crawl_queue_pick_idx ON crawl_queue (status, next_run_at, depth)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS crawl_queue_host_idx ON crawl_queue (host);
CREATE INDEX IF NOT EXISTS crawl_queue_source_idx ON crawl_queue (source_id);

-- ---------------------------------------------------------------------
-- Busca sem acento: configuração de texto "torwatch" = simple + unaccent
-- ---------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS unaccent;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_ts_config WHERE cfgname = 'torwatch') THEN
        CREATE TEXT SEARCH CONFIGURATION torwatch (COPY = simple);
        ALTER TEXT SEARCH CONFIGURATION torwatch
            ALTER MAPPING FOR asciiword, asciihword, hword_asciipart, word, hword, hword_part
            WITH unaccent, simple;
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- Páginas coletadas e indicadores extraídos
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pages (
    id              BIGSERIAL PRIMARY KEY,
    url             TEXT        NOT NULL UNIQUE,
    domain_id       BIGINT      NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    source_id       BIGINT REFERENCES sources(id) ON DELETE SET NULL,
    depth           SMALLINT    NOT NULL DEFAULT 0,
    http_status     SMALLINT,
    content_type    VARCHAR(120) NOT NULL DEFAULT '',
    size_bytes      INTEGER     NOT NULL DEFAULT 0,
    content_sha256  CHAR(64)    NOT NULL DEFAULT '',
    title           TEXT        NOT NULL DEFAULT '',
    content         TEXT        NOT NULL DEFAULT '',
    content_tsv     TSVECTOR GENERATED ALWAYS AS (
                        setweight(to_tsvector('torwatch', coalesce(title, '')), 'A') ||
                        setweight(to_tsvector('torwatch', left(coalesce(content, ''), 500000)), 'B')
                    ) STORED,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_crawled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Migração: índice antigo (config 'simple', sensível a acento) -> 'torwatch'
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attrdef ad
        JOIN pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
        WHERE ad.adrelid = 'pages'::regclass AND a.attname = 'content_tsv'
          AND pg_get_expr(ad.adbin, ad.adrelid) LIKE '%torwatch%') THEN
        ALTER TABLE pages DROP COLUMN IF EXISTS content_tsv;
        ALTER TABLE pages ADD COLUMN content_tsv TSVECTOR GENERATED ALWAYS AS (
            setweight(to_tsvector('torwatch', coalesce(title, '')), 'A') ||
            setweight(to_tsvector('torwatch', left(coalesce(content, ''), 500000)), 'B')
        ) STORED;
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS pages_tsv_gin ON pages USING GIN (content_tsv);
CREATE INDEX IF NOT EXISTS pages_domain_idx ON pages (domain_id);
CREATE INDEX IF NOT EXISTS pages_crawled_idx ON pages (last_crawled_at DESC);

CREATE TABLE IF NOT EXISTS page_ips (
    page_id  BIGINT NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    ip       INET   NOT NULL,
    PRIMARY KEY (page_id, ip)
);
-- Índice GiST com inet_ops: acelera "ip <<= '200.1.2.0/22'"
CREATE INDEX IF NOT EXISTS page_ips_ip_gist ON page_ips USING GIST (ip inet_ops);

CREATE TABLE IF NOT EXISTS page_indicators (
    page_id  BIGINT      NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    kind     VARCHAR(16) NOT NULL CHECK (kind IN ('email', 'md5', 'sha1', 'sha256', 'cve')),
    value    TEXT        NOT NULL,
    PRIMARY KEY (page_id, kind, value)
);
CREATE INDEX IF NOT EXISTS page_indicators_value_idx ON page_indicators (kind, value);

CREATE TABLE IF NOT EXISTS page_links (
    page_id     BIGINT NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    target_url  TEXT   NOT NULL,
    PRIMARY KEY (page_id, target_url)
);

-- ---------------------------------------------------------------------
-- Conectores de fontes de CTI por API (ransomware.live, OTX, HIBP...)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS connectors (
    id               BIGSERIAL PRIMARY KEY,
    kind             VARCHAR(32)  NOT NULL,
    name             VARCHAR(120) NOT NULL DEFAULT '',
    enabled          BOOLEAN      NOT NULL DEFAULT TRUE,
    config           JSONB        NOT NULL DEFAULT '{}'::jsonb,
    interval_minutes INTEGER      NOT NULL DEFAULT 60 CHECK (interval_minutes >= 5),
    state            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    last_run_at      TIMESTAMPTZ,
    last_ok_at       TIMESTAMPTZ,
    last_status      VARCHAR(16)  NOT NULL DEFAULT 'never',
    last_message     TEXT         NOT NULL DEFAULT '',
    items_last_run   INTEGER      NOT NULL DEFAULT 0,
    items_total      BIGINT       NOT NULL DEFAULT 0,
    run_now          BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT now()
);

ALTER TABLE pages ADD COLUMN IF NOT EXISTS origin VARCHAR(32) NOT NULL DEFAULT 'tor';
ALTER TABLE pages ADD COLUMN IF NOT EXISTS connector_id BIGINT REFERENCES connectors(id) ON DELETE SET NULL;
ALTER TABLE pages ADD COLUMN IF NOT EXISTS published_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS pages_origin_idx ON pages (origin, last_crawled_at DESC);

-- ---------------------------------------------------------------------
-- Watchlist e alertas
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS watchlist_rules (
    id          BIGSERIAL PRIMARY KEY,
    kind        VARCHAR(16) NOT NULL CHECK (kind IN ('keyword', 'domain', 'cidr', 'asn')),
    value       TEXT        NOT NULL,
    cidr_value  CIDR,
    severity    VARCHAR(16) NOT NULL DEFAULT 'medium'
                CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,
    notes       TEXT        NOT NULL DEFAULT '',
    created_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (kind <> 'cidr' OR cidr_value IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS watchlist_rules_uq ON watchlist_rules (kind, lower(value));
CREATE INDEX IF NOT EXISTS watchlist_rules_cidr_gist ON watchlist_rules USING GIST (cidr_value inet_ops)
    WHERE kind = 'cidr';

CREATE TABLE IF NOT EXISTS alerts (
    id             BIGSERIAL PRIMARY KEY,
    rule_id        BIGINT      NOT NULL REFERENCES watchlist_rules(id) ON DELETE CASCADE,
    page_id        BIGINT      NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    matched_value  TEXT        NOT NULL,
    context        TEXT        NOT NULL DEFAULT '',
    severity       VARCHAR(16) NOT NULL DEFAULT 'medium',
    status         VARCHAR(16) NOT NULL DEFAULT 'new'
                   CHECK (status IN ('new', 'in_review', 'resolved')),
    notes          TEXT        NOT NULL DEFAULT '',
    webhook_sent   BOOLEAN     NOT NULL DEFAULT FALSE,
    email_sent     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE (rule_id, page_id, matched_value)
);
CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts (status, created_at DESC);

-- ---------------------------------------------------------------------
-- Estado do worker (heartbeat exibido no dashboard)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS crawler_heartbeat (
    worker_id     VARCHAR(80) PRIMARY KEY,
    state         VARCHAR(32) NOT NULL DEFAULT 'idle',
    current_url   TEXT        NOT NULL DEFAULT '',
    pages_ok      BIGINT      NOT NULL DEFAULT 0,
    pages_failed  BIGINT      NOT NULL DEFAULT 0,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Cache de dados de rede (IP de saída do Tor e IP público do servidor),
-- compartilhado entre os workers do Gunicorn
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS runtime_cache (
    key         VARCHAR(64) PRIMARY KEY,
    value       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Logs de eventos do TorWatch (tela Logs). Retenção: setting log_retention_days.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS event_log (
    id       BIGSERIAL   PRIMARY KEY,
    ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
    level    VARCHAR(8)  NOT NULL DEFAULT 'info' CHECK (level IN ('debug', 'info', 'warning', 'error')),
    source   VARCHAR(16) NOT NULL DEFAULT 'system',
    worker   VARCHAR(80) NOT NULL DEFAULT '',
    message  TEXT        NOT NULL,
    details  JSONB
);
CREATE INDEX IF NOT EXISTS event_log_ts_idx ON event_log (ts DESC);
CREATE INDEX IF NOT EXISTS event_log_source_idx ON event_log (source, id DESC);
CREATE INDEX IF NOT EXISTS event_log_level_idx ON event_log (level, id DESC) WHERE level IN ('warning', 'error');

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS email_sent BOOLEAN NOT NULL DEFAULT FALSE;
