-- ============================================================
--  QuantumVault — PostgreSQL Database Schema
--  schema.sql
--
--  Post-Quantum Secure Multi-Cloud Distributed Storage System
--  Reed-Solomon (4+2) · AES-256-GCM · ML-KEM-768
-- ============================================================

-- Enable UUID generation extension
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ============================================================
-- ENUM TYPES
-- ============================================================

CREATE TYPE file_status      AS ENUM ('Sharded', 'Failed', 'Pending', 'Quarantined');
CREATE TYPE shard_status     AS ENUM ('Validated', 'Failed', 'Pending', 'Degraded');
CREATE TYPE shard_type_enum  AS ENUM ('DATA', 'PARITY');
CREATE TYPE cloud_provider   AS ENUM ('AWS', 'GCP', 'AZURE');
CREATE TYPE user_role        AS ENUM ('USER', 'RESEARCHER', 'VALIDATOR', 'ADMIN', 'SUPERADMIN');
CREATE TYPE user_status      AS ENUM ('ONLINE', 'OFFLINE', 'LOCKED', 'SUSPENDED');
CREATE TYPE log_event_type   AS ENUM (
    'FILE_UPLOAD',
    'FILE_ACCESS',
    'FILE_DELETE',
    'SHARD_DISTRIBUTE',
    'SHARD_VALIDATE',
    'SHARD_RECOVER',
    'KEY_GENERATE',
    'KEY_ENCAPSULATE',
    'KEY_DECAPSULATE',
    'KEY_ROTATE',
    'USER_LOGIN',
    'USER_LOGOUT',
    'SHIELD_CREATE',
    'SHIELD_UPDATE',
    'RECONSTRUCTION_ATTEMPT',
    'RECONSTRUCTION_SUCCESS',
    'RECONSTRUCTION_FAILED'
);


-- ============================================================
-- 1. USERS TABLE
-- ============================================================

CREATE TABLE users (
    user_id             UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    username            TEXT            NOT NULL UNIQUE,
    email               TEXT            NOT NULL UNIQUE,
    role                user_role       NOT NULL DEFAULT 'USER',
    status              user_status     NOT NULL DEFAULT 'OFFLINE',
    public_key_fp       TEXT,                          -- SSH/PGP fingerprint: SHA256:xxxx
    totp_enabled        BOOLEAN         NOT NULL DEFAULT FALSE,
    last_login_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_role     ON users(role);

COMMENT ON TABLE  users              IS 'Authenticated vault users and service accounts';
COMMENT ON COLUMN users.public_key_fp IS 'Fingerprint of the user public key used for PQ KEM';


-- ============================================================
-- 2. POSTQUANTUM SHIELDS TABLE
-- ============================================================

CREATE TABLE postquantum_shields (
    shield_id           UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    shield_name         TEXT            NOT NULL UNIQUE,
    kem_algorithm       TEXT            NOT NULL DEFAULT 'ML-KEM-768',
    sym_algorithm       TEXT            NOT NULL DEFAULT 'AES-256-GCM',
    key_length_bytes    INT             NOT NULL DEFAULT 1184,
    kem_public_key      BYTEA,                         -- Raw ML-KEM public key bytes
    kem_capsule_hash    CHAR(64),                      -- SHA-256 of last generated capsule
    status              TEXT            NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'STANDBY', 'ROTATING', 'REVOKED')),
    owner_id            UUID            REFERENCES users(user_id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    rotated_at          TIMESTAMPTZ
);

CREATE INDEX idx_shields_status ON postquantum_shields(status);

COMMENT ON TABLE  postquantum_shields             IS 'ML-KEM key encapsulation shields per file or user';
COMMENT ON COLUMN postquantum_shields.kem_capsule_hash IS 'SHA-256 of the ML-KEM-768 encapsulated symmetric key material';


-- ============================================================
-- 3. VAULT FILES TABLE
-- ============================================================

CREATE TABLE vault_files (
    file_id             UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    file_name           TEXT            NOT NULL,
    owner_id            UUID            REFERENCES users(user_id) ON DELETE SET NULL,
    file_size_bytes     BIGINT          NOT NULL CHECK (file_size_bytes > 0),
    status              file_status     NOT NULL DEFAULT 'Pending',
    shield_id           UUID            REFERENCES postquantum_shields(shield_id) ON DELETE RESTRICT,

    -- AES-GCM parameters (stored to enable reconstruction + decryption)
    aes_iv_hex          CHAR(24)        NOT NULL,      -- 96-bit / 12-byte IV as 24-char hex

    -- Integrity
    plaintext_hash      CHAR(64),                      -- SHA-256 of original plaintext (pre-encryption)
    ciphertext_hash     CHAR(64),                      -- SHA-256 of AES-GCM ciphertext

    -- Lifecycle
    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    last_accessed_at    TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ                    -- Optional TTL for ephemeral files
);

CREATE INDEX idx_vault_files_owner  ON vault_files(owner_id);
CREATE INDEX idx_vault_files_status ON vault_files(status);
CREATE INDEX idx_vault_files_shield ON vault_files(shield_id);

COMMENT ON TABLE  vault_files          IS 'Top-level metadata for every encrypted file stored in the vault';
COMMENT ON COLUMN vault_files.aes_iv_hex IS '24-char hex (96-bit GCM IV); combined with shield KEM to decrypt';
COMMENT ON COLUMN vault_files.status     IS 'Sharded = RS(4+2) complete and all 6 shards validated';


-- ============================================================
-- 4. SHARD MAPS TABLE  (critical junction table)
-- ============================================================

CREATE TABLE shard_maps (
    map_id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id                 UUID        NOT NULL UNIQUE
                                            REFERENCES vault_files(file_id) ON DELETE CASCADE,

    -- Reed-Solomon scheme config
    rs_scheme               TEXT        NOT NULL DEFAULT '(4+2)',
    total_shards            INT         NOT NULL DEFAULT 6 CHECK (total_shards > 0),
    data_shards             INT         NOT NULL DEFAULT 4 CHECK (data_shards > 0),
    parity_shards           INT         NOT NULL DEFAULT 2 CHECK (parity_shards >= 0),

    -- JSONB distribution map from shard_manager.py output
    -- Structure: { "AWS": { "region": ..., "shards": [...] }, "GCP": {...}, "AZURE": {...} }
    distribution_summary    JSONB       NOT NULL,

    -- Validation tracking
    validated_shards        INT         NOT NULL DEFAULT 0,
    last_validated_at       TIMESTAMPTZ,
    validation_interval     INTERVAL    DEFAULT INTERVAL '6 hours',

    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_shard_totals
        CHECK (data_shards + parity_shards = total_shards)
);

-- GIN index enables fast JSONB querying (e.g. find all maps using a specific cloud)
CREATE INDEX idx_shard_maps_distribution ON shard_maps USING GIN (distribution_summary);
CREATE INDEX idx_shard_maps_file_id      ON shard_maps(file_id);
CREATE INDEX idx_shard_maps_validated    ON shard_maps(last_validated_at);

COMMENT ON TABLE  shard_maps                   IS 'Junction table: maps each vault_file to its RS shard distribution';
COMMENT ON COLUMN shard_maps.distribution_summary IS 'JSONB map: cloud → region + shard URIs (output of shard_manager.py)';
COMMENT ON COLUMN shard_maps.rs_scheme            IS 'Reed-Solomon scheme notation, e.g. (4+2) = 4 data + 2 parity';


-- ============================================================
-- 5. SHARDS TABLE  (one row per physical shard)
-- ============================================================

CREATE TABLE shards (
    shard_id            UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    map_id              UUID            NOT NULL REFERENCES shard_maps(map_id) ON DELETE CASCADE,

    -- Position in RS scheme (0-indexed)
    shard_index         INT             NOT NULL CHECK (shard_index BETWEEN 0 AND 5),
    shard_type          shard_type_enum NOT NULL,      -- DATA or PARITY

    -- Cloud placement
    cloud_provider      cloud_provider  NOT NULL,
    region              TEXT            NOT NULL,
    storage_uri         TEXT            NOT NULL,      -- e.g. cloud://aws-us-east-1.qvault.io/abc/shard_0.bin

    -- Status and integrity
    storage_status      shard_status    NOT NULL DEFAULT 'Validated',
    size_bytes          BIGINT          NOT NULL CHECK (size_bytes > 0),
    checksum_sha256     CHAR(64)        NOT NULL,      -- SHA-256 of shard bytes for integrity verification

    -- Post-Quantum KEM integration
    kem_capsule_hash    CHAR(64),                      -- SHA-256 of the ML-KEM-768 capsule used for this shard

    -- Timestamps
    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    last_verified_at    TIMESTAMPTZ,

    -- Uniqueness: one shard per position per map
    UNIQUE (map_id, shard_index)
);

CREATE INDEX idx_shards_map_id        ON shards(map_id);
CREATE INDEX idx_shards_cloud         ON shards(cloud_provider);
CREATE INDEX idx_shards_status        ON shards(storage_status);
CREATE INDEX idx_shards_type          ON shards(shard_type);
CREATE INDEX idx_shards_kem_hash      ON shards(kem_capsule_hash);

COMMENT ON TABLE  shards                  IS 'Individual RS shard metadata; one row per physical cloud object';
COMMENT ON COLUMN shards.shard_index      IS '0-3 = DATA shards, 4-5 = PARITY shards (for RS 4+2)';
COMMENT ON COLUMN shards.storage_uri      IS 'Canonical cloud URI: cloud://<provider-region>.qvault.io/<fid>/shard_N.bin';
COMMENT ON COLUMN shards.kem_capsule_hash IS 'SHA-256 of the ML-KEM-768 encapsulation capsule for PQ key binding';


-- ============================================================
-- 6. FORENSICS AUDIT LOG TABLE
-- ============================================================

CREATE TABLE forensics_audit_log (
    log_id              UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type          log_event_type  NOT NULL,
    actor_id            UUID            REFERENCES users(user_id) ON DELETE SET NULL,
    actor_label         TEXT            NOT NULL,      -- Denormalised: "alice@qvault" (immutable label)
    resource_type       TEXT,                          -- 'vault_file' | 'shard_map' | 'shield' | 'user'
    resource_id         UUID,
    resource_label      TEXT,

    -- Tamper-evidence: chain each log to the previous
    previous_hash       CHAR(64)        NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
    entry_hash          CHAR(64)        -- REPLACE WITH THIS NEW LINE:
entry_hash TEXT GENERATED ALWAYS AS (sha256((log_id::text || event_type::text || actor_id::text || resource_id::text || prev_entry_hash)::bytea)) STORED,

    -- Context
    ip_address          INET,
    user_agent          TEXT,
    metadata            JSONB,                         -- Additional structured context

    created_at          TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

-- Audit log is append-only — no UPDATE or DELETE should ever be permitted
-- Enforce via row-level security in production:
-- ALTER TABLE forensics_audit_log ENABLE ROW LEVEL SECURITY;

CREATE INDEX idx_audit_actor       ON forensics_audit_log(actor_id);
CREATE INDEX idx_audit_event       ON forensics_audit_log(event_type);
CREATE INDEX idx_audit_resource    ON forensics_audit_log(resource_id);
CREATE INDEX idx_audit_created     ON forensics_audit_log(created_at DESC);
CREATE INDEX idx_audit_metadata    ON forensics_audit_log USING GIN (metadata);

COMMENT ON TABLE  forensics_audit_log        IS 'Immutable tamper-evident chain-of-custody log for all vault events';
COMMENT ON COLUMN forensics_audit_log.entry_hash      IS 'SHA-256 of key fields + previous_hash; forms an audit chain';
COMMENT ON COLUMN forensics_audit_log.previous_hash   IS 'Hash of the preceding log entry; enables chain integrity checks';


-- ============================================================
-- 7. HELPER FUNCTION — Updated_at auto-trigger
-- ============================================================

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_vault_files_updated
    BEFORE UPDATE ON vault_files
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_shard_maps_updated
    BEFORE UPDATE ON shard_maps
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_shields_updated
    BEFORE UPDATE ON postquantum_shields
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_users_updated
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();


-- ============================================================
-- 8. SEED DATA (5 records per table to match dashboard metrics)
-- ============================================================

-- Users
INSERT INTO users (user_id, username, email, role, status, public_key_fp, last_login_at) VALUES
    ('11111111-0001-0001-0001-000000000001', 'alice',     'alice@qvault.io',     'ADMIN',      'ONLINE',  'SHA256:aX9m...K2pQ', NOW() - INTERVAL '30 minutes'),
    ('11111111-0001-0001-0001-000000000002', 'dr.chen',   'dr.chen@qvault.io',   'RESEARCHER', 'ONLINE',  'SHA256:bY0n...L3qR', NOW() - INTERVAL '5 hours'),
    ('11111111-0001-0001-0001-000000000003', 'bob',       'bob@qvault.io',       'USER',       'OFFLINE', 'SHA256:cZ1o...M4rS', NOW() - INTERVAL '2 days'),
    ('11111111-0001-0001-0001-000000000004', 'validator', 'validator@qvault.io', 'VALIDATOR',  'ONLINE',  'SHA256:dA2p...N5sT', NOW() - INTERVAL '1 hour'),
    ('11111111-0001-0001-0001-000000000005', 'root',      'root@qvault.io',      'SUPERADMIN', 'LOCKED',  'SHA256:eB3q...O6tU', NOW() - INTERVAL '1 day');

-- Shields
INSERT INTO postquantum_shields (shield_id, shield_name, kem_algorithm, sym_algorithm, key_length_bytes, kem_capsule_hash, status) VALUES
    ('22222222-0002-0002-0002-000000000001', 'Primary-Vault-Shield',     'ML-KEM-768',  'AES-256-GCM', 1184, 'a3f9b2c1d0e7f856a3f9b2c1d0e7f856a3f9b2c1d0e7f856a3f9b2c1d2c10001', 'ACTIVE'),
    ('22222222-0002-0002-0002-000000000002', 'User-Data-Shield',         'ML-KEM-768',  'AES-256-GCM', 1184, '7b2e91fa7b2e91fa7b2e91fa7b2e91fa7b2e91fa7b2e91fa7b2e91fa7b2e0002', 'ACTIVE'),
    ('22222222-0002-0002-0002-000000000003', 'Shard-Transport-Shield',   'ML-KEM-512',  'ChaCha20',     800, 'f01c4d87f01c4d87f01c4d87f01c4d87f01c4d87f01c4d87f01c4d87f01c0003', 'STANDBY'),
    ('22222222-0002-0002-0002-000000000004', 'Audit-Chain-Shield',       'ML-KEM-1024', 'AES-256-GCM', 1568, '2a4dc3e02a4dc3e02a4dc3e02a4dc3e02a4dc3e02a4dc3e02a4dc3e02a4d0004', 'ACTIVE'),
    ('22222222-0002-0002-0002-000000000005', 'Emergency-Recovery-Shield','ML-KEM-768',  'AES-256-GCM', 1184, '88b156af88b156af88b156af88b156af88b156af88b156af88b156af88b10005', 'ROTATING');

-- Vault files
INSERT INTO vault_files (file_id, file_name, owner_id, file_size_bytes, status, shield_id, aes_iv_hex, created_at) VALUES
    ('f1a2b3c4-0001-0001-0001-000000000001', 'medical_records_2025.enc',     '11111111-0001-0001-0001-000000000001', 204800, 'Sharded', '22222222-0002-0002-0002-000000000001', 'a3b2c1d0e7f856ab12cd34ef', NOW() - INTERVAL '2 hours'),
    ('d5e6f7a8-0001-0001-0001-000000000002', 'genome_sequence_batch.bin',    '11111111-0001-0001-0001-000000000002', 512000, 'Sharded', '22222222-0002-0002-0002-000000000002', 'b4c3d2e1f8a967bc23de45fa', NOW() - INTERVAL '3 hours'),
    ('b9c0d1e2-0001-0001-0001-000000000003', 'audit_trail_q2_2025.log',      '11111111-0001-0001-0001-000000000005', 102400, 'Pending', '22222222-0002-0002-0002-000000000004', 'c5d4e3f2a1b078cd34ef56ab', NOW() - INTERVAL '4 hours'),
    ('e3f4a5b6-0001-0001-0001-000000000004', 'crypto_keys_backup.vault',     '11111111-0001-0001-0001-000000000005', 8192,   'Sharded', '22222222-0002-0002-0002-000000000001', 'd6e5f4a3b2c189de45fa67bc', NOW() - INTERVAL '1 day'),
    ('c7d8e9f0-0001-0001-0001-000000000005', 'research_data_classified.enc', '11111111-0001-0001-0001-000000000003', 1048576,'Failed',  '22222222-0002-0002-0002-000000000003', 'e7f6a5b4c3d290ef56ab78cd', NOW() - INTERVAL '1 day 6 hours');

-- Shard maps
INSERT INTO shard_maps (map_id, file_id, rs_scheme, total_shards, data_shards, parity_shards, distribution_summary, validated_shards, last_validated_at) VALUES
    ('33333333-0003-0003-0003-000000000001', 'f1a2b3c4-0001-0001-0001-000000000001', '(4+2)', 6, 4, 2,
     '{"AWS": {"region": "us-east-1", "shards": [{"index":0,"type":"DATA"},{"index":1,"type":"DATA"}]}, "GCP": {"region": "europe-west1", "shards": [{"index":2,"type":"DATA"},{"index":3,"type":"DATA"}]}, "AZURE": {"region": "central-us", "shards": [{"index":4,"type":"PARITY"},{"index":5,"type":"PARITY"}]}}',
     6, NOW() - INTERVAL '90 minutes'),
    ('33333333-0003-0003-0003-000000000002', 'd5e6f7a8-0001-0001-0001-000000000002', '(4+2)', 6, 4, 2,
     '{"AWS": {"region": "us-east-1", "shards": [{"index":0,"type":"DATA"},{"index":1,"type":"DATA"}]}, "GCP": {"region": "europe-west1", "shards": [{"index":2,"type":"DATA"},{"index":3,"type":"DATA"}]}, "AZURE": {"region": "central-us", "shards": [{"index":4,"type":"PARITY"},{"index":5,"type":"PARITY"}]}}',
     6, NOW() - INTERVAL '2 hours 55 minutes'),
    ('33333333-0003-0003-0003-000000000003', 'b9c0d1e2-0001-0001-0001-000000000003', '(4+2)', 6, 4, 2,
     '{"AWS": {"region": "us-east-1", "shards": [{"index":0,"type":"DATA"},{"index":1,"type":"DATA"}]}, "GCP": {"region": "europe-west1", "shards": [{"index":2,"type":"DATA"},{"index":3,"type":"DATA"}]}, "AZURE": {"region": "central-us", "shards": [{"index":4,"type":"PARITY"},{"index":5,"type":"PARITY"}]}}',
     4, NOW() - INTERVAL '4 hours'),
    ('33333333-0003-0003-0003-000000000004', 'e3f4a5b6-0001-0001-0001-000000000004', '(4+2)', 6, 4, 2,
     '{"AWS": {"region": "us-east-1", "shards": [{"index":0,"type":"DATA"},{"index":1,"type":"DATA"}]}, "GCP": {"region": "europe-west1", "shards": [{"index":2,"type":"DATA"},{"index":3,"type":"DATA"}]}, "AZURE": {"region": "central-us", "shards": [{"index":4,"type":"PARITY"},{"index":5,"type":"PARITY"}]}}',
     6, NOW() - INTERVAL '1 day 2 hours'),
    ('33333333-0003-0003-0003-000000000005', 'c7d8e9f0-0001-0001-0001-000000000005', '(4+2)', 6, 4, 2,
     '{"AWS": {"region": "us-east-1", "shards": [{"index":0,"type":"DATA"},{"index":1,"type":"DATA"}]}, "GCP": {"region": "europe-west1", "shards": [{"index":2,"type":"DATA"}]}, "AZURE": {"region": "central-us", "shards": [{"index":5,"type":"PARITY"}]}}',
     2, NOW() - INTERVAL '1 day 7 hours');

-- Audit log entries
INSERT INTO forensics_audit_log (log_id, event_type, actor_id, actor_label, resource_type, resource_id, resource_label, previous_hash) VALUES
    ('44444444-0004-0004-0004-000000000001', 'FILE_UPLOAD',         '11111111-0001-0001-0001-000000000001', 'alice@qvault',     'vault_file', 'f1a2b3c4-0001-0001-0001-000000000001', 'medical_records_2025.enc',   '0000000000000000000000000000000000000000000000000000000000000000'),
    ('44444444-0004-0004-0004-000000000002', 'SHARD_DISTRIBUTE',    NULL,                                   'system',           'shard_map',  '33333333-0003-0003-0003-000000000001', 'shard-map-f1a2b3',           'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60001'),
    ('44444444-0004-0004-0004-000000000003', 'KEY_ENCAPSULATE',     NULL,                                   'system',           'shield',     '22222222-0002-0002-0002-000000000001', 'Primary-Vault-Shield',       'd4c3b2a1d4c3b2a1d4c3b2a1d4c3b2a1d4c3b2a1d4c3b2a1d4c3b2a1d4c30002'),
    ('44444444-0004-0004-0004-000000000004', 'SHARD_VALIDATE',      '11111111-0001-0001-0001-000000000004', 'validator@qvault', 'shard_map',  '33333333-0003-0003-0003-000000000002', 'shard-map-d5e6f7',           'e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f60003'),
    ('44444444-0004-0004-0004-000000000005', 'FILE_ACCESS',         '11111111-0001-0001-0001-000000000002', 'dr.chen@qvault',   'vault_file', 'd5e6f7a8-0001-0001-0001-000000000002', 'genome_sequence_batch.bin',  '9c0d1e2f9c0d1e2f9c0d1e2f9c0d1e2f9c0d1e2f9c0d1e2f9c0d1e2f9c0d0004');


-- ============================================================
-- END OF SCHEMA
-- ============================================================
