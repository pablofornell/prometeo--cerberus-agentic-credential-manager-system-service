-- Cerberus vault schema, migration 0003 (ADR-0035): the key slot kind 'usb_key'.
--
-- A USB key slot wraps the VMK under a random 256-bit key kept on a USB drive. It uses the same
-- algorithm column as the recovery slot ('hkdf-sha256'); the kind column tells them apart, and
-- the header MAC covers the kind (ADR-0013). Any number of them may exist, always with role owner.
--
-- SQLite cannot change a CHECK constraint in place, so the key_slots table is rebuilt with the
-- steps of https://www.sqlite.org/lang_altertable.html#otheralter, as migration 0002 does for
-- items: make the new table, copy every row (rowid included), drop the old table, rename the new
-- one, make the index again. Nothing else changes.
--
-- No table has a foreign key to key_slots (access_requests.decided_by is a plain column covered by
-- the row MAC), so, unlike 0002, the rebuild needs no PRAGMA foreign_keys switch and runs inside
-- the transaction of the migrator: a failure rolls everything back, user_version included. The
-- pre-migrate copy of the file is written before any migration runs (ADR-0013). A second run on a
-- vault that already has this schema does the same rebuild again, so a crash between the commit
-- and the bookkeeping row of the migrator is harmless.

CREATE TABLE key_slots_new (
    id              TEXT    PRIMARY KEY,
    kind            TEXT    NOT NULL CHECK (kind IN ('passphrase', 'recovery', 'usb_key')),
    label           TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    role            TEXT    NOT NULL CHECK (role IN ('owner', 'operator', 'viewer')),
    kdf_alg         TEXT    NOT NULL CHECK (kdf_alg IN ('argon2id', 'hkdf-sha256')),
    argon2_version  INTEGER CHECK (argon2_version IS NULL OR argon2_version = 19),
    m_cost_kib      INTEGER CHECK (m_cost_kib IS NULL OR m_cost_kib BETWEEN 19456 AND 4194304),
    t_cost          INTEGER CHECK (t_cost IS NULL OR t_cost BETWEEN 1 AND 20),
    p_cost          INTEGER CHECK (p_cost IS NULL OR p_cost BETWEEN 1 AND 16),
    salt            BLOB    NOT NULL CHECK (length(salt) = 32),
    -- Envelope of the 32-byte VMK, sealed with the slot KEK. Purpose 'slot.vmk', record id = slot id.
    wrapped_vmk     BLOB    NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    last_unlock_at  INTEGER,
    CHECK ((kind = 'passphrase' AND kdf_alg = 'argon2id'
            AND argon2_version IS NOT NULL AND m_cost_kib IS NOT NULL AND t_cost IS NOT NULL AND p_cost IS NOT NULL)
        OR (kind = 'recovery' AND kdf_alg = 'hkdf-sha256' AND role = 'owner')
        OR (kind = 'usb_key' AND kdf_alg = 'hkdf-sha256' AND role = 'owner'))
) STRICT;

INSERT INTO key_slots_new (rowid, id, kind, label, role, kdf_alg, argon2_version, m_cost_kib, t_cost, p_cost,
                           salt, wrapped_vmk, created_at, updated_at, last_unlock_at)
    SELECT rowid, id, kind, label, role, kdf_alg, argon2_version, m_cost_kib, t_cost, p_cost,
           salt, wrapped_vmk, created_at, updated_at, last_unlock_at FROM key_slots;

DROP TABLE key_slots;
ALTER TABLE key_slots_new RENAME TO key_slots;
CREATE UNIQUE INDEX key_slots_one_recovery ON key_slots (kind) WHERE kind = 'recovery';

PRAGMA user_version = 3;
