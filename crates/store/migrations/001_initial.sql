-- One database per chain. Addresses, hashes and 256-bit numbers are stored
-- as big-endian BLOBs (20, 32 and 32 bytes).

CREATE TABLE transfers (
    block_number  INTEGER NOT NULL,
    tx_index      INTEGER NOT NULL,
    -- 0 log, 1 tx value, 2 deposit mint, 3 internal call
    kind          INTEGER NOT NULL,
    log_index     INTEGER NOT NULL,
    sub_index     INTEGER NOT NULL,
    block_hash    BLOB NOT NULL,
    tx_hash       BLOB NOT NULL,
    from_address  BLOB NOT NULL,
    to_address    BLOB NOT NULL,
    token_address BLOB NOT NULL,
    token_id      BLOB,
    value         BLOB NOT NULL,
    token_type    INTEGER NOT NULL,
    timestamp     INTEGER NOT NULL,
    -- 0 executed, 1 imported
    provenance    INTEGER NOT NULL,
    PRIMARY KEY (block_number, tx_index, kind, log_index, sub_index)
) WITHOUT ROWID;

CREATE INDEX transfers_from ON transfers (from_address, block_number DESC);
CREATE INDEX transfers_to ON transfers (to_address, block_number DESC);
CREATE INDEX transfers_token ON transfers (token_address, block_number DESC);

CREATE TABLE indexed_blocks (
    block_number   INTEGER PRIMARY KEY,
    block_hash     BLOB NOT NULL,
    parent_hash    BLOB NOT NULL,
    timestamp      INTEGER NOT NULL,
    transfer_count INTEGER NOT NULL,
    indexed_at     INTEGER NOT NULL
);

-- The last block whose history is committed here.
CREATE TABLE cursor (
    id           INTEGER PRIMARY KEY CHECK (id = 0),
    block_number INTEGER NOT NULL,
    block_hash   BLOB NOT NULL
);

CREATE TABLE tokens (
    address      BLOB PRIMARY KEY,
    name         TEXT NOT NULL,
    symbol       TEXT NOT NULL,
    decimals     INTEGER NOT NULL,
    token_type   INTEGER NOT NULL,
    total_supply BLOB,
    logo_uri     TEXT NOT NULL,
    resolved_at  INTEGER NOT NULL
);

CREATE TABLE nft_metadata (
    token_address   BLOB NOT NULL,
    token_id        BLOB NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL,
    image_uri       TEXT NOT NULL,
    external_url    TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    resolved_at     INTEGER NOT NULL,
    PRIMARY KEY (token_address, token_id)
) WITHOUT ROWID;

-- Accounts whose native balance change in a block isn't explained by its
-- transfers, fees and system credits.
CREATE TABLE reconcile_mismatch (
    block_number INTEGER NOT NULL,
    address      BLOB NOT NULL,
    expected     TEXT NOT NULL,
    actual       TEXT NOT NULL,
    detail       TEXT NOT NULL,
    recorded_at  INTEGER NOT NULL,
    PRIMARY KEY (block_number, address)
);
