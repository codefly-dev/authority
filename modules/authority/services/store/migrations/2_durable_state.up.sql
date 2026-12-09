-- Durable state for a local authority run outside the local profile's default
-- (the authority's host-profile DURABILITY=store). Two things a restart lost:
-- what the authority itself wrote (installations and what each owns, role
-- grants, revisions and epochs, delegations, approved declarations, access
-- grants), which lived in the process, and the single-use capabilities
-- already spent, so that one spent before a restart was accepted after it.
-- With the default (memory) neither table is written.

-- authority_state: one committed image per name, replaced whole at each
-- commit and only by the writer that read the previous one. `sequence` is the
-- commit count; a writer commits N only over N-1, on the one session that
-- holds the image (authority_holds, below), so a writer that lost its hold
-- commits nothing and never overwrites another's.
-- Names: 'store' (the authority's records) and 'admissions' (the hop's
-- registered admission keys, each instance's pin and the proofs still
-- remembered). The image is the writer's own encoding (JSON today), kept as
-- bytes: its keys carry NUL separators, which jsonb refuses, and nothing here
-- reads inside it.
CREATE TABLE authority_state (
    name         text        PRIMARY KEY CHECK (name <> ''),
    sequence     bigint      NOT NULL CHECK (sequence > 0),
    image        bytea       NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON authority_state TO app_authority;

-- authority_holds: who holds each image, and whether they gave it up. The
-- hold itself is a session advisory lock, which PostgreSQL gives to one
-- session and frees when that session ends; this row is what the lock cannot
-- say. `released` is true once a process ended in order. A process that
-- finds it false (the one before it died or lost its session, and may not
-- have noticed yet) waits before it serves, longer than the earlier one
-- takes to notice and stop; the holder re-reads its own row on a heartbeat
-- and stops the moment it is not the one recorded.
CREATE TABLE authority_holds (
    name     text        PRIMARY KEY CHECK (name <> ''),
    holder   text        NOT NULL CHECK (holder <> ''),
    released boolean     NOT NULL,
    held_at  timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON authority_holds TO app_authority;

-- spent_capabilities: the nonce of every single-use capability consumed, kept
-- until `retain_until` (the capability's own expiry plus the verifier's
-- allowance). Consuming a nonce again before then is a replay. A row past its
-- retention refuses nothing and is reused if the nonce ever returns; the
-- runtime role deletes none, as everywhere in this store, so an operator who
-- wants them gone prunes `WHERE retain_until < now()` as the owner.
CREATE TABLE spent_capabilities (
    nonce        text        PRIMARY KEY CHECK (nonce <> ''),
    retain_until timestamptz NOT NULL,
    spent_at     timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON spent_capabilities TO app_authority;
