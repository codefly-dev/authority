# store

The authority's own Postgres, the `postgres` agent, composed for the local authority.

**What persists here.** Approvals: a person's consent to one exact authored
artifact for one installation, under one policy, as the artifact interface
records it (`Approve`, read back by `Authorize`, withdrawn by `Revoke`). One
row per (installation, policy, digest) in `approvals`; a revoked row stays, marked,
so the artifact is refused for good and cannot be approved again. Nothing here
is deleted by the local authority.

**What persists when asked.** With the local authority's `host-profile`
`DURABILITY=store` (migration 2): `authority_state`, the committed image of
what the authority wrote (installations and what each owns, role grants,
revisions, delegations, suspensions, approved declarations, access grants),
of identity as the fixture seeded it and the host changed it, of the sessions
ended, and of the hop's registrations, each replaced whole at a commit and
only by the writer that read the previous one; `authority_holds`, who holds
each image and whether they gave it up, beside the session advisory lock
that makes one process its writer; and `spent_capabilities`, the nonce of
every single-use capability consumed, until its retention passes. With the
default (`memory`) none of the three is written.

**What does not.** Open sessions and the signing key are still the local
authority's memory.

**How the local authority reaches it.** The local authority declares this service as a
dependency, so a run starts the store first, and reads
`codefly.For(ctx).Service("store").Secret("postgres", "read-write-connection")`:
the runtime read-write principal's connection, acting as `app_authority`
(migration 1), which may read, insert and update `approvals` and the two
tables of migration 2, and delete from none.
With no store composed the local authority keeps approvals in memory and says so at
boot.

- [migrations](migrations/README.md): the schema, one paired file per change.
- [configurations/local](configurations/local/README.md): the committed local
  credentials and why.
