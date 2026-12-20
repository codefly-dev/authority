# authority — agent instructions

This repo is the **host authority interface** and its development implementation,
the **local authority**. One sentence of responsibility: declare what a module or
solution calls on its host to be issued and checked authority, and provide the one
small process that implements it on a laptop. If a change makes that sentence need
another clause, it does not belong here.

- **Owns:** the interface declaration; the local authority service; later, the
  authority proto, verifier and conformance kit moved from core.
- **Never contains:** a second implementation of sign-in, minting or grant
  derivation (the local authority links the host's packages); a store the host does
  not also use; any solution, customer or business-line name; a route of the
  product frontend; anything the CLI should do (rendering, per-process launcher
  credentials).
- **Depends on today:** Core's Work Context authority/verifier, workload
  attestation and composition packages, plus this repo's libraries. The local
  service does not currently import module-saas-starter.

The local issuer and SaaS Starter Accounts both use
`libraries/authority-core/go` for issuance and grant derivation. The local
adapter supplies fixture state and sign-in. Accounts supplies its Postgres
adapter and session ledger. Keep grant derivation in the shared core and run
conformance against both hosts when shared behavior changes. Reconcile any
remaining host-package reuse obligation with the host owner.

Rules, governed by https://github.com/obin-ai/handbook/blob/main/concepts/boundaries.md
and the development contract at
https://github.com/obin-ai/handbook/blob/main/getting-started/development.md:

1. A playground is a composed service, never a hand-written dev server.
2. Generated code comes from `codefly generate`; never a local pipeline. Files
   ending in `_gen.go` and everything under `pkg/gen` are generated.
3. No address, port, DSN or credential is written down; the SDK resolves each one.
4. A technical change is run before it is proposed; a contract change (anything in
   `interfaces/`) is proposed in the handbook first.
5. Prove reuse before you build; the simplest thing that works.
6. `pkg/conformance` is the suite every implementation must pass, and core's
   conformance kit is a required test. A change that passes here and fails
   against `accounts` is a bug here. The hop side has the same rule:
   `libraries/conformance/hop/go` and `testdata/stamps.json` are the suite every
   hop verifier (Go, Python, TypeScript) must pass, never loosened for one.

## How you build here

1. What a person exercises is a composed service started by `codefly run
   service`, never a hand-written server or a launcher.
2. Code generated from a contract comes from `codefly generate`.
3. Never hardcode an address, port, DSN, credential or host name; the SDK and
   the CLI resolve each one.
4. Local first, from the lowest level, and no pull request until the change is
   validated on an environment.
5. No test starts a Kubernetes cluster.

## Upstream first

Reuse public backend APIs, generated clients, module UI kits and host primitives.
Fix shared gaps in the lowest layer that owns the behavior. Test there and
verify through a consumer. Keep domain policy local and explain any duplication.
Module playgrounds compose real services through Codefly and reuse
`PlaygroundShell` and `PlaygroundPanelHeader` from `@codefly-dev/ui/playground`.
Verify the signed-in edge flow and label simulations separately.
See the [development contract](https://github.com/obin-ai/handbook/blob/main/getting-started/development.md#upstream-first).
