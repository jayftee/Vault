# Vault.Command Action Reference

This document is the current CLI action contract.

## Command shape

`Vault.Command.exe [action] [options]`

Supported actions:
- `create`
- `update`
- `list`
- `validity`
- `purge`
- `delete`
- `rotate`
- `testbench`

Global help:
- `--help`
- `-h`
- `help`

---

## Action syntax

## `create`

Required named options:
- `--VaultName <value>`
- `--VaultUsage <value>`
- `--OwnerSID <value>`
- `--ContributorSID <value>`

Optional named options:
- `--ExportPath <path>`

Security note:
- Export password is entered interactively via masked prompt. Password is never accepted as a CLI argument.

Behavior summary:
1. Validates argument shape and SID normalization.
2. Ensures vault name is unique.
3. Creates certificate and key metadata.
4. Persists `Vault` and active `VaultKey` in one transaction.
5. Installs certificate before transaction commit; removes the certificate if commit fails.
6. Commits DB transaction.
7. Optionally exports certificate to PFX after commit when `--ExportPath` is supplied and interactive password confirmation succeeds.
8. Writes audit event `vault.create` (including export metadata when export was performed).

## `update`

Required:
- `--VaultName <value>`

Optional (at least one required):
- `--VaultUsage <value>`
- `--ContributorSID <value>`

Behavior summary:
1. Loads vault by name.
2. Requires current Windows user to be a member of `OwnerSid`.
3. Updates mutable vault fields (`VaultUsage`, `ContributorSid`).
4. Writes audit event `vault.update`.

## `list`

Options:
- none

Behavior summary:
1. Lists active vaults.
2. Returns success when no rows exist.

## `purge`

Positional argument:
- `<VaultName>`

Behavior summary:
1. Loads vault by name.
2. Requires owner-group membership.
3. Requires typed confirmation (`yes`).
4. Deletes soft-deleted secrets and inactive keys for the vault.
5. Writes audit event `vault.purge`.

## `delete`

Positional argument:
- `<VaultName>`

Behavior summary:
1. Loads vault by name.
2. Requires owner-group membership.
3. Requires typed confirmation (`yes`).
4. Deletes secrets, vault keys, then vault row.
5. Writes audit event `vault.delete`.

## `rotate`

Positional argument:
- `<VaultName>`

Optional named options:
- `--ExportPath <path>`

Security notes:
- Requires typed confirmation: operator must type the exact vault name.
- Export password is entered interactively via masked prompt (never via CLI argument).

Behavior summary (A-N):
1. Validates input (`VaultName` and optional `ExportPath`).
2. Loads target vault and verifies it is not soft-deleted.
3. Requires current Windows user to be in the vault `OwnerSid` group.
4. Requires typed vault-name confirmation.
5. Loads active vault key and all active secret read contexts.
6. Creates and installs a new certificate.
7. Re-encrypts each active secret in memory from old key material to new key material.
8. Starts transaction and writes DB changes atomically:
9. Inserts new `VaultKey` (inactive initially).
10. Updates each secret with optimistic concurrency (`Version` check).
11. Activates new key and deactivates old key.
12. Commits transaction.
13. Optionally exports new certificate to PFX after commit when `--ExportPath` is supplied and password confirmation succeeds.
14. Removes old certificate in the same invocation after commit; if removal fails, returns `UnexpectedError` and emits manual cleanup guidance.
15. Writes audit event `vault.rotate` including outcome, commit/export/removal flags, secret count, and old/new thumbprints.

## `testbench`

Required named options:
- `--VaultName <value>`
- `--OwnerSID <value>`
- `--ContributorSID <value>`
- `--ReaderSID <value>`

Behavior summary:
1. Creates vault and real certificate.
2. Seeds 100 encrypted benchmark secrets (`bench-secret-001`..`bench-secret-100`).
3. Writes audit event `vault.testbench`.
4. Intended for load testing, not production data operations.

---

## Exit codes

`Vault.Command.Enums.ExitCodes`:
- `Success`
- `UnexpectedError`
- `ValidationError`
- `NotFound`
- `AuthorizationError`
- `Conflict`
- `Cancelled`

---

## Notes

- Named arguments are canonical for all actions except `purge` and `delete`, which intentionally use single positional `VaultName`.
- `update` changes mutable vault metadata only (`VaultUsage`, `ContributorSID`) and does not rotate keys.
- Last updated: 2026-04-07.
