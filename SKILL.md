---
name: matera-cli
description: Read a Matera (syndic de copropriété, app.matera.eu) account from the terminal with the `matera` command — identity and role, document folders, every document the account can see (council members see far more than plain co-owners), general assemblies, accounting years, the general ledger PDF, and a one-shot mirror of all documents into a local folder tree. Read-only; uses its own renewing session made once by `matera login` (a sign-in window, terminal only) or borrows the signed-in browser's access token; `matera auth-sync` hands the CLI session to the 1Password vault so a machine without a browser (a Linux box) takes it over. Use when the user asks for their copropriété documents, AG convocations or minutes (PV), appels de fonds, factures, devis, the grand livre, or to "download everything from Matera". Triggers - "matera", "syndic matera", "télécharge les docs de la copro", "PV d'AG", "appels de fonds", "grand livre copro".
---

# matera-cli

Read-only access to a Matera copropriété account through Matera's private API.

## How to invoke

`matera` is on `$PATH` via `uv run claudine/scripts/link_clis.py`, which links
`bin/matera` into `~/.local/bin`. If it is missing, run `<skill-dir>/bin/matera`
directly: it is a PEP 723 script and `uv` resolves its pinned dependencies.

## Authentication

Matera access tokens live 15 minutes; refresh tokens about 56 days and are
single-use (each renewal returns a new pair). Each run takes the first of:

1. `MATERA_ACCESS_TOKEN`;
2. the CLI session in `~/.config/matera-cli/config.json` (key `cli`), made by
   `matera login` and renewed by the CLI itself under a file lock, one
   renewal per refresh token;
3. the current access token in the IndexedDB of a signed-in Chromium browser
   (Chrome, Arc, Brave, Edge, Dia), read but never renewed; kept in the local
   config only;
4. the CLI session in the vault (`claudine-secret auth load matera`), taken
   over by a machine without a browser and from then on kept and renewed
   locally. A machine never takes back a session it handed over;
5. a saved browser token (vault or local) while it lives.

- `matera login` is for the terminal and needs the person: it opens a
  throwaway Chrome window on https://app.matera.eu/users/sign_in (the form
  requires reCAPTCHA, so no terminal-only sign-in exists), the person signs in,
  the CLI keeps the token pair, closes the window and deletes its profile. It
  never sees or stores the password. Never run it on the user's behalf.
- `matera auth-sync` is the only vault write (Document `matera-cli
  config.json`, through `claudine-secret auth save matera` on stdin; Touch ID on
  the Mac). It hands the CLI session over: the Mac then uses the browser again
  and the box takes the session over on its next run. Exit 3 = still pending.
- One CLI session serves one machine. To (re)seed the box, the user runs on the
  Mac: `matera login`, then `matera auth-sync`. Never copy a config file to a
  second machine: the second renewal from one refresh token is rejected.
- Start with `matera connect --json`: it reports the person, the source
  (`cli`, `cli:vault`, `chrome:Default`, `vault`, `local`, `env`) and when the
  token expires. `matera auth-status [--json]` reports which session is in use
  (`in_use`), the CLI session's expiries, whether it was handed over, and
  pending sync. No secrets.
- On `Matera rejected the CLI session` or `CLI session expired` on the box: ask
  the user to re-seed it from the Mac as above. Do not loop.
- On the Mac, on `No live Matera token` or `401`: ask the user to run `matera
  login`, or to open or reload https://app.matera.eu in Chrome, then retry.
- Never call `/api/v1/auth/refresh_token` with the browser's refresh token:
  consuming it signs the browser out.

## Output conventions

- Default: one line per record, tab-separated, id first.
- `--json`: normalized records; data only on stdout. Logs and progress go to
  stderr (`--debug` for more).
- File URLs (capability links to pre-signed S3) are never printed; use the
  document id with `download`.

## Commands

```bash
# Read
matera connect --json                       # is a live token available? who is it? from where?
matera auth-status --json                   # session in use, CLI session expiries, pending sync
matera whoami --json                        # person, role (owner/council), building id
matera folders                              # folder tree with document counts
matera documents --folder 'Mes assemblées'  # filters are client-side, case-insensitive
matera documents --match 'PV AG' --json
matera documents --kind assembly_minutes --since 2025-01-01
matera documents --owners-only              # only what every co-owner can see
matera assemblies                           # AG ids, dates, status
matera exercices                            # accounting years and approval status

# Terminal only (needs the person; not an MCP tool)
matera login                                # sign in once in a throwaway Chrome window

# Local writes (vault, downloads)
matera auth-sync                            # push sessions to the vault, hand the CLI one over (exit 3 = pending)
matera download 7521821 7984796 --target-dir ~/Downloads/matera
matera download 7521821 -o pv.pdf --json    # {"id", "path"}
matera ledger 2025 -o grand-livre-2025.pdf  # general ledger PDF of a year
matera sync --output DIR --dry-run          # what a mirror would fetch
matera sync --output DIR                    # mirror everything, idempotent
matera sync --output DIR --folder 'Mes factures'
```

## Recipes

- **Everything into a Drive folder:** `matera sync --output "<folder>"`. It
  keeps Matera's folder tree, writes `.matera-manifest.json` (id → path,
  revision) and skips what is already there. Re-run any time to pick up new
  documents.
- **Latest AG minutes:** `matera documents --kind assembly_minutes --json`,
  then `matera download <id>`.
- **Documents for the next AG:** `matera documents --folder 'Mes assemblées'`.
- **Big listings:** `matera documents --json > docs.json` and filter with `jq`
  rather than reading the whole list in context.

## Gotchas

- Measured (2026-11, one building): 1,069 documents and 92 folders come back in a
  single page each (~2 s and ~0.2 s); a full sync of ~600 MB took 30 s with 6
  workers. `results()` fails loudly if a list ever reports `has_next_page`.
- Downloads need no token: blob URLs redirect to pre-signed S3. Only listing
  does, so a sync started with a valid token finishes even if it expires.
- Some folders referenced by documents are hidden from the folder list (403
  on direct read); their files land under `_dossier-<id>/`. Documents with no
  folder land under `_sans-dossier/`.
- Matera's declared file size is sometimes off by a few hundred bytes; the
  manifest's revision check keeps `sync` from re-downloading those forever.
- Names are written in Unicode NFC. Matera returns some names in NFD; on a
  Google Drive mount, NFC and NFD spellings are different files, so mixing them
  creates duplicates. Do not prune a synced folder by comparing raw `os.walk`
  names with the manifest: normalize both sides to NFC first.
- Names without an extension get one from the MIME type (Drive would add it
  anyway, which would break the size check).
- The account sees one building: the one in its token. Multi-building accounts
  are not handled.
