# matera-cli

**Visibility: public.**

Also a Claude Desktop extension: download `matera-cli.mcpb` from the
[latest release](https://github.com/ClementWalter/matera-cli/releases/latest)
or from <https://clementwalter.github.io/claude-extensions/#matera>.

Read your [Matera](https://matera.eu) copropriété account from the terminal:
documents and folders, general assemblies, accounting years, the general ledger,
and a one-command mirror of every document into a local folder.

Matera has no public API. This tool uses the private JSON API behind
app.matera.eu, authenticated with a Matera access token (15 minutes), from one of:

1. `MATERA_ACCESS_TOKEN`;
2. the CLI's own session, made once by `matera login`: a throwaway Chrome
   window opens on Matera's sign-in page, you sign in there (the form requires
   reCAPTCHA, so it cannot be done from a terminal), and the CLI keeps the
   tokens Matera answers with, then closes the window and deletes its profile.
   The CLI renews it itself for about 56 days and never stores your password.
   It is independent of the browser you normally use;
3. the access token your signed-in browser keeps for app.matera.eu, read but
   never renewed, so your browser is never signed out;
4. on a machine without a browser, the CLI session found in the vault.

Everything is saved in `~/.config/matera-cli/config.json` (chmod 600).
`matera auth-sync` is the only command that writes the 1Password vault
(through the optional `claudine-secret` broker).

### A machine without a browser (a Linux box)

Matera refresh tokens are single-use: each renewal returns a new one. So one
CLI session serves one machine. To seed the box, on the Mac:

```console
matera login       # sign in in the window that opens
matera auth-sync   # push the session to the vault and hand it over
```

`auth-sync` hands the session over: the Mac stops using it and goes back to
the browser. The box takes it over from the vault on its next `matera` command
and from then on keeps and renews its own copy in its config file (the vault
copy holds a spent refresh token). Re-seed the same way whenever the box says
its session was rejected or expired. Do not copy one config file to two
machines: the second renewal from the same refresh token is rejected.

## Install

Requires Python 3.11+, `uv`, and on macOS Google Chrome for `matera login`
(or Chrome, Arc, Brave, Edge, Dia signed in to https://app.matera.eu). On a
Linux box without a display it runs from the session handed over by the Mac.

```console
uv run claudine/scripts/link_clis.py   # links bin/matera into ~/.local/bin
matera connect
```

`bin/matera` is a symlink to `matera_cli.py`, a PEP 723 script with pinned
dependencies.

## Usage

```console
matera whoami
matera documents --folder 'Mes assemblées'
matera download 7521821 --target-dir ~/Downloads/matera
matera ledger 2025
matera sync --output ~/Matera
matera login                  # one-time sign-in in a throwaway browser window
matera auth-status            # which session is in use, when it expires
matera auth-sync              # push sessions to the vault, hand the CLI one over
```

If a command says no live token was found, run `matera login`, or open or
reload app.matera.eu in the browser and run it again.

See `SKILL.md` for every command, recipe and known trap.

## Tests

```console
uv run --script tests/test_matera_cli.py
```

The tests are offline and use synthetic data.

## Privacy Policy

See https://clementwalter.github.io/claude-extensions/privacy/. The tool talks
only to api-core.matera.eu and the storage it redirects to (and `matera login`
opens app.matera.eu in a throwaway Chrome profile it deletes afterwards), and
writes only the files you ask it to download and its saved session in
`~/.config/matera-cli/config.json`.
