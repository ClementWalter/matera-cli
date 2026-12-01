#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "click==8.3.3",
#     "requests==2.34.2",
#     "websocket-client==1.9.2",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""matera-cli — read a Matera (syndic de copropriété) account from the terminal.

Matera publishes no API. Its web app (app.matera.eu) talks to a private JSON API
at api-core.matera.eu authenticated by JWT access tokens that live 15 minutes.
Refresh tokens (about 56 days) are single-use: each refresh returns a new pair
and consuming someone else's signs that holder out.

Two kinds of session:

- the CLI's own session, made by `matera login`: a throwaway browser window
  where the person signs in (the sign-in form requires reCAPTCHA, so it cannot
  be posted from a terminal); the CLI keeps the resulting access and refresh
  tokens and renews them itself. One such session serves one machine.
- the browser's: the current access token the signed-in web app keeps in
  IndexedDB, read but never renewed, so the browser is never signed out.

Both live in ~/.config/matera-cli/config.json (chmod 600). `matera auth-sync`,
the only vault write, pushes that file to the vault through the shared vault
contract (the `claudine-secret` broker) and hands the CLI session over: the
first machine without a browser that needs it takes it over and from then on
keeps its own rotated copy. Files are served from pre-signed URLs, so only
listing needs a token.

Reads: identity, document folders, documents (every file the account can see,
council members included), general assemblies, accounting years and their
general ledger PDF. `sync` mirrors every document into a local folder tree.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import json as jsonlib
import logging
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import click
import requests
import websocket  # websocket-client

log = logging.getLogger("matera")

API = "https://api-core.matera.eu"
UA = "matera-cli (+https://github.com/ClementWalter/matera-cli)"
SIGN_IN_PAGE = "https://app.matera.eu/users/sign_in"
SIGN_IN_API = API + "/users/sign_in"
REFRESH_API = API + "/api/v1/auth/refresh_token"


def default_out() -> Path:
    """$MATERA_DOWNLOAD_DIR (the extension's Download folder setting), else ~/Downloads/matera."""
    value = os.environ.get("MATERA_DOWNLOAD_DIR", "").strip()
    if value and not value.startswith("${"):
        return Path(value).expanduser()
    return Path.home() / "Downloads" / "matera"


DEFAULT_OUT = default_out()
MANIFEST = ".matera-manifest.json"
TIMEOUT = 60
MAX_RETRIES = 3
# A token this close to expiry is treated as expired so a listing never 401s halfway.
EXPIRY_MARGIN = 20

# Chromium browsers whose IndexedDB may hold the app.matera.eu session.
BROWSER_ROOTS = [
    ("chrome", "Library/Application Support/Google/Chrome"),
    ("arc", "Library/Application Support/Arc/User Data"),
    ("brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
    ("edge", "Library/Application Support/Microsoft Edge"),
    ("dia", "Library/Application Support/Dia/User Data"),
]
IDB_DIR = "IndexedDB/https_app.matera.eu_0.indexeddb.leveldb"
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

LOGIN_HINT = (
    "Open or reload https://app.matera.eu in Chrome (or Arc/Brave/Edge/Dia), signed in, "
    "then retry: the app renews the 15-minute token this CLI reads."
)
SYNC_HINT = (
    "Sign in at https://app.matera.eu in the Mac's browser, run `matera auth-sync` there, "
    "then retry here within 15 minutes; for a session that renews itself, run `matera login` on the Mac first."
)
CLI_HINT = (
    "Run `matera login` on the Mac and sign in in the window it opens. For a machine without a browser, "
    "then run `matera auth-sync` on the Mac: that machine takes the session over on its next run."
)
CONFIG_PATH = Path.home() / ".config" / "matera-cli" / "config.json"


# --------------------------------------------------------------------------- #
# Tokens
# --------------------------------------------------------------------------- #
def jwt_claims(token: str) -> dict:
    """Decode a JWT payload without verifying it (the server verifies)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = jsonlib.loads(base64.urlsafe_b64decode(payload))
        return claims if isinstance(claims, dict) else {}
    except (IndexError, ValueError):
        return {}


def is_access_token(claims: dict) -> bool:
    return claims.get("aud") == "commonhold" and "building_id" in claims


def newest_access_token(blob: bytes, now: float | None = None) -> str | None:
    """Pick the unexpired access token with the latest expiry in a raw IndexedDB dump."""
    now = time.time() if now is None else now
    best, best_exp = None, now + EXPIRY_MARGIN
    for match in JWT_RE.finditer(blob):
        token = match.group().decode()
        claims = jwt_claims(token)
        if is_access_token(claims) and claims.get("exp", 0) > best_exp:
            best, best_exp = token, claims["exp"]
    return best


def browser_access_tokens(home: Path | None = None, now: float | None = None):
    """Yield (label, access_token) for each browser profile holding a live Matera token."""
    home = home or Path.home()
    for label, root in BROWSER_ROOTS:
        base = home / root
        if not base.is_dir():
            continue
        for profile in sorted(p for p in base.iterdir() if p.is_dir()):
            idb = profile / IDB_DIR
            if not idb.is_dir():
                continue
            # .log holds recent writes uncompressed; .ldb may hold older ones.
            files = sorted(idb.glob("*.log")) + sorted(idb.glob("*.ldb"))
            try:
                blob = b"".join(f.read_bytes() for f in files)
            except OSError:
                continue
            token = newest_access_token(blob, now)
            if token:
                yield f"{label}:{profile.name}", token


def env_token() -> str | None:
    """$MATERA_ACCESS_TOKEN, treating Claude Desktop's unfilled `${user_config.…}` as unset."""
    env = os.environ.get("MATERA_ACCESS_TOKEN", "").strip()
    return env if env and not env.startswith("${") else None


def iso_time(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def token_expiry(token: str | None) -> float:
    return jwt_claims(token).get("exp", 0) if token else 0


def is_live(token: str | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return token_expiry(token) > now + EXPIRY_MARGIN


# --------------------------------------------------------------------------- #
# Saved session: the shared vault contract
# --------------------------------------------------------------------------- #
def broker_helper() -> str:
    """Path of the optional `claudine-secret` vault broker."""
    return shutil.which("claudine-secret") or str(Path.home() / ".local/bin/claudine-secret")


def auth_broker(operation: str, config: dict | None = None, refresh: bool = False) -> dict:
    """Talk to the vault broker; credentials travel on stdin, never argv."""
    args = [broker_helper(), "auth", operation, "matera"]
    if operation == "status":
        args.append("--json")
    if refresh:
        args.append("--refresh")
    try:
        result = subprocess.run(
            args, input=jsonlib.dumps(config) if config is not None else None,
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode not in (0, 3) or not result.stdout.strip():
        return {}
    if operation == "load" and result.returncode != 0:
        return {}
    try:
        payload = jsonlib.loads(result.stdout)
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def read_local() -> dict:
    try:
        data = jsonlib.loads(CONFIG_PATH.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_local(cfg: dict, pending: bool = True) -> None:
    """Atomic chmod-600 write, with a `.pending` marker until the vault has it."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if pending:
        CONFIG_PATH.with_suffix(".pending").touch(mode=0o600)
    fd, tmp = tempfile.mkstemp(prefix=".auth-", dir=CONFIG_PATH.parent)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(jsonlib.dumps(cfg, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
    finally:
        Path(tmp).unlink(missing_ok=True)


def push_vault(cfg: dict) -> dict:
    """Send the session to the vault; the `.pending` marker goes once the vault holds it."""
    meta = auth_broker("save", cfg)
    if meta.get("source") == "vault" and not meta.get("pending"):
        CONFIG_PATH.with_suffix(".pending").unlink(missing_ok=True)
    return meta


def session_config(token: str, browser: str) -> dict:
    return {"access_token": token, "browser": browser, "expires_at": iso_time(token_expiry(token))}


def remember_browser_session(token: str, browser: str) -> None:
    """Keep a new browser token in the local working copy only.

    The vault is written by `matera auth-sync` alone: on the Mac each vault
    write asks for Touch ID, and the browser renews its token every 15 minutes.
    The `.pending` marker stays while a vault exists that lacks this copy.
    """
    local = read_local()
    if local.get("access_token") == token:
        return
    write_local(local | session_config(token, browser))
    if not Path(broker_helper()).exists():
        CONFIG_PATH.with_suffix(".pending").unlink(missing_ok=True)  # no vault here: the file is the source


def saved_sessions() -> list[tuple[str, dict]]:
    """(source, config) candidates: the vault, re-read past its cache when stale, then the local copy."""
    found = []
    vault = auth_broker("load")
    if vault and not is_live(vault.get("access_token")):
        vault = auth_broker("load", refresh=True) or vault
    if vault.get("access_token"):
        found.append(("vault", vault))
    local = read_local()
    if local.get("access_token"):
        found.append(("local", local))
    return found


def saved_token() -> tuple[str, str]:
    """(source, token) of the freshest saved session; errors name the fix."""
    found = saved_sessions()
    if not found:
        raise click.ClickException(
            f"No live Matera token in any local browser and no saved session. {LOGIN_HINT} "
            f"On a machine without a browser: {CLI_HINT}")
    source, cfg = max(found, key=lambda sc: token_expiry(sc[1]["access_token"]))
    token = cfg["access_token"]
    if not is_live(token):
        raise click.ClickException(
            f"The saved Matera session ({source}) expired at {iso_time(token_expiry(token))}. {CLI_HINT}")
    return source, token


# --------------------------------------------------------------------------- #
# The CLI's own session (`matera login`)
# --------------------------------------------------------------------------- #
class SessionRejected(Exception):
    """Matera refused a refresh token: signed out, expired, or already consumed."""


def cli_record(access: str, refresh: str, issued_at: str | None = None, seq: int = 0) -> dict:
    """A CLI session; (issued_at, seq) orders copies of it: a login, then each rotation."""
    refresh_exp = token_expiry(refresh)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "access_expires_at": iso_time(token_expiry(access)),
        "refresh_expires_at": iso_time(refresh_exp) if refresh_exp else None,
        "issued_at": issued_at or iso_time(time.time()),
        "seq": seq,
    }


def cli_order(rec: dict) -> tuple[str, int]:
    return rec.get("issued_at") or "", rec.get("seq") or 0


def newest_cli(local: dict | None, vault: dict | None) -> dict | None:
    """The newer of two copies; the local one wins a tie because it is the one this machine rotates."""
    if not vault:
        return local
    if not local:
        return vault
    return vault if cli_order(vault) > cli_order(local) else local


def refresh_usable(rec: dict, now: float | None = None) -> bool:
    """False only when the refresh token's own expiry has passed (an opaque token counts as usable)."""
    exp = token_expiry(rec.get("refresh_token"))
    return not exp or exp > (time.time() if now is None else now)


@contextlib.contextmanager
def session_lock():
    """Serialize refreshes across processes: a refresh token must never be spent twice."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_PATH.with_suffix(".lock"), "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def rotate(rec: dict, session: requests.Session | None = None) -> dict:
    """Spend the refresh token once (never retried) and return the next copy of the session.

    The web app sends the access token's person_id and type as query parameters.
    """
    claims = jwt_claims(rec["access_token"])
    params = {k: claims[k] for k in ("person_id", "type") if claims.get(k) is not None}
    headers = {"Authorization": f"Bearer {rec['refresh_token']}", "User-Agent": UA,
               "Accept": "application/json", "Origin": "https://app.matera.eu"}
    try:
        r = (session or requests.Session()).request("POST", REFRESH_API, params=params, headers=headers,
                                                    timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise click.ClickException(f"Could not reach Matera to renew the CLI session ({exc}); retry.") from exc
    if r.status_code in (401, 403):
        raise SessionRejected(r.status_code)
    if not r.ok:
        raise click.ClickException(f"{r.status_code} — renewing the CLI session failed; retry later.")
    pair = tokens_from_body(r.text)
    if not pair:
        raise click.ClickException("Matera's refresh answer carried no token pair; retry later.")
    return cli_record(*pair, issued_at=rec.get("issued_at"), seq=(rec.get("seq") or 0) + 1)


def vault_cli(refresh: bool = False) -> dict | None:
    rec = auth_broker("load", refresh=refresh).get("cli")
    return rec if isinstance(rec, dict) and rec.get("refresh_token") else None


def adoptable(rec: dict | None, local: dict) -> dict | None:
    """A vault copy this machine may use: never one it handed over itself."""
    if rec and rec.get("issued_at") != local.get("cli_released"):
        return rec
    return None


def save_cli(rec: dict) -> None:
    write_local(read_local() | {"cli": rec})


def cli_session_token(adopt: bool) -> tuple[str, str] | None:
    """(source, access token) from the CLI session, renewing it when expired; None when there is none.

    Without a local copy, the vault's is taken over only when `adopt` is set.
    Once used here, the copy is kept and rotated locally: the vault's copy then
    holds a spent refresh token, so a vault copy only wins when it is newer.
    """
    with session_lock():
        local = read_local()
        mine = local.get("cli") if isinstance(local.get("cli"), dict) else None
        if not mine and not adopt:
            return None
        if mine and is_live(mine.get("access_token")):
            return "cli", mine["access_token"]
        theirs = adoptable(vault_cli(), local)
        if not mine and not theirs:
            theirs = adoptable(vault_cli(refresh=True), local)
        current = newest_cli(mine, theirs)
        if current is None:
            return None
        source = "cli" if current is mine else "cli:vault"
        if is_live(current.get("access_token")):
            save_cli(current)
            return source, current["access_token"]
        try:
            fresh = renew(current)
        except SessionRejected:
            # A newer login may sit in the vault behind the broker's cache.
            seed = adoptable(vault_cli(refresh=True), local)
            if not seed or cli_order(seed) <= cli_order(current):
                raise click.ClickException(
                    "Matera rejected the CLI session (signed out, expired, or its refresh token "
                    f"was already used elsewhere). {CLI_HINT}") from None
            source = "cli:vault"
            try:
                fresh = seed if is_live(seed.get("access_token")) else renew(seed)
            except SessionRejected:
                raise click.ClickException(f"Matera rejected the CLI session in the vault too. {CLI_HINT}") from None
        save_cli(fresh)
        return source, fresh["access_token"]


def renew(rec: dict) -> dict:
    if not refresh_usable(rec):
        raise click.ClickException(f"The CLI session expired at {rec.get('refresh_expires_at')}. {CLI_HINT}")
    return rotate(rec)


def resolve_token() -> tuple[str, str]:
    """(source, token): env, the CLI session here, a browser, the CLI session in the vault, a saved browser token."""
    env = env_token()
    if env:
        return "env", env
    mine = cli_session_token(adopt=False)
    if mine:
        return mine
    found = list(browser_access_tokens())
    if found:
        browser, token = max(found, key=lambda lt: token_expiry(lt[1]))
        remember_browser_session(token, browser)
        return browser, token
    return cli_session_token(adopt=True) or saved_token()


# --------------------------------------------------------------------------- #
# Login: a throwaway browser window, watched over the DevTools protocol
# --------------------------------------------------------------------------- #
# Quiet time after the last token answer before the window is closed, so a
# refresh the app makes right after signing in is captured too.
LOGIN_SETTLE = 5

CHROME_PATHS = {
    "darwin": [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ],
    "linux": ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"],
}


def tokens_from_body(text: str) -> tuple[str, str] | None:
    """(access, refresh) from a sign-in answer (top level) or a refresh answer (under `result`)."""
    try:
        body = jsonlib.loads(text)
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    for node in (body, body.get("result")):
        if isinstance(node, dict) and node.get("access_token") and node.get("refresh_token"):
            return node["access_token"], node["refresh_token"]
    return None


def is_token_request(method: str, url: str) -> bool:
    """The two calls whose answers carry a token pair: the sign-in form and a refresh."""
    path = url.split("?")[0]
    return method == "POST" and path in (SIGN_IN_API, REFRESH_API)


def chrome_binary(explicit: str | None = None, platform: str = sys.platform) -> str | None:
    if explicit:
        return explicit
    for candidate in CHROME_PATHS.get("linux" if platform.startswith("linux") else platform, []):
        found = candidate if os.path.isabs(candidate) and os.path.exists(candidate) else shutil.which(candidate)
        if found:
            return found
    return None


def chrome_command(binary: str, profile: Path) -> list[str]:
    """A fresh Chrome on a throwaway profile; port 0 makes Chrome pick a free port and write it down."""
    return [binary, f"--user-data-dir={profile}", "--remote-debugging-port=0", "--no-first-run",
            "--no-default-browser-check", "--disable-sync", "--new-window", "about:blank"]


class Page:
    """One Chrome tab over its DevTools websocket; events are queued while a call waits."""

    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=1, suppress_origin=True)
        self.next_id = 0
        self.events: list[dict] = []

    def call(self, method: str, params: dict | None = None, timeout: float = 30) -> dict:
        self.next_id += 1
        self.ws.send(jsonlib.dumps({"id": self.next_id, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = self._recv()
            if msg is None:
                continue
            if msg.get("id") == self.next_id:
                return msg.get("result") or {}
            if "method" in msg:
                self.events.append(msg)
        raise click.ClickException(f"The login browser did not answer {method}; run `matera login` again.")

    def event(self) -> dict | None:
        if self.events:
            return self.events.pop(0)
        msg = self._recv()
        return msg if msg and "method" in msg else None

    def _recv(self) -> dict | None:
        try:
            return jsonlib.loads(self.ws.recv())
        except websocket.WebSocketTimeoutException:
            return None

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.ws.close()


def devtools_page(profile: Path, proc: subprocess.Popen, timeout: float = 30) -> Page:
    """Attach to the first tab of the Chrome started on `profile`."""
    deadline = time.time() + timeout
    port_file = profile / "DevToolsActivePort"
    while time.time() < deadline:
        if proc.poll() is not None:
            raise click.ClickException("The login browser exited at start; close other windows using it and retry.")
        try:
            port = int(port_file.read_text().split()[0])
            with requests.get(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                pages = [t for t in r.json() if t.get("type") == "page"]
            if pages:
                return Page(pages[0]["webSocketDebuggerUrl"])
        except (OSError, ValueError, IndexError, requests.RequestException):
            pass
        time.sleep(0.3)
    raise click.ClickException("The login browser did not open its DevTools port; run `matera login` again.")


def capture_tokens(page: Page, proc: subprocess.Popen, timeout: float) -> tuple[str, str]:
    """Wait for the person to sign in; return the newest token pair the page received."""
    inflight: set[str] = set()
    pair, last = None, 0.0
    deadline = time.time() + timeout
    while True:
        if pair and not inflight and time.time() - last > LOGIN_SETTLE:
            return pair
        if time.time() > deadline:
            raise click.ClickException(f"No sign-in within {timeout:.0f}s; run `matera login` again.")
        if proc.poll() is not None:
            if pair and not inflight:
                return pair
            raise click.ClickException("The login window was closed before signing in; run `matera login` again.")
        try:
            ev = page.event()
        except websocket.WebSocketException:
            if pair and not inflight:
                return pair
            raise click.ClickException("The login window was closed before signing in; run `matera login` again.")
        if not ev:
            continue
        params = ev.get("params") or {}
        rid = params.get("requestId")
        if ev["method"] == "Network.requestWillBeSent":
            req = params.get("request") or {}
            if is_token_request(req.get("method", ""), req.get("url", "")):
                inflight.add(rid)
        elif ev["method"] == "Network.loadingFinished" and rid in inflight:
            body = page.call("Network.getResponseBody", {"requestId": rid})
            text = base64.b64decode(body.get("body", "")).decode() if body.get("base64Encoded") else body.get("body", "")
            got = tokens_from_body(text)
            inflight.discard(rid)
            if got:
                pair, last = got, time.time()
                log.info("Signed in; finishing up (the window closes by itself).")
        elif ev["method"] == "Network.loadingFailed":
            inflight.discard(rid)


def browser_login(binary: str, timeout: float) -> tuple[str, str]:
    """Open the sign-in page in a throwaway Chrome, capture the tokens, then destroy that profile.

    Destroying the profile leaves the CLI as the only holder of the refresh token.
    """
    profile = Path(tempfile.mkdtemp(prefix="matera-login-"))
    proc = subprocess.Popen(chrome_command(binary, profile), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    page = None
    try:
        page = devtools_page(profile, proc)
        page.call("Network.enable")
        page.call("Page.navigate", {"url": SIGN_IN_PAGE})
        log.info("Sign in to Matera in the browser window that just opened (waiting up to %.0fs).", timeout)
        return capture_tokens(page, proc, timeout)
    finally:
        if page:
            page.close()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        shutil.rmtree(profile, ignore_errors=True)


def session_in_use(local: dict) -> str:
    """Which kind of session the next command would use, without touching the network."""
    if env_token():
        return "env"
    mine = local.get("cli")
    if isinstance(mine, dict) and refresh_usable(mine):
        return "cli"
    if any(True for _ in browser_access_tokens()):
        return "browser"
    if adoptable(vault_cli(), local):
        return "cli:vault"
    if is_live(local.get("access_token")):
        return "saved-browser"
    return "none"


# --------------------------------------------------------------------------- #
# HTTP client
# --------------------------------------------------------------------------- #
class Matera:
    """Bearer-token client over a Matera access token."""

    def __init__(self, access_token: str, source: str = "", session: requests.Session | None = None):
        self.access_token = access_token
        self.source = source
        self.s = session or requests.Session()
        self.s.headers.update({"User-Agent": UA, "Accept": "application/json", "Origin": "https://app.matera.eu"})

    def _send(self, method: str, url: str, **kw) -> requests.Response:
        """One request with bounded retries on 429/5xx, honoring Retry-After."""
        for attempt in range(MAX_RETRIES + 1):
            r = self.s.request(method, url, timeout=TIMEOUT, **kw)
            if r.status_code != 429 and r.status_code < 500:
                return r
            if attempt == MAX_RETRIES:
                return r
            wait = r.headers.get("Retry-After")
            delay = float(wait) if wait and wait.isdigit() else 2 ** attempt
            log.warning("%s %s → %s, retrying in %.0fs", method, url, r.status_code, delay)
            time.sleep(delay)
        return r

    def get(self, path: str, params: dict | None = None) -> requests.Response:
        url = path if path.startswith("http") else API + path
        r = self._send("GET", url, params=params, headers={"Authorization": f"Bearer {self.access_token}"})
        if r.status_code == 401:
            hint = (CLI_HINT if self.source.startswith("cli") else
                    SYNC_HINT if self.source in ("vault", "local") else LOGIN_HINT)
            raise click.ClickException(f"401 — Matera rejected the {self.source or 'browser'} token. {hint}")
        if r.status_code == 403:
            raise click.ClickException(f"403 — this Matera account may not read {path}.")
        if not r.ok:
            raise click.ClickException(f"{r.status_code} — GET {path} failed: {r.text[:200]}")
        return r

    def json(self, path: str, params: dict | None = None) -> dict:
        return self.get(path, params).json()

    def results(self, path: str, params: dict | None = None) -> list[dict]:
        """A list endpoint's results; fails loudly if the server says more pages exist."""
        body = self.json(path, params)
        meta = body.get("meta") or {}
        if meta.get("has_next_page"):
            raise click.ClickException(
                f"{path} returned a partial page ({meta.get('count')}/{meta.get('total_count')}); "
                "pagination is not implemented for it yet."
            )
        return body.get("results") or []

    def download(self, url: str) -> bytes:
        """Fetch a file: ActiveStorage blob URLs redirect to pre-signed S3, no token needed."""
        r = self._send("GET", url, allow_redirects=True)
        if not r.ok:
            raise click.ClickException(f"{r.status_code} — file download failed")
        return r.content


def get_client() -> Matera:
    source, token = resolve_token()
    return Matera(token, source)


# --------------------------------------------------------------------------- #
# Normalization
# --------------------------------------------------------------------------- #
def safe_name(name: str) -> str:
    """A folder/file name valid on macOS, Linux and Google Drive, in NFC form.

    NFC matters: macOS treats NFC and NFD spellings of one name as the same file.
    """
    cleaned = re.sub(r'[/\\:\0]', "-", unicodedata.normalize("NFC", name or "")).strip().rstrip(".")
    return cleaned or "_"


def with_extension(name: str, content_type: str | None) -> str:
    """Append the MIME type's extension when the name has none (Drive would add it anyway)."""
    if re.search(r"\.[A-Za-z0-9]{1,5}$", name) or not content_type:
        return name
    ext = mimetypes.guess_extension(content_type.split(";")[0].strip())
    return name + ext if ext else name


def folder_resolver(folders: list[dict]):
    """Return fid → 'Parent/Child' path; folders the API hides become '_dossier-<id>'."""
    by_id = {f["id"]: f for f in folders}
    cache: dict[int, str] = {}

    def path(fid: int, depth: int = 0) -> str:
        if fid in cache:
            return cache[fid]
        node = by_id.get(fid)
        if node is None or depth > 50:
            return f"_dossier-{fid}"
        name = safe_name(node["name"])
        parent = node.get("parent_id")
        cache[fid] = f"{path(parent, depth + 1)}/{name}" if parent else name
        return cache[fid]

    return path


def normalize_documents(docs: list[dict], folders: list[dict]) -> list[dict]:
    """Stable records with the folder path resolved; file URLs are never exposed."""
    resolve = folder_resolver(folders)
    out = []
    for d in docs:
        f = d.get("file") or {}
        fid = d.get("folder_id")
        out.append({
            "id": d["id"],
            "name": d.get("name"),
            "file_name": f.get("file_name") or d.get("name"),
            "kind": d.get("kind"),
            "folder_id": fid,
            "folder": resolve(fid) if fid else "",
            "created_at": d.get("created_at"),
            "updated_at": d.get("updated_at"),
            "size": f.get("size"),
            "content_type": f.get("content_type"),
            "visible_by_owners": d.get("visible_by_owners"),
        })
    return sorted(out, key=lambda r: (r["folder"], r["created_at"] or "", r["id"]))


def filter_documents(docs: list[dict], folder=None, match=None, kind=None, since=None, owners_only=False) -> list[dict]:
    """Client-side filters: the API's own search only matches names."""
    def keep(d):
        if folder and folder.lower() not in d["folder"].lower():
            return False
        if match and match.lower() not in (d["name"] or "").lower():
            return False
        if kind and d["kind"] != kind:
            return False
        if since and (d["created_at"] or "")[:10] < since:
            return False
        return not (owners_only and not d["visible_by_owners"])
    return [d for d in docs if keep(d)]


def local_path(doc: dict, taken: set[str]) -> str:
    """Relative path for a document; same-named files get their id appended."""
    name = with_extension(safe_name(doc["file_name"] or str(doc["id"])), doc["content_type"])
    rel = f"{doc['folder']}/{name}" if doc["folder"] else f"_sans-dossier/{name}"
    if rel.lower() in taken:
        stem, dot, ext = name.rpartition(".")
        name = f"{stem} ({doc['id']}).{ext}" if dot else f"{name} ({doc['id']})"
        rel = f"{doc['folder'] or '_sans-dossier'}/{name}"
    taken.add(rel.lower())
    return rel


def read_manifest(output: Path) -> dict:
    """Previous sync's {id: {path, updated_at}}; unreadable means start fresh."""
    try:
        data = jsonlib.loads((output / MANIFEST).read_text())
        return {k: v for k, v in data.items() if isinstance(v, dict)}
    except (OSError, ValueError):
        return {}


def plan_sync(docs: list[dict], output: Path, previous: dict) -> list[dict]:
    """Decide per document whether it is already on disk or must be downloaded.

    Matera's declared size is sometimes off by a few hundred bytes, so a file
    the manifest recorded for the same path and revision also counts as present.
    """
    taken: set[str] = set()
    plan = []
    for d in docs:
        rel = local_path(d, taken)
        dest = output / rel
        prev = previous.get(str(d["id"])) or {}
        same_revision = prev.get("path") == rel and prev.get("updated_at") == d["updated_at"]
        present = dest.exists() and (dest.stat().st_size == d["size"] or same_revision)
        plan.append({"id": d["id"], "path": rel, "size": d["size"], "updated_at": d["updated_at"],
                     "status": "present" if present else "download"})
    return plan


def fmt_size(n) -> str:
    if n is None:
        return "?"
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.1f}GB"


def emit(data, as_json: bool, render) -> None:
    if as_json:
        click.echo(jsonlib.dumps(data, indent=2, ensure_ascii=False))
    else:
        render(data)


def fetch_documents(client: Matera) -> list[dict]:
    folders = client.results("/api/v1/document_folders")
    docs = client.results("/api/v1/documents", {"view": "extended", "includes[file]": "true"})
    return normalize_documents(docs, folders)


def document_index(client: Matera) -> tuple[dict[int, dict], dict[int, dict]]:
    """(normalized by id, raw by id): raw records carry the download URL."""
    folders = client.results("/api/v1/document_folders")
    raw = client.results("/api/v1/documents", {"view": "extended", "includes[file]": "true"})
    norm = normalize_documents(raw, folders)
    return {d["id"]: d for d in norm}, {d["id"]: d for d in raw}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
JSON_OPT = click.option("--json", "as_json", is_flag=True, help="Output JSON.")
LIMIT_OPT = click.option("--limit", type=int, default=None, help="Show at most N rows.")


@click.group(context_settings={"help_option_names": ["-h", "--help"]},
             epilog="\b\nExamples:\n  matera connect\n  matera login\n  matera documents --folder assemblées\n  matera sync --output ~/Matera")
@click.option("--debug", is_flag=True, help="Log HTTP details to stderr.")
def cli(debug):
    """Read a Matera copropriété account: documents, assemblies, accounts."""
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO, format="%(message)s", stream=sys.stderr)


@cli.command(epilog="\b\nExamples:\n  matera connect\n  matera connect --json")
@JSON_OPT
def connect(as_json):
    """Check that a live Matera token is available and say where it comes from."""
    client = get_client()
    ctx = client.json("/api/v1/context")["result"]
    exp = jwt_claims(client.access_token).get("exp", 0)
    data = {"connected": True, "source": client.source, "person": (ctx.get("person") or {}).get("full_name"),
            "token_expires_at": iso_time(exp)}
    emit(data, as_json, lambda d: click.echo(f"connected\t{d['person']}\t{d['source']}\texpires {d['token_expires_at']}"))


@cli.command(epilog="\b\nExamples:\n  matera whoami\n  matera whoami --json")
@JSON_OPT
def whoami(as_json):
    """The signed-in person, their role and building."""
    ctx = get_client().json("/api/v1/context")["result"]
    person, building = ctx.get("person") or {}, ctx.get("building") or {}
    data = {
        "person_id": person.get("id"), "name": person.get("full_name"), "role": person.get("role"),
        "access_level": person.get("access_level"), "email": (ctx.get("user") or {}).get("email"),
        "building_id": building.get("id"), "management_type": building.get("management_type"),
    }
    emit(data, as_json, lambda d: click.echo(f"{d['name']}\t{d['role']}/{d['access_level']}\tbuilding {d['building_id']}\t{d['email']}"))


@cli.command(epilog="\b\nExamples:\n  matera login\n  matera login --timeout 900")
@click.option("--timeout", type=float, default=600, show_default=True, help="Seconds to wait for the sign-in.")
@click.option("--chrome", "chrome_path", envvar="MATERA_CHROME", help="Chrome/Chromium binary [env MATERA_CHROME].")
@JSON_OPT
def login(timeout, chrome_path, as_json):
    """Sign in once in a throwaway browser window; the CLI then keeps and renews that session itself.

    Matera's sign-in form requires reCAPTCHA, so the person signs in in a fresh
    Chrome window (their own typing; the CLI never sees the password). The CLI
    keeps the tokens Matera answers with, closes the window and deletes its
    profile, so it is the only holder of the refresh token. Independent of any
    browser you are signed in with. `matera auth-sync` then hands the session
    to a machine without a browser.
    """
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise click.ClickException(f"No display here to open the sign-in window. {CLI_HINT}")
    binary = chrome_binary(chrome_path)
    if not binary:
        raise click.ClickException("No Chrome/Chromium found; install Google Chrome or pass --chrome PATH.")
    access, refresh = browser_login(binary, timeout)
    rec = cli_record(access, refresh)
    with session_lock():
        save_cli(rec)
    if not Path(broker_helper()).exists():
        CONFIG_PATH.with_suffix(".pending").unlink(missing_ok=True)  # no vault here: the file is the source
    ctx = Matera(access, "cli").json("/api/v1/context")["result"]
    data = {"logged_in": True, "person": (ctx.get("person") or {}).get("full_name"), "source": "cli",
            "access_expires_at": rec["access_expires_at"], "refresh_expires_at": rec["refresh_expires_at"],
            "config": str(CONFIG_PATH)}
    emit(data, as_json, lambda d: click.echo(
        f"logged in\t{d['person']}\tcli session until {d['refresh_expires_at']}\t{d['config']}"))
    log.info("To hand this session to a machine without a browser: `matera auth-sync`.")


@cli.command("auth-status", epilog="\b\nExamples:\n  matera auth-status\n  matera auth-status --json")
@JSON_OPT
def auth_status(as_json):
    """Which session is in use, where it is saved and when it expires (no secrets)."""
    meta = auth_broker("status") or {"connector": "matera", "source": "local" if CONFIG_PATH.exists() else "none",
                                     "pending": False, "last_sync": None}
    local = read_local()
    mine = local.get("cli") if isinstance(local.get("cli"), dict) else {}
    meta["in_use"] = session_in_use(local)
    meta["local"] = CONFIG_PATH.exists()
    meta["local_expires_at"] = local.get("expires_at")
    meta["local_live"] = is_live(local.get("access_token"))
    meta["cli_session"] = bool(mine)
    meta["cli_issued_at"] = mine.get("issued_at")
    meta["cli_access_expires_at"] = mine.get("access_expires_at")
    meta["cli_refresh_expires_at"] = mine.get("refresh_expires_at")
    meta["cli_handed_over"] = local.get("cli_released")
    if CONFIG_PATH.with_suffix(".pending").exists():
        meta.update(source="pending", pending=True)
    emit(meta, as_json, lambda d: click.echo(
        f"in_use={d['in_use']}; {d['source']}; pending={d['pending']}; "
        f"cli_session={d['cli_session']}; cli_refresh_expires_at={d['cli_refresh_expires_at']}; "
        f"local_expires_at={d['local_expires_at']}; local_live={d['local_live']}"))


@cli.command("auth-sync", epilog="\b\nExamples:\n  matera auth-sync")
def auth_sync():
    """Push the saved sessions to the vault and hand the CLI session over; exits 3 while pending.

    Also saves the browser's live token, if any. After the vault holds the CLI
    session, this machine stops using it (back to the browser), so that the
    machine without a browser can take it over: one CLI session serves one
    machine.
    """
    found = [] if env_token() else list(browser_access_tokens())
    with session_lock():
        if found:
            browser, token = max(found, key=lambda lt: token_expiry(lt[1]))
            write_local(read_local() | session_config(token, browser))
        if not CONFIG_PATH.exists():
            raise click.ClickException(f"No live Matera token in any local browser and no saved session. {LOGIN_HINT}")
        local = read_local()
        pushed = {k: v for k, v in local.items() if k != "cli_released"}
        if "cli" not in pushed:
            # Keep a CLI session handed over earlier: the vault is its only copy until it is taken over.
            held = auth_broker("load").get("cli")
            if held:
                pushed["cli"] = held
        meta = push_vault(pushed)
        if not meta:
            raise click.ClickException("vault broker `claudine-secret` unavailable; the local session is kept")
        click.echo(jsonlib.dumps(meta))
        if meta.get("pending"):
            raise click.exceptions.Exit(3)
        if isinstance(local.get("cli"), dict):
            released = local["cli"].get("issued_at")
            write_local({k: v for k, v in local.items() if k != "cli"} | {"cli_released": released}, pending=False)
            log.info("CLI session handed to the vault; the machine without a browser takes it over on its "
                     "next run, and this one goes back to the browser.")


@cli.command(epilog="\b\nExamples:\n  matera folders\n  matera folders --json")
@JSON_OPT
@LIMIT_OPT
def folders(as_json, limit):
    """Document folders with their full path and document count."""
    client = get_client()
    docs = fetch_documents(client)
    raw = client.results("/api/v1/document_folders")
    resolve = folder_resolver(raw)
    counts: dict = {}
    for d in docs:
        counts[d["folder_id"]] = counts.get(d["folder_id"], 0) + 1
    rows = sorted(({"id": f["id"], "path": resolve(f["id"]), "kind": f.get("kind"), "documents": counts.get(f["id"], 0)}
                   for f in raw), key=lambda r: r["path"])[:limit]
    emit(rows, as_json, lambda rs: [click.echo(f"{r['documents']:>4}\t{r['path']}\t{r['id']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  matera documents --folder 'Mes assemblées'\n  matera documents --match 'PV AG' --json\n  matera documents --kind assembly_minutes --since 2025-01-01")
@click.option("--folder", help="Keep documents whose folder path contains this text (case-insensitive).")
@click.option("--match", help="Keep documents whose name contains this text (case-insensitive).")
@click.option("--kind", help="Exact document kind, e.g. assembly_minutes, fund_call, quotation.")
@click.option("--since", metavar="YYYY-MM-DD", help="Created on or after this date.")
@click.option("--owners-only", is_flag=True, help="Only documents visible to every co-owner.")
@JSON_OPT
@LIMIT_OPT
def documents(folder, match, kind, since, owners_only, as_json, limit):
    """List every document the account can see (filters are client-side)."""
    rows = filter_documents(fetch_documents(get_client()), folder, match, kind, since, owners_only)[:limit]
    emit(rows, as_json, lambda rs: [click.echo(
        f"{r['id']}\t{(r['created_at'] or '')[:10]}\t{fmt_size(r['size'])}\t{r['kind']}\t{r['folder']}/{r['name']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  matera download 7521821\n  matera download 7521821 7984796 --target-dir ~/Matera/PV\n  matera download 7521821 -o pv-2024.pdf --json")
@click.argument("ids", nargs=-1, type=int, required=True)
@click.option("--target-dir", type=click.Path(file_okay=False, path_type=Path), default=DEFAULT_OUT, show_default=True)
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path), help="Exact file path (single id only).")
@JSON_OPT
def download(ids, target_dir, output, as_json):
    """Download documents by id; prints the absolute path of each file."""
    if output and len(ids) != 1:
        raise click.BadParameter("-o takes exactly one id, e.g. `matera download 7521821 -o pv.pdf`.")
    client = get_client()
    norm, raw = document_index(client)
    missing = [i for i in ids if i not in raw]
    if missing:
        raise click.ClickException(f"Unknown document id(s): {missing}. List them with `matera documents --match TEXT`.")
    out = []
    for i in ids:
        dest = output or target_dir / with_extension(safe_name(norm[i]["file_name"]), norm[i]["content_type"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(client.download(raw[i]["file"]["url"]))
        out.append({"id": i, "path": str(dest.resolve())})
    emit(out, as_json, lambda rs: [click.echo(f"{r['id']}\t{r['path']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  matera sync --output ~/Matera --dry-run\n  matera sync --output ~/Matera --folder 'Mes assemblées'\n  matera sync --output ~/Matera --json")
@click.option("--output", type=click.Path(file_okay=False, path_type=Path), default=DEFAULT_OUT, show_default=True)
@click.option("--folder", help="Only folders whose path contains this text.")
@click.option("--owners-only", is_flag=True, help="Only documents visible to every co-owner.")
@click.option("--dry-run", is_flag=True, help="List what would be downloaded; write nothing.")
@click.option("--workers", type=int, default=6, show_default=True)
@JSON_OPT
def sync(output, folder, owners_only, dry_run, workers, as_json):
    """Mirror every document into OUTPUT, keeping Matera's folder tree.

    Idempotent: a file is skipped when its size matches, or when the manifest
    (.matera-manifest.json) says this document revision was already saved there.
    """
    client = get_client()
    norm, raw = document_index(client)
    docs = filter_documents(sorted(norm.values(), key=lambda d: (d["folder"], d["id"])), folder, owners_only=owners_only)
    previous = read_manifest(output)
    plan = plan_sync(docs, output, previous)
    todo = [p for p in plan if p["status"] == "download"]
    log.info("%d documents, %d to download (%s).", len(plan), len(todo), fmt_size(sum(p["size"] or 0 for p in todo)))
    if not dry_run:
        def fetch(p):
            dest = output / p["path"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(dest.name + ".part")
            tmp.write_bytes(client.download(raw[p["id"]]["file"]["url"]))
            tmp.replace(dest)
            return p
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(fetch, p): p for p in todo}
            for n, fut in enumerate(as_completed(futures), 1):
                p = futures[fut]
                try:
                    fut.result()
                    p["status"] = "downloaded"
                except (click.ClickException, requests.RequestException, OSError) as exc:
                    p["status"] = f"failed: {exc}"
                    log.warning("failed %s: %s", p["path"], exc)
                if n % 50 == 0:
                    log.info("%d/%d", n, len(todo))
        output.mkdir(parents=True, exist_ok=True)
        saved = {str(p["id"]): {"path": p["path"], "updated_at": p["updated_at"]}
                 for p in plan if p["status"] in ("present", "downloaded")}
        (output / MANIFEST).write_text(jsonlib.dumps(
            previous | saved, indent=1, ensure_ascii=False, sort_keys=True))
    failed = [p for p in plan if p["status"].startswith("failed")]
    summary = {"output": str(output.resolve()), "documents": len(plan),
               "downloaded": sum(p["status"] == "downloaded" for p in plan),
               "present": sum(p["status"] == "present" for p in plan),
               "to_download": len(todo) if dry_run else 0, "failed": failed}
    emit(summary, as_json, lambda s: click.echo(
        f"{s['output']}\tdocuments={s['documents']}\tdownloaded={s['downloaded']}\tpresent={s['present']}"
        f"\tto_download={s['to_download']}\tfailed={len(s['failed'])}"))
    if failed:
        raise click.ClickException(f"{len(failed)} download(s) failed; re-run `matera sync` to retry them.")


@cli.command(epilog="\b\nExamples:\n  matera assemblies\n  matera assemblies --json")
@JSON_OPT
def assemblies(as_json):
    """General assemblies (AG): date, kind and status."""
    rows = sorted(({"id": a["id"], "date": a.get("date"), "kind": a.get("kind"), "status": a.get("status")}
                   for a in get_client().results("/api/v1/assemblies")), key=lambda a: a["date"] or "")
    emit(rows, as_json, lambda rs: [click.echo(f"{r['id']}\t{(r['date'] or '')[:16]}\t{r['kind']}\t{r['status']}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  matera exercices\n  matera exercices --json")
@JSON_OPT
def exercices(as_json):
    """Accounting years (exercices) and their approval status."""
    rows = sorted(({"id": e["id"], "year": e.get("year"), "start": e.get("start_date"), "end": e.get("end_date"),
                    "status": e.get("status"), "approved_at": e.get("approved_at")}
                   for e in get_client().results("/api/v1/exercices")), key=lambda e: e["start"] or "")
    emit(rows, as_json, lambda rs: [click.echo(f"{r['id']}\t{r['year']}\t{r['status']}\t{r['approved_at'] or ''}") for r in rs])


@cli.command(epilog="\b\nExamples:\n  matera ledger 2025\n  matera ledger 2025 -o grand-livre-2025.pdf --json")
@click.argument("year")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path), help="Output PDF path.")
@JSON_OPT
def ledger(year, output, as_json):
    """Download the general ledger (grand livre) PDF of an accounting year."""
    client = get_client()
    years = {e.get("year"): e["id"] for e in client.results("/api/v1/exercices")}
    if year not in years:
        raise click.ClickException(f"No exercice {year}; known years: {', '.join(sorted(years))}.")
    dest = output or DEFAULT_OUT / f"grand-livre-{year}.pdf"
    dest.parent.mkdir(parents=True, exist_ok=True)
    pdf = client.get(f"/api/exercices/{years[year]}/download_ledger.pdf").content
    if not pdf.startswith(b"%PDF"):
        raise click.ClickException(f"Exercice {year}: the ledger endpoint did not return a PDF.")
    dest.write_bytes(pdf)
    emit({"year": year, "path": str(dest.resolve())}, as_json, lambda d: click.echo(d["path"]))


if __name__ == "__main__":
    cli()
