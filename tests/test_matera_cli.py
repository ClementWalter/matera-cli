#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "click==8.3.3",
#     "requests==2.34.2",
#     "pytest==9.1.1",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""Offline tests for matera-cli: token discovery, saved sessions, normalization, sync planning, CLI output."""

import base64
import importlib.machinery
import importlib.util
import json
import stat
import sys
import time
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

NOW = 2_000_000_000


@pytest.fixture(scope="module")
def m():
    path = Path(__file__).resolve().parents[1] / "matera_cli.py"
    loader = importlib.machinery.SourceFileLoader("matera_cli", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def jwt(claims: dict) -> str:
    """A syntactically valid, unsigned JWT carrying synthetic claims."""
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256'})}.{enc(claims)}.c2lnbmF0dXJl"


@pytest.fixture
def access_old():
    return jwt({"aud": "commonhold", "building_id": 1, "exp": NOW + 300})


@pytest.fixture
def access_new():
    return jwt({"aud": "commonhold", "building_id": 1, "exp": NOW + 800})


@pytest.fixture
def refresh():
    return jwt({"aud": "https://api-core.matera.eu/api/v1/auth/refresh_token", "exp": NOW + 10**6})


@pytest.fixture
def folders():
    return [
        {"id": 1, "name": "Mes assemblées", "parent_id": None},
        {"id": 2, "name": "AG 2026", "parent_id": 1},
        {"id": 3, "name": "Orphan child", "parent_id": 99},
        {"id": 4, "name": "A/B: C", "parent_id": None},
    ]


@pytest.fixture
def raw_docs():
    return [
        {"id": 10, "name": "PV AG.pdf", "kind": "assembly_minutes", "folder_id": 2,
         "created_at": "2025-11-05T10:00:00.000+01:00", "updated_at": "2025-11-05T10:00:00.000+01:00",
         "visible_by_owners": True,
         "file": {"file_name": "PV AG.pdf", "size": 100, "content_type": "application/pdf",
                  "url": "https://api-core.example.com/blob/10"}},
        {"id": 11, "name": "Facture", "kind": "other", "folder_id": 4,
         "created_at": "2024-01-02T10:00:00.000+01:00", "updated_at": "2024-01-02T10:00:00.000+01:00",
         "visible_by_owners": False,
         "file": {"file_name": "Facture", "size": 50, "content_type": "application/pdf",
                  "url": "https://api-core.example.com/blob/11"}},
    ]


@pytest.fixture
def docs(m, raw_docs, folders):
    return m.normalize_documents(raw_docs, folders)


# --- tokens -----------------------------------------------------------------

def test_jwt_claims_decodes_payload(m, access_new):
    assert m.jwt_claims(access_new)["exp"] == NOW + 800


def test_jwt_claims_tolerates_garbage(m):
    assert m.jwt_claims("not-a-jwt") == {}


def test_newest_access_token_picks_latest_expiry(m, access_old, access_new, refresh):
    blob = b"\x00".join(t.encode() for t in (access_old, refresh, access_new))
    assert m.newest_access_token(blob, now=NOW) == access_new


def test_newest_access_token_ignores_refresh_tokens(m, refresh):
    assert m.newest_access_token(refresh.encode(), now=NOW) is None


def test_newest_access_token_ignores_expired(m, access_old):
    assert m.newest_access_token(access_old.encode(), now=NOW + 1000) is None


def test_browser_access_tokens_reads_profile_indexeddb(m, tmp_path, access_new):
    idb = tmp_path / "Library/Application Support/Google/Chrome/Default" / m.IDB_DIR
    idb.mkdir(parents=True)
    (idb / "000003.log").write_bytes(b"\x00junk" + access_new.encode())
    assert list(m.browser_access_tokens(home=tmp_path, now=NOW)) == [("chrome:Default", access_new)]


def test_browser_access_tokens_reads_dia(m, tmp_path, access_new):
    idb = tmp_path / "Library/Application Support/Dia/User Data/Default" / m.IDB_DIR
    idb.mkdir(parents=True)
    (idb / "000003.log").write_bytes(access_new.encode())
    assert list(m.browser_access_tokens(home=tmp_path, now=NOW)) == [("dia:Default", access_new)]


# --- saved session (vault contract) ---------------------------------------

# A stand-in for `claudine-secret auth <op> matera`: records argv and stdin next
# to itself, answers `load` from vault.json (vault-fresh.json with --refresh),
# and reports a pending save when a `pending` file exists.
STUB_BROKER = """\
import json, sys
from pathlib import Path
here = Path(__file__).parent
op = sys.argv[2]
with open(here / "calls.jsonl", "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
if op == "save":
    (here / "saved.json").write_text(sys.stdin.read())
    pending = (here / "pending").exists()
    print(json.dumps({"connector": "matera", "source": "pending" if pending else "vault", "pending": pending}))
    sys.exit(3 if pending else 0)
if op == "load":
    name = "vault-fresh.json" if "--refresh" in sys.argv and (here / "vault-fresh.json").exists() else "vault.json"
    if not (here / name).exists():
        sys.exit(3)
    print((here / name).read_text())
    sys.exit(0)
print(json.dumps({"connector": "matera", "source": "vault", "pending": False, "last_sync": 1}))
"""


def live_token(offset=600):
    return jwt({"aud": "commonhold", "building_id": 1, "exp": int(time.time()) + offset})


@pytest.fixture(autouse=True)
def isolated_config(m, monkeypatch, tmp_path):
    """Every test gets its own config path and no vault broker."""
    monkeypatch.setattr(m, "CONFIG_PATH", tmp_path / "config" / "config.json")
    monkeypatch.setattr(m, "broker_helper", lambda: str(tmp_path / "no-broker"))
    monkeypatch.delenv("MATERA_ACCESS_TOKEN", raising=False)
    return m.CONFIG_PATH


@pytest.fixture
def broker(m, monkeypatch, tmp_path):
    """Directory of a stub broker installed as the vault helper."""
    home = tmp_path / "broker"
    home.mkdir()
    script = home / "claudine-secret"
    script.write_text(f"#!{sys.executable}\n" + STUB_BROKER)
    script.chmod(0o755)
    monkeypatch.setattr(m, "broker_helper", lambda: str(script))
    return home


@pytest.fixture
def no_browser(m, monkeypatch):
    monkeypatch.setattr(m, "browser_access_tokens", lambda: iter(()))


@pytest.fixture
def browser(m, monkeypatch):
    token = live_token()
    monkeypatch.setattr(m, "browser_access_tokens", lambda: iter([("chrome:Default", token)]))
    return token


def broker_calls(home):
    path = home / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_resolve_token_prefers_env(m, monkeypatch):
    monkeypatch.setenv("MATERA_ACCESS_TOKEN", "synthetic")
    assert m.resolve_token() == ("env", "synthetic")


def test_resolve_token_ignores_unfilled_extension_setting(m, monkeypatch, no_browser):
    monkeypatch.setenv("MATERA_ACCESS_TOKEN", "${user_config.token}")
    with pytest.raises(click.ClickException):
        m.resolve_token()


def test_resolve_token_uses_browser(m, browser):
    assert m.resolve_token() == ("chrome:Default", browser)


def test_browser_token_saved_locally(m, browser, isolated_config):
    m.resolve_token()
    assert json.loads(isolated_config.read_text())["access_token"] == browser


def test_local_copy_is_private(m, browser, isolated_config):
    m.resolve_token()
    assert stat.S_IMODE(isolated_config.stat().st_mode) == 0o600


def test_browser_token_not_pushed_to_vault(m, browser, broker):
    m.resolve_token()
    assert broker_calls(broker) == []


def test_browser_token_marked_pending_when_vault_exists(m, browser, broker, isolated_config):
    m.resolve_token()
    assert isolated_config.with_suffix(".pending").exists()


def test_without_broker_local_copy_is_the_source(m, browser, isolated_config):
    m.resolve_token()
    assert not isolated_config.with_suffix(".pending").exists()


def test_auth_sync_pushes_to_vault_on_stdin(m, browser, broker):
    CliRunner().invoke(m.cli, ["auth-sync"])
    assert json.loads((broker / "saved.json").read_text())["access_token"] == browser


def test_auth_sync_keeps_token_out_of_broker_argv(m, browser, broker):
    CliRunner().invoke(m.cli, ["auth-sync"])
    assert browser not in json.dumps(broker_calls(broker))


def test_auth_sync_clears_pending_marker(m, browser, broker, isolated_config):
    m.resolve_token()
    CliRunner().invoke(m.cli, ["auth-sync"])
    assert not isolated_config.with_suffix(".pending").exists()


def test_auth_sync_keeps_marker_while_vault_pending(m, browser, broker, isolated_config):
    (broker / "pending").touch()
    CliRunner().invoke(m.cli, ["auth-sync"])
    assert isolated_config.with_suffix(".pending").exists()


def test_same_browser_token_written_once(m, browser, isolated_config, monkeypatch):
    m.resolve_token()
    writes = []
    monkeypatch.setattr(m, "write_local", writes.append)
    m.resolve_token()
    assert writes == []


def test_no_browser_uses_vault(m, no_browser, broker):
    (broker / "vault.json").write_text(json.dumps({"access_token": live_token()}))
    assert m.resolve_token()[0] == "vault"


def test_no_browser_falls_back_to_local(m, no_browser, isolated_config):
    m.write_local({"access_token": live_token()})
    assert m.resolve_token()[0] == "local"


def test_freshest_saved_session_wins(m, no_browser, broker):
    (broker / "vault.json").write_text(json.dumps({"access_token": live_token(300)}))
    m.write_local({"access_token": live_token(800)})
    assert m.resolve_token()[0] == "local"


def test_stale_vault_cache_is_refreshed(m, no_browser, broker):
    fresh = live_token()
    (broker / "vault.json").write_text(json.dumps({"access_token": live_token(-600)}))
    (broker / "vault-fresh.json").write_text(json.dumps({"access_token": fresh}))
    assert m.resolve_token() == ("vault", fresh)


def test_expired_saved_session_names_the_fix(m, no_browser):
    m.write_local({"access_token": live_token(-600)})
    with pytest.raises(click.ClickException, match="matera auth-sync"):
        m.resolve_token()


def test_no_session_anywhere_names_the_fix(m, no_browser):
    with pytest.raises(click.ClickException, match="matera auth-sync"):
        m.resolve_token()


class Stub401Session:
    """A requests.Session stand-in whose every request is unauthorized."""

    headers: dict = {}

    def request(self, *args, **kwargs):
        return type("R", (), {"status_code": 401, "headers": {}, "ok": False, "text": ""})()


def test_401_on_saved_session_names_auth_sync(m):
    client = m.Matera("t", "vault", session=Stub401Session())
    with pytest.raises(click.ClickException, match="matera auth-sync"):
        client.get("/api/v1/context")


def test_auth_status_reports_live_local_copy(m, no_browser):
    m.write_local(m.session_config(live_token(), "chrome:Default"))
    out = CliRunner().invoke(m.cli, ["auth-status", "--json"]).output
    assert json.loads(out)["local_live"] is True


def test_auth_status_never_prints_the_token(m, no_browser):
    token = live_token()
    m.write_local(m.session_config(token, "chrome:Default"))
    assert token not in CliRunner().invoke(m.cli, ["auth-status", "--json"]).output


def test_auth_sync_captures_browser_session(m, browser, broker, isolated_config):
    CliRunner().invoke(m.cli, ["auth-sync"])
    assert json.loads(isolated_config.read_text())["access_token"] == browser


def test_auth_sync_exits_3_while_pending(m, browser, broker):
    (broker / "pending").touch()
    assert CliRunner().invoke(m.cli, ["auth-sync"]).exit_code == 3


def test_auth_sync_without_session_fails(m, no_browser, broker):
    assert CliRunner().invoke(m.cli, ["auth-sync"]).exit_code == 1


def test_auth_sync_without_broker_fails(m, browser):
    assert "claudine-secret" in CliRunner().invoke(m.cli, ["auth-sync"]).output


@pytest.mark.parametrize("value, expected", [
    ("/tmp/matera-out", Path("/tmp/matera-out")),
    ("${user_config.download_dir}", Path.home() / "Downloads" / "matera"),
    ("", Path.home() / "Downloads" / "matera"),
])
def test_default_out(m, monkeypatch, value, expected):
    monkeypatch.setenv("MATERA_DOWNLOAD_DIR", value)
    assert m.default_out() == expected


# --- normalization ----------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("A/B: C", "A-B- C"),
    ("trailing. ", "trailing"),
    ("", "_"),
    ("été", "été"),
])
def test_safe_name(m, raw, expected):
    assert m.safe_name(raw) == expected


@pytest.mark.parametrize("name, ctype, expected", [
    ("Facture", "application/pdf", "Facture.pdf"),
    ("photo.png", "image/png", "photo.png"),
    ("EPALZEO -", "application/pdf", "EPALZEO -.pdf"),
    ("notes", None, "notes"),
])
def test_with_extension(m, name, ctype, expected):
    assert m.with_extension(name, ctype) == expected


@pytest.mark.parametrize("fid, expected", [
    (2, "Mes assemblées/AG 2026"),
    (3, "_dossier-99/Orphan child"),
    (4, "A-B- C"),
])
def test_folder_resolver(m, folders, fid, expected):
    assert m.folder_resolver(folders)(fid) == expected


def test_normalize_never_exposes_file_url(m, docs):
    assert "blob" not in json.dumps(docs)


def test_normalize_sorts_by_folder(m, docs):
    assert [d["id"] for d in docs] == [11, 10]


@pytest.mark.parametrize("kwargs, ids", [
    ({"folder": "assemblées"}, [10]),
    ({"match": "facture"}, [11]),
    ({"kind": "assembly_minutes"}, [10]),
    ({"since": "2025-01-01"}, [10]),
    ({"owners_only": True}, [10]),
])
def test_filter_documents(m, docs, kwargs, ids):
    assert [d["id"] for d in m.filter_documents(docs, **kwargs)] == ids


def test_local_path_appends_id_on_collision(m):
    taken = set()
    doc = {"id": 7, "file_name": "a.pdf", "folder": "F", "content_type": "application/pdf"}
    m.local_path(doc, taken)
    assert m.local_path(doc, taken) == "F/a (7).pdf"


def test_local_path_collision_is_unicode_insensitive(m):
    taken = set()
    m.local_path({"id": 1, "file_name": "copropriété.pdf", "folder": "F", "content_type": None}, taken)
    nfd = {"id": 2, "file_name": "copropriété.pdf", "folder": "F", "content_type": None}
    assert m.local_path(nfd, taken) == "F/copropriété (2).pdf"


# --- sync planning ----------------------------------------------------------

def test_plan_marks_missing_file_for_download(m, docs, tmp_path):
    assert {p["status"] for p in m.plan_sync(docs, tmp_path, {})} == {"download"}


def test_plan_skips_file_with_matching_size(m, docs, tmp_path):
    (tmp_path / "Mes assemblées/AG 2026").mkdir(parents=True)
    (tmp_path / "Mes assemblées/AG 2026/PV AG.pdf").write_bytes(b"x" * 100)
    plan = {p["id"]: p["status"] for p in m.plan_sync(docs, tmp_path, {})}
    assert plan[10] == "present"


def test_plan_trusts_manifest_when_declared_size_is_wrong(m, docs, tmp_path):
    (tmp_path / "A-B- C").mkdir()
    (tmp_path / "A-B- C/Facture.pdf").write_bytes(b"x" * 49)
    previous = {"11": {"path": "A-B- C/Facture.pdf", "updated_at": "2024-01-02T10:00:00.000+01:00"}}
    plan = {p["id"]: p["status"] for p in m.plan_sync(docs, tmp_path, previous)}
    assert plan[11] == "present"


def test_plan_redownloads_new_revision(m, docs, tmp_path):
    (tmp_path / "A-B- C").mkdir()
    (tmp_path / "A-B- C/Facture.pdf").write_bytes(b"x" * 49)
    previous = {"11": {"path": "A-B- C/Facture.pdf", "updated_at": "2023-01-01T00:00:00.000+01:00"}}
    plan = {p["id"]: p["status"] for p in m.plan_sync(docs, tmp_path, previous)}
    assert plan[11] == "download"


def test_read_manifest_tolerates_missing_file(m, tmp_path):
    assert m.read_manifest(tmp_path) == {}


# --- CLI --------------------------------------------------------------------

class StubClient:
    """Answers the endpoints the commands call from canned data."""

    def __init__(self, folders, raw_docs):
        self.access_token = jwt({"aud": "commonhold", "building_id": 1, "exp": NOW})
        self.source = "chrome:Default"
        self.data = {
            "/api/v1/document_folders": folders,
            "/api/v1/documents": raw_docs,
            "/api/v1/assemblies": [{"id": 5, "date": "2026-12-02T13:00:00.000+01:00", "kind": "ordinary", "status": "agenda_sent"}],
            "/api/v1/exercices": [{"id": 6, "year": "2025", "start_date": "2025-01-01", "end_date": "2025-12-31", "status": "closed", "approved_at": None}],
        }

    def results(self, path, params=None):
        return self.data[path]

    def json(self, path, params=None):
        return {"result": {"person": {"full_name": "Someone Example", "role": "council", "access_level": "extended"},
                           "user": {"email": "someone@example.com"}, "building": {"id": 1, "management_type": "professional"}}}

    def download(self, url):
        return b"%PDF-stub"


@pytest.fixture
def run(m, monkeypatch, folders, raw_docs):
    stub = StubClient(folders, raw_docs)
    monkeypatch.setattr(m, "get_client", lambda: stub)
    return lambda *args: CliRunner().invoke(m.cli, list(args))


@pytest.mark.parametrize("args", [
    ["whoami", "--json"],
    ["folders", "--json"],
    ["documents", "--json"],
    ["assemblies", "--json"],
    ["exercices", "--json"],
    ["connect", "--json"],
])
def test_json_output_parses(run, args):
    assert isinstance(json.loads(run(*args).output), (list, dict))


def test_documents_limit(run):
    assert len(json.loads(run("documents", "--json", "--limit", "1").output)) == 1


def test_download_unknown_id_names_fix(run):
    assert "matera documents --match" in run("download", "999").output


def test_download_writes_file(run, tmp_path):
    out = json.loads(run("download", "10", "--target-dir", str(tmp_path), "--json").output)
    assert Path(out[0]["path"]).read_bytes() == b"%PDF-stub"


def test_sync_writes_manifest(run, tmp_path):
    run("sync", "--output", str(tmp_path), "--json")
    assert set(json.loads((tmp_path / ".matera-manifest.json").read_text())) == {"10", "11"}


def test_sync_dry_run_writes_nothing(run, tmp_path):
    run("sync", "--output", str(tmp_path), "--dry-run")
    assert list(tmp_path.iterdir()) == []


def test_ledger_unknown_year_lists_known(run):
    assert "known years: 2025" in run("ledger", "1999").output


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
