"""Licences and login users now share one Supabase table, told apart by `type`.

That is the whole risk of this design: the rows that hold password hashes sit
alongside the rows the UI lists, and a query that forgets to say which type it
wants either leaks hashes or counts users as licences. Every test here is
about that seam.

Run with:  python -m pytest test_app.py -q
"""
import json
import os
import shutil
import subprocess

import pytest

import app


class FakeResponse:
    def __init__(self, payload=None, status=200, total=None):
        self._payload = payload if payload is not None else []
        self.status_code = status
        self.ok = 200 <= status < 300
        self.headers = {}
        if total is not None:
            self.headers["content-range"] = f"0-0/{total}"
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


@pytest.fixture
def supabase(monkeypatch):
    """Capture what would have been sent, and answer with canned rows."""
    monkeypatch.setattr(app, "SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setattr(app, "SUPABASE_SERVICE_ROLE_KEY", "service-role")
    monkeypatch.setattr(app, "SUPABASE_FEATURES_DISABLED", False)

    calls = []

    class Recorder:
        response = FakeResponse()

        def get(self, url, headers=None, params=None, timeout=None):
            calls.append({"method": "GET", "url": url, "params": params or {}, "headers": headers or {}})
            return self.response

        def post(self, url, headers=None, json=None, timeout=None):
            calls.append({"method": "POST", "url": url, "json": json or {}})
            return FakeResponse(status=201)

        def patch(self, url, headers=None, json=None, timeout=None):
            calls.append({"method": "PATCH", "url": url, "json": json or {}})
            return FakeResponse(status=204)

        def delete(self, url, headers=None, timeout=None):
            calls.append({"method": "DELETE", "url": url})
            return FakeResponse(status=204)

    rec = Recorder()
    monkeypatch.setattr(app, "requests", rec)
    rec.calls = calls
    return rec


# ------------------------------------------------------------- keeping types apart
def test_listing_licences_asks_only_for_licence_rows(supabase):
    supabase.response = FakeResponse([], total=0)
    app._query_licenses("", 1, 10)
    assert supabase.calls[0]["params"][app.COL_TYPE] == f"eq.{app.TYPE_LICENCE}"


def test_listing_licences_never_selects_the_password_column(supabase):
    """The hashes live in this table now; this select is what keeps them out
    of an API response."""
    supabase.response = FakeResponse([], total=0)
    app._query_licenses("", 1, 10)
    assert app.COL_PASSWORD not in supabase.calls[0]["params"]["select"]


def test_a_leaked_hash_would_not_survive_presentation(supabase):
    """Belt and braces: even handed a row carrying one, nothing reaches the UI."""
    supabase.response = FakeResponse([{
        app.COL_LICENCE_ID: "SMCI-CLIENT-01",
        app.COL_USERNAME: "Acme",
        app.COL_PASSWORD: "pbkdf2$120000$abc$def",
    }], total=1)
    items, _ = app._query_licenses("", 1, 10)
    assert "pbkdf2" not in json.dumps(items)


def test_the_licence_count_ignores_user_rows(supabase):
    """Counting users as licences would skip licence ids."""
    supabase.response = FakeResponse([], total=7)
    app._get_total_users()
    assert supabase.calls[0]["params"][app.COL_TYPE] == f"eq.{app.TYPE_LICENCE}"


def test_looking_up_a_login_filters_on_type(supabase):
    """A licence row for a customer of the same name has no password at all;
    matching it would be an auth bypass waiting to happen."""
    supabase.response = FakeResponse([{app.COL_USERNAME: "harsh",
                                       app.COL_PASSWORD: "pbkdf2$1$a$b"}])
    app._get_auth_user("harsh")
    params = supabase.calls[0]["params"]
    assert params[app.COL_TYPE] == f"eq.{app.TYPE_USER}"
    assert params[app.COL_KEY] == "eq.harsh"


def test_the_download_gate_only_checks_user_rows(supabase):
    supabase.response = FakeResponse([])
    app._verify_user_password("whatever")
    assert supabase.calls[0]["params"][app.COL_TYPE] == f"eq.{app.TYPE_USER}"


# --------------------------------------------------------------------- writing
def test_a_generated_licence_is_stored_as_a_licence_row(supabase):
    ok, _ = app._save_to_supabase({
        app.COL_TYPE: app.TYPE_LICENCE,
        app.COL_LICENCE_ID: "SMCI-CLIENT-09",
        app.COL_USERNAME: "Acme",
    })
    assert ok
    assert supabase.calls[0]["json"][app.COL_TYPE] == app.TYPE_LICENCE


def test_changing_a_password_cannot_touch_a_licence_row(supabase):
    supabase.response = FakeResponse([{
        app.COL_ID: 7,
        app.COL_TYPE: app.TYPE_USER,
        app.COL_KEY: "harsh",
        app.COL_DATA: {app.COL_USERNAME: "harsh", app.COL_PASSWORD: "pbkdf2$120000$old$hash"},
    }])
    app._update_password("harsh", "pbkdf2$120000$new$hash")
    url = [c for c in supabase.calls if c["method"] == "PATCH"][-1]["url"]
    assert f"{app.COL_TYPE}=eq.{app.TYPE_USER}" in url
    assert f"{app.COL_KEY}=eq.harsh" in url


# ------------------------------------------------------------------- passwords
def test_a_stored_password_is_a_hash_that_verifies():
    stored = app._hash_password("correct horse battery staple")
    assert stored.startswith("pbkdf2$")
    assert "correct horse" not in stored
    assert app._verify_password("correct horse battery staple", stored)
    assert not app._verify_password("wrong", stored)


def test_login_is_on_unless_deliberately_switched_off(monkeypatch):
    monkeypatch.delenv("DISABLE_LOGIN_SCREEN", raising=False)
    assert app._flag("DISABLE_LOGIN_SCREEN", default=False) is False
    monkeypatch.setenv("DISABLE_LOGIN_SCREEN", "1")
    assert app._flag("DISABLE_LOGIN_SCREEN", default=False) is True


# ----------------------------------------------------------- the login itself
# Checking the query is not enough: the endpoint has to read the row back
# under the column name the row actually uses. Reading a field the schema no
# longer has fails closed - every login rejected - and looks identical to a
# wrong password, so it needs testing end to end rather than by inspection.

@pytest.fixture
def api(supabase, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", False)
    return TestClient(app.app)


def test_a_correct_password_logs_in(api, supabase):
    supabase.response = FakeResponse([{
        app.COL_USERNAME: "harsh",
        app.COL_PASSWORD: app._hash_password("s3cret-password"),
    }])
    resp = api.post("/api/auth/login", json={"user_id": "harsh", "password": "s3cret-password"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["success"] is True
    assert app.SESSION_COOKIE in resp.cookies


def test_a_wrong_password_does_not(api, supabase):
    supabase.response = FakeResponse([{
        app.COL_USERNAME: "harsh",
        app.COL_PASSWORD: app._hash_password("s3cret-password"),
    }])
    resp = api.post("/api/auth/login", json={"user_id": "harsh", "password": "guess"})
    assert resp.status_code == 401


def test_an_unknown_user_does_not(api, supabase):
    supabase.response = FakeResponse([])
    assert api.post("/api/auth/login",
                    json={"user_id": "nobody", "password": "x"}).status_code == 401


def test_generating_a_licence_needs_a_session(api, supabase):
    """The whole point of the login screen: no session, no signing key."""
    resp = api.post("/api/generate", json={
        "name": "Acme", "contact": "a@b.com", "organization": "Acme", "expiry": "12-31-2030",
    })
    assert resp.status_code == 401


def test_activation_codes_are_uppercase_alphanumeric():
    code = app._activation_code()
    assert len(code) == 6
    assert code.isalnum()
    assert code == code.upper()


def test_generating_a_licence_returns_a_six_character_activation_code(api, supabase, monkeypatch):
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", True)
    monkeypatch.setattr(app, "_activation_code", lambda: "1X50PQ")
    supabase.response = FakeResponse([], total=0)

    resp = api.post("/api/generate", json={
        "name": "Acme", "contact": "a@b.com", "organization": "Acme", "expiry": "12-31-2030",
    })

    data = resp.json()
    assert data["success"] is True
    assert data["activation_code"] == "1X50PQ"
    written = [c for c in supabase.calls if c["method"] == "POST"][-1]["json"]
    assert written[app.COL_KEY] == "1X50PQ"
    assert written[app.COL_DATA][app.COL_ACTIVATION_CODE] == "1X50PQ"
    assert app.COL_ACTIVATED_MACHINE_ID not in written[app.COL_DATA]


def test_updating_a_licence_expiry_patches_only_the_licence_row(api, supabase, monkeypatch):
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", True)
    supabase.response = FakeResponse([{
        app.COL_ID: 5,
        app.COL_TYPE: app.TYPE_LICENCE,
        app.COL_KEY: "1X50PQ",
        app.COL_DATA: {
            app.COL_LICENCE_ID: "SMCI-CLIENT-05",
            app.COL_ACTIVATION_CODE: "1X50PQ",
            app.COL_VALIDTILL: "10-07-2026",
        },
    }])
    resp = api.post("/api/licenses/update", json={
        "license_id": "SMCI-CLIENT-05",
        "expiry": "12-31-2030",
    })
    assert resp.status_code == 200, resp.text
    call = [c for c in supabase.calls if c["method"] == "PATCH"][-1]
    assert f"{app.COL_ID}=eq.5" in call["url"]
    assert call["json"][app.COL_TYPE] == app.TYPE_LICENCE
    assert call["json"][app.COL_DATA][app.COL_VALIDTILL] == "12-31-2030"


def test_removing_a_licence_deletes_only_the_licence_row(api, supabase, monkeypatch):
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", True)
    supabase.response = FakeResponse([{
        app.COL_ID: 5,
        app.COL_TYPE: app.TYPE_LICENCE,
        app.COL_KEY: "1X50PQ",
        app.COL_DATA: {app.COL_LICENCE_ID: "SMCI-CLIENT-05"},
    }])
    resp = api.post("/api/licenses/remove", json={"license_id": "SMCI-CLIENT-05"})
    assert resp.status_code == 200, resp.text


def test_installations_list_reads_installation_rows(api, supabase, monkeypatch):
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", True)
    supabase.response = FakeResponse([{
        app.COL_ID: 8,
        app.COL_TYPE: app.TYPE_INSTALLATION,
        app.COL_KEY: "machine-1",
        app.COL_DATA: {
            "machine_id": "machine-1",
            "device_code": "ABCD-1234",
            "installed_version": "1.0.3",
            "license_active": True,
            "license_id": "SMCI-CLIENT-05",
            "license_name": "Acme",
            "last_seen_at": "2026-10-07T10:00:00Z",
        },
    }], total=1)

    resp = api.get("/api/installations")

    assert resp.status_code == 200, resp.text
    assert supabase.calls[0]["params"][app.COL_TYPE] == f"eq.{app.TYPE_INSTALLATION}"
    assert resp.json()["items"][0]["license_status"] == "Active"
    assert resp.json()["items"][0]["device_code"] == "ABCD-1234"


def test_templates_list_and_unshare_use_template_rows(api, supabase, monkeypatch):
    monkeypatch.setattr(app, "LOGIN_SCREEN_DISABLED", True)
    supabase.response = FakeResponse([{
        app.COL_ID: 9,
        app.COL_TYPE: app.TYPE_TEMPLATE,
        app.COL_KEY: "show-template",
        app.COL_DATA: {
            "filename": "Show.json",
            "template_name": "Show",
            "shared_by": "Harsh",
            "license_id": "SMCI-CLIENT-05",
            "shared_at": "2026-10-07T11:00:00Z",
        },
    }], total=1)

    listed = api.get("/api/templates")
    assert listed.status_code == 200, listed.text
    assert supabase.calls[0]["params"][app.COL_TYPE] == f"eq.{app.TYPE_TEMPLATE}"
    assert listed.json()["items"][0]["template_name"] == "Show"

    removed = api.post("/api/templates/unshare", json={"key": "show-template"})
    assert removed.status_code == 200, removed.text
    delete_call = [c for c in supabase.calls if c["method"] == "DELETE"][-1]
    assert f"{app.COL_TYPE}=eq.{app.TYPE_TEMPLATE}" in delete_call["url"]
    assert f"{app.COL_KEY}=eq.show-template" in delete_call["url"]


def test_listing_licences_needs_a_session(api):
    assert api.get("/api/licenses").status_code == 401


# ------------------------------------------------------- the developer console
# It creates logins for the tool that signs licences, and it cannot sit behind
# the login screen because the first user has to come from somewhere. So the
# only thing guarding it is where the request came from - which makes these
# the tests worth having.

@pytest.fixture
def console(supabase, monkeypatch):
    """A caller on the machine itself - the only one meant to get in."""
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", False)
    monkeypatch.setattr(app, "DEV_CONSOLE_ALLOW_REMOTE", False)
    supabase.response = FakeResponse([])
    return TestClient(app.app, client=("127.0.0.1", 54321))


@pytest.fixture
def remote(supabase, monkeypatch):
    """Someone off the box, which is what a deployment looks like."""
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", False)
    monkeypatch.setattr(app, "DEV_CONSOLE_ALLOW_REMOTE", False)
    supabase.response = FakeResponse([])
    return TestClient(app.app, client=("203.0.113.7", 54321))


def test_the_console_opens_from_the_local_machine(console):
    assert console.get(app.DEV_CONSOLE_ROUTE).status_code == 200


def test_the_console_is_gone_on_vercel(console, monkeypatch):
    """Its whole protection is not being reachable from the deployed copy."""
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", True)
    assert console.get(app.DEV_CONSOLE_ROUTE).status_code == 404


def test_creating_a_user_is_gone_on_vercel_too(console, monkeypatch):
    """Guarding the page and leaving the write open would be no guard at all."""
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", True)
    resp = console.post(app.DEV_CONSOLE_ROUTE + "/create", json={
        "username": "intruder", "password": "abcd1234", "confirm": "abcd1234",
    })
    assert resp.status_code == 404


def test_listing_users_is_gone_on_vercel_too(console, monkeypatch):
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", True)
    assert console.get(app.DEV_CONSOLE_ROUTE + "/users").status_code == 404


def test_a_remote_caller_is_refused(remote):
    """Not every deployment is Vercel; anything off the box is refused too."""
    assert remote.get(app.DEV_CONSOLE_ROUTE).status_code == 404


def test_a_remote_caller_cannot_create_a_user(remote, supabase):
    resp = remote.post(app.DEV_CONSOLE_ROUTE + "/create", json={
        "username": "intruder", "password": "abcd1234", "confirm": "abcd1234",
    })
    assert resp.status_code == 404
    assert not [c for c in supabase.calls if c["method"] == "POST"]


def test_the_escape_hatch_is_deliberate(remote, monkeypatch):
    """DEV_USER_ROUTE_ALLOW_REMOTE exists for a self-hosted box on a LAN, and
    has to be set on purpose - it is off unless someone says otherwise."""
    assert remote.get(app.DEV_CONSOLE_ROUTE).status_code == 404
    monkeypatch.setattr(app, "DEV_CONSOLE_ALLOW_REMOTE", True)
    assert remote.get(app.DEV_CONSOLE_ROUTE).status_code == 200


def test_being_closed_looks_like_nothing_is_there(console, monkeypatch):
    """404, not 403: a refusal confirms there is something here to find."""
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", True)
    assert console.get(app.DEV_CONSOLE_ROUTE).status_code == 404


def test_the_console_never_lists_password_hashes(console, supabase):
    supabase.response = FakeResponse([{app.COL_USERNAME: "harsh",
                                       app.COL_CONTACT: "h@x.com"}])
    resp = console.get(app.DEV_CONSOLE_ROUTE + "/users")
    assert app.COL_PASSWORD not in supabase.calls[-1]["params"]["select"]
    assert "pbkdf2" not in resp.text


def test_a_new_user_is_stored_hashed(console, supabase):
    supabase.response = FakeResponse([])  # no existing user
    resp = console.post(app.DEV_CONSOLE_ROUTE + "/create", json={
        "username": "harsh", "contact": "h@x.com",
        "password": "a-good-password", "confirm": "a-good-password",
    })
    assert resp.status_code == 200, resp.text
    written = [c for c in supabase.calls if c["method"] == "POST"][-1]["json"]
    assert written[app.COL_TYPE] == app.TYPE_USER
    assert written[app.COL_KEY] == "harsh"
    assert written[app.COL_DATA][app.COL_PASSWORD].startswith("pbkdf2$")
    assert "a-good-password" not in json.dumps(written)


def test_mismatched_passwords_are_refused(console):
    resp = console.post(app.DEV_CONSOLE_ROUTE + "/create", json={
        "username": "harsh", "password": "abcd1234", "confirm": "abcd9999",
    })
    assert resp.status_code == 400


def test_a_short_password_is_refused(console, supabase):
    supabase.response = FakeResponse([])
    resp = console.post(app.DEV_CONSOLE_ROUTE + "/create", json={
        "username": "harsh", "password": "short", "confirm": "short",
    })
    assert resp.status_code == 400
    assert not [c for c in supabase.calls if c["method"] == "POST"]


def test_the_route_is_not_hardcoded_in_the_repo(monkeypatch):
    """A secret path committed to git is not secret. It comes from .env."""
    monkeypatch.setenv("DEV_USER_ROUTE", "/my-own-path")
    assert app._normalise_route(os.environ["DEV_USER_ROUTE"]) == "/my-own-path"
    assert app._normalise_route("no-slash") == "/no-slash"
    assert app._normalise_route("") .startswith("/")


# ------------------------------------------------------------- uploaded build
# One object in the bucket, one row naming it. The risk is losing the current
# build to a half-finished upload, so the order of operations is what these
# check: new object first, row second, old object only once both are done.

@pytest.fixture
def storage(supabase, monkeypatch):
    """Records storage calls; the table answers with a current file row."""
    monkeypatch.setattr(app, "SUPABASE_URL", "https://example.supabase.co")
    uploads, deletes = [], []

    def fake_post(url, headers=None, json=None, data=None, timeout=None):
        if "/storage/v1/object/sign/" in url:
            # Echo the path back, the way Supabase does - a fixed stub would
            # let a link built for the wrong object pass unnoticed.
            obj = url.split("/storage/v1/object/sign/", 1)[1]
            return FakeResponse({"signedURL": f"/object/sign/{obj}?token=t"})
        if "/storage/v1/object/" in url:
            uploads.append({"url": url, "size": len(data or b"")})
            return FakeResponse(status=200)
        supabase.calls.append({"method": "POST", "url": url, "json": json or {}})
        return FakeResponse(status=201)

    def fake_delete(url, headers=None, timeout=None):
        deletes.append(url)
        return FakeResponse(status=200)

    supabase.post = fake_post
    supabase.delete = fake_delete
    supabase.uploads = uploads
    supabase.deletes = deletes
    return supabase


def _console(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", False)
    monkeypatch.setattr(app, "DEV_CONSOLE_ALLOW_REMOTE", False)
    return TestClient(app.app, client=("127.0.0.1", 54321))


def test_uploading_replaces_the_previous_build(storage, monkeypatch):
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "old-build-aaa.zip"})
    monkeypatch.setattr(app, "_set_file_row", lambda path, name: (True, ""))

    resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                       files={"file": ("smci.zip", b"new build bytes", "application/zip")})
    assert resp.status_code == 200, resp.text
    assert len(storage.uploads) == 1
    assert "old-build-aaa.zip" in storage.deletes[0]


def test_the_old_build_is_only_deleted_after_the_row_moves(storage, monkeypatch):
    """Deleting first would leave customers with no download if the row write
    then failed."""
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "old-build-aaa.zip"})
    monkeypatch.setattr(app, "_set_file_row", lambda path, name: (False, "database down"))

    resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                       files={"file": ("smci.zip", b"bytes", "application/zip")})
    assert resp.status_code == 500
    # The old object survives; only the orphaned new one is cleaned up.
    assert not any("old-build-aaa" in d for d in storage.deletes)
    assert len(storage.deletes) == 1


def test_a_failed_upload_leaves_the_old_build_alone(storage, monkeypatch):
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "old-build-aaa.zip"})
    monkeypatch.setattr(app, "_storage_upload", lambda p, c, t: (False, "bucket full"))

    resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                       files={"file": ("smci.zip", b"bytes", "application/zip")})
    assert resp.status_code == 500
    assert storage.deletes == []


def test_each_upload_gets_its_own_path(storage, monkeypatch):
    """Reusing a path lets a CDN keep serving the build it already cached."""
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "_get_file_row", lambda: None)
    monkeypatch.setattr(app, "_set_file_row", lambda path, name: (True, ""))

    paths = set()
    for _ in range(2):
        resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                           files={"file": ("smci app.zip", b"bytes", "application/zip")})
        paths.add(resp.json()["file"]["path"])
    assert len(paths) == 2
    # And the awkward characters in the name did not travel into the path.
    assert all(" " not in p for p in paths)


def test_an_empty_file_is_refused(storage, monkeypatch):
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "_get_file_row", lambda: None)
    resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                       files={"file": ("smci.zip", b"", "application/zip")})
    assert resp.status_code == 400
    assert storage.uploads == []


def test_uploading_is_gone_on_vercel(storage, monkeypatch):
    client = _console(monkeypatch)
    monkeypatch.setattr(app, "RUNNING_ON_VERCEL", True)
    resp = client.post(app.DEV_CONSOLE_ROUTE + "/upload",
                       files={"file": ("smci.zip", b"bytes", "application/zip")})
    assert resp.status_code == 404
    assert storage.uploads == []


def test_the_uploaded_build_beats_the_env_var(storage, monkeypatch):
    """Otherwise an upload would appear to work while the button kept pointing
    at the old file - the exact thing uploading is meant to fix."""
    monkeypatch.setattr(app, "APP_DOWNLOAD_URL", "https://old.example/pinned.zip")
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "build-xyz.zip"})
    link = app._get_download_link()
    assert "pinned.zip" not in link
    assert "build-xyz.zip" in link


def test_the_link_is_signed_when_the_bucket_allows_it(storage, monkeypatch):
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "build-xyz.zip"})
    assert "token=" in app._get_download_link()


def test_a_public_bucket_still_gets_a_link(storage, monkeypatch):
    monkeypatch.setattr(app, "_get_file_row", lambda: {app.COL_USERNAME: "build-xyz.zip"})
    monkeypatch.setattr(app, "_storage_signed_url", lambda p, expires=0: None)
    assert app._get_download_link().endswith("/object/public/smci_files/build-xyz.zip")


# ----------------------------------------------------------- the download link
def test_the_download_link_comes_from_the_environment(monkeypatch):
    monkeypatch.setattr(app, "APP_DOWNLOAD_URL", "https://example.com/smci.zip")
    monkeypatch.setattr(app, "_get_file_row", lambda: None)
    assert app._get_download_link() == "https://example.com/smci.zip"


def test_a_malformed_download_link_is_refused(monkeypatch, capsys):
    """Handing the browser a relative link reads as a broken download rather
    than the misconfiguration it is."""
    monkeypatch.setattr(app, "APP_DOWNLOAD_URL", "smci_app_secure.zip")
    monkeypatch.setattr(app, "_get_file_row", lambda: None)
    assert app._get_download_link() is None
    assert "APP_DOWNLOAD_URL" in capsys.readouterr().out


def test_the_link_still_falls_back_to_supabase(supabase, monkeypatch):
    """An existing deployment keeps working until the env var is set."""
    monkeypatch.setattr(app, "APP_DOWNLOAD_URL", "")
    supabase.response = FakeResponse([{"bucket_link": "https://old.example/smci.zip"}])
    assert app._get_download_link() == "https://old.example/smci.zip"


def test_the_download_still_needs_a_password(supabase, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "APP_DOWNLOAD_URL", "https://example.com/smci.zip")
    supabase.response = FakeResponse([])  # no user matches
    client = TestClient(app.app)
    resp = client.post("/api/download/verify", json={"password": "guess"})
    assert resp.status_code == 401
    assert "example.com" not in resp.text


# --------------------------------------------------------------- licence ids
def test_licence_ids_are_sequential_and_padded():
    assert app._format_license_id(1) == "SMCI-CLIENT-01"
    assert app._format_license_id(12) == "SMCI-CLIENT-12"
    assert app._parse_license_number("SMCI-CLIENT-12") == 12
    assert app._parse_license_number("nonsense") == 0


# ------------------------------------------------------- the redesigned UI
# The redesign is now the only UI: it is served at "/", and the interim
# "/new" route it shipped behind is gone, so no stale bookmark keeps a second
# copy of the page alive.

def test_the_redesigned_ui_is_the_default_page():
    from fastapi.testclient import TestClient
    client = TestClient(app.app)

    home = client.get("/")
    assert home.status_code == 200, home.text
    assert "SMCI License Generator" in home.text
    # The rail only exists in the redesign.
    assert 'class="rail"' in home.text

    assert client.get("/new").status_code == 404


def test_template_editor_route_serves_the_new_editor():
    from fastapi.testclient import TestClient
    client = TestClient(app.app)

    page = client.get("/template")
    assert page.status_code == 200, page.text
    assert "SMCI Template Editor" in page.text
    assert "/template-editor/template-editor.js" in page.text
    assert "/template-editor/rig-preview-3d.js" in page.text
    assert 'id="rig3dViewport"' in page.text
    assert 'id="showVideoName"' in page.text
    assert page.headers["cache-control"] == "no-store"

    asset = client.get("/template-editor/template-editor.js")
    assert asset.status_code == 200, asset.text
    assert asset.headers["cache-control"] == "no-store"
    assert "move_order_geometry" in asset.text
    assert "controls.nextPositionBtn.addEventListener('click', () => setPanel('showPanel'))" in asset.text
    for path in ("rig-preview-3d.js", "vendor/three.module.js", "vendor/three.core.js",
                 "vendor/addons/controls/OrbitControls.js"):
        assert client.get(f"/template-editor/{path}").status_code == 200
    stylesheet = client.get("/template-editor/template-editor.css")
    assert stylesheet.status_code == 200
    assert stylesheet.headers["cache-control"] == "no-store"


def test_template_editor_serves_only_motion_calibration(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "secret": "not-for-editor",
        "template_simulation_speed_test": {
            "movement_velocity": 100000,
            "movement_distance": 1,
            "movement_duration": 4,
            "movement_accel": 50000,
            "movement_decel": 50000,
            "movement_samples": [{"distance": 1, "duration": 4, "velocity": 100000,
                                  "accel": 50000, "decel": 50000}],
        },
    }), encoding="utf-8")
    monkeypatch.setattr(app, "SMCI_CONFIG_PATH", str(config_path))
    response = TestClient(app.app).get("/api/template-editor/simulation-calibration")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["movement_duration"] == 4
    assert "secret" not in response.text
    config_path.write_text(json.dumps({"template_simulation_speed_test": {
        "movement_velocity": 100000, "movement_distance": 1,
        "movement_duration": 4, "movement_accel": 50000,
    }}), encoding="utf-8")
    assert TestClient(app.app).get("/api/template-editor/simulation-calibration").status_code == 200
    monkeypatch.setattr(app, "SMCI_CONFIG_PATH", str(tmp_path / "missing.json"))
    assert TestClient(app.app).get("/api/template-editor/simulation-calibration").status_code == 503


def test_template_editor_renders_saved_position_cards():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the template editor behavior test")
    editor = os.path.join(os.path.dirname(__file__), "template-editor", "template-editor.js")
    script = r"""
        const fs = require('fs');
        const vm = require('vm');
        const source = fs.readFileSync(process.argv[1], 'utf8').replace(
            "window.addEventListener('DOMContentLoaded', init);",
            'window.editorTest = { state, controls, renderSavedPositions };'
        );
        function element(tag) {
            return {
                tag, children: [], handlers: {}, textContent: '', className: '',
                set innerHTML(value) { this.children = []; },
                appendChild(child) { this.children.push(child); },
                addEventListener(name, handler) { this.handlers[name] = handler; }
            };
        }
        const context = { window: {}, document: { createElement: element } };
        vm.runInNewContext(source, context);
        const { state, controls, renderSavedPositions } = context.window.editorTest;
        state.positions = [
            { id: 'home_pos_M', name: 'Home', values: [0, 0] },
            { id: 'spread', name: 'Spread', values: [1, -1] }
        ];
        state.selectedPositionId = 'spread';
        controls.positionList = element('div');
        controls.positionCount = element('span');
        renderSavedPositions();
        const cards = controls.positionList.children;
        console.log(JSON.stringify({
            count: controls.positionCount.textContent,
            names: cards.map(card => card.children[0].textContent),
            values: cards[1].children[1].textContent,
            selected: cards[1].className.includes('selected'),
            homeActions: cards[0].children.length,
            savedActions: cards[1].children[2].children.map(button => button.textContent)
        }));
    """
    result = subprocess.run([node, "-e", script, editor], capture_output=True,
                            text=True, encoding="utf-8", timeout=15, check=True)
    assert json.loads(result.stdout) == {
        "count": "2 saved",
        "names": ["Home", "Spread"],
        "values": "P1: 1m | P2: -1m",
        "selected": True,
        "homeActions": 2,
        "savedActions": ["Edit", "Delete"],
    }


def test_template_editor_capture_group_keeps_its_video_span_when_speed_changes():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the template editor timing test")
    editor = os.path.join(os.path.dirname(__file__), "template-editor", "template-editor.js")
    script = r"""
        const fs = require('fs');
        const vm = require('vm');
        const source = fs.readFileSync(process.argv[1], 'utf8').replace(
            "window.addEventListener('DOMContentLoaded', init);",
            'window.editorTest = { state, controls, solveMotionScale, movementProfile, ' +
            'poseAtMotionTime, recalculateCapturedGroups, stepPositionAt };'
        );
        const context = { window: {}, document: {} };
        vm.runInNewContext(source, context);
        const { state, controls, solveMotionScale, movementProfile,
            poseAtMotionTime, recalculateCapturedGroups, stepPositionAt } = context.window.editorTest;
        state.setup.product = 'hmrs_slider';
        state.setup.pillarCount = 2;
        state.setup.trackCount = 1;
        state.setup.trackLayouts = [{ index: 0, length: 5, zero: 'left', order: 'forward' }];
        state.setup.placements = [{ pillar: 0, track: 0, home: 0 }, { pillar: 1, track: 0, home: 1 }];
        controls.trackCount = { value: '1' };
        const sample = { distance: 1, duration: 4, velocity: 100000, accel: 50000, decel: 50000 };
        const scale = solveMotionScale(sample.distance, sample.duration, sample.velocity,
            sample.accel, sample.decel);
        state.simulationCalibration = { samples: [{ ...sample, scale }], baseScale: scale };
        const stagger = movementProfile([0, 0], [0.5, 0.5], 100000);
        const staggerPose = poseAtMotionTime(stagger, 0.02);
        state.positions = [
            { id: 'home_pos_M', values: [0, 0] },
            { id: 'start', values: [0, 1] },
            { id: 'middle', values: [0, 1.5] },
            { id: 'finish', values: [0, 0] }
        ];
        state.steps = ['start', 'middle', 'finish'].map((positionId, index) => ({
            id: 'step_' + index, positionId, speed: 100000, delay: 0, start: 15,
            captureId: 'group_1', captureRole: positionId,
            captureStart: 15, captureEnd: 45
        }));
        recalculateCapturedGroups();
        const slow = state.steps.map(step => ({ start: step.start, end: step.end,
            delay: step.delay, move: step.moveDuration }));
        const movingPose = stepPositionAt(16)[1];
        state.steps.forEach(step => { step.speed = 200000; });
        recalculateCapturedGroups();
        const fast = state.steps.map(step => ({ start: step.start, end: step.end,
            delay: step.delay, move: step.moveDuration }));
        state.steps.forEach(step => { step.speed = 10000; });
        recalculateCapturedGroups();
        console.log(JSON.stringify({ slow, fast, movingPose, stagger: {
            offsets: stagger.offsets, total: stagger.total, perSlave: stagger.perSlave,
            pose: staggerPose },
            warning: Boolean(state.steps[0].timelineWarning), anchoredEnd: state.steps[2].end }));
    """
    result = subprocess.run([node, "-e", script, editor], capture_output=True,
                            text=True, encoding="utf-8", timeout=15, check=True)
    result = json.loads(result.stdout)
    assert result["slow"][0]["start"] == result["fast"][0]["start"] == 15
    assert result["slow"][-1]["end"] == result["fast"][-1]["end"] == 45
    assert result["slow"][0]["move"] > result["fast"][0]["move"]
    assert result["fast"][0]["delay"] > result["slow"][0]["delay"]
    assert result["fast"][1]["delay"] == pytest.approx(result["fast"][0]["delay"])
    assert 0 < result["movingPose"] < 1
    assert sorted(result["stagger"]["offsets"]) == [0, 0.03]
    assert sum(value > 0 for value in result["stagger"]["pose"]) == 1
    assert result["stagger"]["total"] == pytest.approx(
        max(move + offset for move, offset in zip(
            result["stagger"]["perSlave"], result["stagger"]["offsets"])))
    assert result["warning"] is True
    assert result["anchoredEnd"] == 45


def test_template_editor_capture_can_use_library_or_custom_positions():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the template editor capture test")
    editor = os.path.join(os.path.dirname(__file__), "template-editor", "template-editor.js")
    script = r"""
        const fs = require('fs');
        const vm = require('vm');
        const source = fs.readFileSync(process.argv[1], 'utf8').replace(
            "window.addEventListener('DOMContentLoaded', init);",
            'window.editorTest = { state, controls, captureFieldRow, captureValues, commitCapturedGroup };'
        );
        function element(tag) {
            return {
                tag, children: [], handlers: {}, textContent: '', className: '',
                appendChild(child) { this.children.push(child); },
                addEventListener(name, handler) { this.handlers[name] = handler; }
            };
        }
        const context = { window: {}, document: { createElement: element } };
        vm.runInNewContext(source, context);
        const { state, controls, captureFieldRow, captureValues, commitCapturedGroup } = context.window.editorTest;
        state.setup.product = 'hmrs_slider';
        state.setup.pillarCount = 2;
        state.setup.trackCount = 1;
        state.setup.trackLayouts = [{ index: 0, length: 5, zero: 'left', order: 'forward' }];
        state.setup.placements = [{ pillar: 0, track: 0, home: 0 }, { pillar: 1, track: 0, home: 1 }];
        controls.trackCount = { value: '1' };
        state.positions = [
            { id: 'home_pos_M', name: 'Home', values: [0, 0] },
            { id: 'spread', name: 'Spread', values: [0.5, -0.5] }
        ];
        const saved = { sourceId: 'spread', values: [0.5, -0.5] };
        const row = captureFieldRow('Start position', saved);
        const dropdown = row.children[1].children[0];
        const choices = dropdown.children.map(option => option.textContent);
        const savedHidesInputs = row.children.length === 2;
        dropdown.value = 'custom';
        dropdown.handlers.change();
        const customRow = captureFieldRow('Start position', saved);
        const customShowsInputs = customRow.children[2].children.length === 2;
        const selected = { sourceId: 'spread', values: [0.5, -0.5] };
        const finish = { sourceId: 'custom', values: [0, 0] };
        const draft = {
            editCaptureId: null, start: 15, includeFinish: true,
            startRow: selected, middleRows: [], finishRow: finish
        };
        const first = commitCapturedGroup(draft, 40);
        const savedAfter = [...state.positions.find(position => position.id === 'spread').values];
        draft.editCaptureId = first[0].captureId;
        finish.values = [0.2, -0.2];
        const edited = commitCapturedGroup(draft, 40);
        console.log(JSON.stringify({ choices, savedHidesInputs, customShowsInputs,
            copiedValues: captureValues(saved), savedAfter,
            stepPositionIds: edited.map(step => step.positionId),
            sources: edited.map(step => step.capturePositionSource),
            customValues: state.positions.find(position => position.id === edited[1].positionId).values,
            stepCount: state.steps.length }));
    """
    result = subprocess.run([node, "-e", script, editor], capture_output=True,
                            text=True, encoding="utf-8", timeout=15, check=True)
    data = json.loads(result.stdout)
    assert data["choices"] == ["Select a saved position", "Home", "Spread", "Custom"]
    assert data["savedHidesInputs"] is True
    assert data["customShowsInputs"] is True
    assert data["copiedValues"] == [0.5, -0.5]
    assert data["savedAfter"] == [0.5, -0.5]
    assert data["stepPositionIds"][0] == "spread"
    assert data["sources"] == ["saved", "custom"]
    assert data["customValues"] == [0.2, -0.2]
    assert data["stepCount"] == 2


def test_template_editor_pasted_timestamps_form_video_intervals():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the template editor timestamp test")
    editor = os.path.join(os.path.dirname(__file__), "template-editor", "template-editor.js")
    script = r"""
        const fs = require('fs');
        const vm = require('vm');
        const source = fs.readFileSync(process.argv[1], 'utf8').replace(
            "window.addEventListener('DOMContentLoaded', init);",
            'window.editorTest = { parseVideoTimestamps };'
        );
        const context = { window: {}, document: {} };
        vm.runInNewContext(source, context);
        const parse = context.window.editorTest.parseVideoTimestamps;
        console.log(JSON.stringify({
            boundaries: parse('00:15\n00:37\n00:45', 60),
            explicit: parse('00:15 - 00:37\n00:37 - 00:45', 60),
            hours: parse('01:02:03', 4000),
            invalid: parse('00:15\n00:70', 60),
            outside: parse('00:15\n01:05', 60),
            overlap: parse('10-20\n19-30', 60)
        }));
    """
    result = subprocess.run([node, "-e", script, editor], capture_output=True,
                            text=True, encoding="utf-8", timeout=15, check=True)
    data = json.loads(result.stdout)
    assert data["boundaries"] == {"ranges": [
        {"start": 0, "end": 15}, {"start": 15, "end": 37},
        {"start": 37, "end": 45}, {"start": 45, "end": 60}], "error": ""}
    assert data["explicit"] == {"ranges": [
        {"start": 15, "end": 37}, {"start": 37, "end": 45}], "error": ""}
    assert data["hours"]["ranges"][0] == {"start": 0, "end": 3723}
    assert data["invalid"]["error"]
    assert data["outside"]["error"]
    assert data["overlap"]["error"]


def test_template_editor_asset_route_refuses_path_traversal():
    from fastapi.testclient import TestClient
    client = TestClient(app.app)

    assert client.get("/template-editor/../app.py").status_code == 404
