import os
import json
import base64
import secrets
import re
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Request, UploadFile, File
from fastapi.responses import HTMLResponse, FileResponse, Response, JSONResponse

from dotenv import load_dotenv, dotenv_values
import requests

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import bcrypt
except Exception:
    bcrypt = None

MAGIC = b"SMCI1"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")


def _load_env() -> None:
    # Load explicitly from local .env (handles BOM via utf-8-sig)
    if os.path.exists(ENV_PATH):
        try:
            values = dotenv_values(ENV_PATH, encoding="utf-8-sig")
            for k, v in values.items():
                if v is None:
                    continue
                os.environ[k] = v.strip().strip('"').strip("'")
        except Exception:
            pass
    load_dotenv(ENV_PATH, override=True)


_load_env()

SUPABASE_URL = (os.getenv("SUPABASE_URL", "") or "").strip()
SUPABASE_SERVICE_ROLE_KEY = (os.getenv("SUPABASE_SERVICE_ROLE_KEY", "") or "").strip()
LICENSE_PRIVATE_KEY_B64 = (os.getenv("LICENSE_PRIVATE_KEY_B64", "") or "").strip()
LICENSE_ENC_KEY_B64 = (os.getenv("LICENSE_ENC_KEY_B64", "") or "").strip()

# Fallback for the app download, used only when nothing has been uploaded.
# The uploaded build wins: an env var needs a redeploy to change, which is
# exactly the thing uploading from the console is meant to avoid.
APP_DOWNLOAD_URL = (os.getenv("APP_DOWNLOAD_URL", "") or "").strip()

# Storage bucket holding the build that customers download.
STORAGE_BUCKET = (os.getenv("SUPABASE_BUCKET", "") or "smci_files").strip()
# How long a download link stays good for. Long enough to finish downloading a
# few hundred megabytes on a slow line, short enough that a link passed on
# afterwards is no use.
DOWNLOAD_LINK_TTL_SEC = 60 * 60

# One JSON table holds licences, login users, uploaded files, versions, and
# installation records. `type` says what the row is, `key` is the fast lookup
# value, and `data` keeps the flexible payload.
TABLE = (os.getenv("SUPABASE_TABLE", "") or "smci_data").strip()
TYPE_LICENCE = "licence"
TYPE_USER = "user"
TYPE_INSTALLATION = "installation"
TYPE_TEMPLATE = "template"
# One row, ever: the build currently on offer. Its data JSON holds the
# object's path inside the bucket.
TYPE_FILE = "file"
CURRENT_FILE_KEY = "windows:stable"

# Columns, in one place: a row's shape is half the contract with Supabase, and
# a typo here is a silent empty result rather than an error.
COL_ID = "id"
COL_TYPE = "type"
COL_KEY = "key"
COL_DATA = "data"
COL_USERNAME = "username"
COL_CONTACT = "contact"
COL_ORGANIZATION = "organization"
COL_VALIDTILL = "validtill"
COL_LICENCE_ID = "licence_id"
COL_PASSWORD = "password_hash"
COL_ACTIVATION_CODE = "activation_code"
COL_ACTIVATED_MACHINE_ID = "activated_machine_id"
COL_ACTIVATED_DEVICE_CODE = "activated_device_code"
COL_ACTIVATED_AT = "activated_at"
COL_LAST_CHECK_AT = "last_check_at"
COL_ISSUED_AT = "issued_at"
COL_UPDATED_AT = "updated_at"

# Everything safe to request from Supabase. Password hashes live inside the
# data JSON of user rows, so every caller must still filter by type.
ROW_COLUMNS = ",".join([COL_ID, COL_TYPE, COL_KEY, COL_DATA, "created_at", "updated_at"])
LICENCE_COLUMNS = ROW_COLUMNS

SESSION_COOKIE = "smci_session"
SESSION_TTL_SEC = 12 * 60 * 60
SESSIONS: dict[str, dict] = {}


def _flag(name: str, default: bool) -> bool:
    raw = (os.getenv(name, "") or "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


# Both default to off now - the tool signs licences, so it should ask who you
# are unless someone has deliberately said otherwise.
LOGIN_SCREEN_DISABLED = _flag("DISABLE_LOGIN_SCREEN", default=False)
SUPABASE_FEATURES_DISABLED = _flag("DISABLE_SUPABASE_FEATURES", default=False)
TEMP_AUTH_USER_ID = "login-disabled"


# ---------------------------------------------------------------------------
# Developer console
#
# Creating users cannot sit behind the login - the first user has to come from
# somewhere. So it is gated on where the request came from instead: only from
# the machine running the server, and never from the deployed copy.
#
# The path is obscure and configurable, but that is a nicety, not the lock. A
# secret URL in a git repo is not secret, it leaks through history, logs and
# referrers, and it would be the only thing between the public internet and an
# endpoint that mints logins for the tool that signs licences.
# ---------------------------------------------------------------------------
def _normalise_route(raw: str) -> str:
    route = (raw or "").strip()
    if not route:
        route = "/x9k2m-user-console"
    if not route.startswith("/"):
        route = "/" + route
    return route.rstrip("/")


DEV_CONSOLE_ROUTE = _normalise_route(os.getenv("DEV_USER_ROUTE", ""))
# Vercel sets these on every deployment.
RUNNING_ON_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
# An explicit, documented way out - for a self-hosted box reached over a LAN.
# Off by default, because the honest default for "add a user" is "not exposed".
DEV_CONSOLE_ALLOW_REMOTE = _flag("DEV_USER_ROUTE_ALLOW_REMOTE", default=False)

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _dev_console_open(request: Request) -> bool:
    if DEV_CONSOLE_ALLOW_REMOTE:
        return True
    if RUNNING_ON_VERCEL:
        return False
    host = (request.client.host if request.client else "") or ""
    return host in LOOPBACK_HOSTS

app = FastAPI(title="SMCI License Generator")

INDEX_HTML = os.path.join(BASE_DIR, "index.html")
TEMPLATE_EDITOR_DIR = os.path.join(BASE_DIR, "template-editor")
TEMPLATE_EDITOR_HTML = os.path.join(TEMPLATE_EDITOR_DIR, "index.html")
SMCI_CONFIG_PATH = os.getenv(
    "SMCI_CONFIG_PATH",
    os.path.abspath(os.path.join(BASE_DIR, "..", "smci", "config", "json", "config.json")),
)
CLOUD_SHOW_DIR = os.path.join(BASE_DIR, "cloud-show")
CLOUD_SHOW_HTML = os.path.join(CLOUD_SHOW_DIR, "index.html")
CLOUD_SHOW_CALIBRATION = os.path.join(CLOUD_SHOW_DIR, "default-calibration.json")
LOCAL_COUNTER_FILE = os.path.join(BASE_DIR, "counter.txt")


def _b64(s: bytes) -> str:
    return base64.b64encode(s).decode("utf-8")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def _get_private_key() -> Ed25519PrivateKey:
    if not LICENSE_PRIVATE_KEY_B64:
        raise RuntimeError("LICENSE_PRIVATE_KEY_B64 not set")
    key_bytes = _b64d(LICENSE_PRIVATE_KEY_B64)
    return Ed25519PrivateKey.from_private_bytes(key_bytes)


def _get_enc_key() -> bytes:
    if not LICENSE_ENC_KEY_B64:
        raise RuntimeError("LICENSE_ENC_KEY_B64 not set")
    key = _b64d(LICENSE_ENC_KEY_B64)
    if len(key) not in (16, 24, 32):
        raise RuntimeError("Invalid encryption key length")
    return key


def _sign_and_encrypt(data: dict) -> bytes:
    priv = _get_private_key()
    enc_key = _get_enc_key()

    data_bytes = json.dumps(data, sort_keys=True).encode("utf-8")
    sig = priv.sign(data_bytes)
    package = {
        "data": _b64(data_bytes),
        "sig": _b64(sig)
    }
    pkg_bytes = json.dumps(package).encode("utf-8")

    aes = AESGCM(enc_key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, pkg_bytes, None)
    return MAGIC + nonce + ct


def _supabase_enabled() -> bool:
    if SUPABASE_FEATURES_DISABLED:
        return False
    return bool(SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY)


def _supabase_headers(prefer: str = "return=minimal") -> dict:
    return {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        "Content-Type": "application/json",
        "Prefer": prefer
    }


def _parse_license_number(license_id: str) -> int:
    if not license_id:
        return 0
    prefix = "SMCI-CLIENT-"
    if not license_id.startswith(prefix):
        return 0
    tail = license_id[len(prefix):].strip()
    return int(tail) if tail.isdigit() else 0


def _format_license_id(n: int) -> str:
    return f"SMCI-CLIENT-{str(n).zfill(2)}"


def _activation_code() -> str:
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(secrets.choice(alphabet) for _ in range(6))


def _utc_now_text() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _table_url() -> str:
    return f"{SUPABASE_URL.rstrip('/')}/rest/v1/{TABLE}"


def _flat_data(row: dict | None) -> dict:
    """Return a JSON-table row under the old flat field names."""
    if not row:
        return {}
    data = row.get(COL_DATA) or {}
    if not isinstance(data, dict):
        data = {}
    if not data:
        data = {
            k: v for k, v in row.items()
            if k not in {COL_ID, COL_TYPE, COL_KEY, COL_DATA, "created_at", "updated_at"}
        }
    flat = {
        COL_ID: row.get(COL_ID),
        COL_TYPE: row.get(COL_TYPE),
        COL_KEY: row.get(COL_KEY) or data.get(COL_ACTIVATION_CODE) or data.get(COL_USERNAME),
    }
    flat.update(data)
    if row.get("updated_at") and not flat.get(COL_UPDATED_AT):
        flat[COL_UPDATED_AT] = row.get("updated_at")
    return flat


def _data_payload(record: dict, row_type: str | None = None, key: str | None = None) -> dict:
    row_type = row_type or record.get(COL_TYPE) or ""
    if key is None:
        if row_type == TYPE_LICENCE:
            key = record.get(COL_ACTIVATION_CODE) or record.get(COL_KEY)
        elif row_type == TYPE_USER:
            key = record.get(COL_USERNAME) or record.get(COL_KEY)
        elif row_type == TYPE_FILE:
            key = record.get(COL_KEY) or "current"
        else:
            key = record.get(COL_KEY) or ""
    data = {
        k: v for k, v in record.items()
        if k not in {COL_ID, COL_TYPE, COL_KEY, COL_DATA, "created_at", "updated_at"}
    }
    return {COL_TYPE: row_type, COL_KEY: key, COL_DATA: data}


def _get_total_users() -> int:
    """How many licences exist. Counting user rows too would burn licence ids."""
    if not _supabase_enabled():
        return 0
    params = {"select": COL_KEY, COL_TYPE: f"eq.{TYPE_LICENCE}", "limit": "1"}
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return 0
        content_range = res.headers.get("content-range") or res.headers.get("Content-Range")
        if content_range and "/" in content_range:
            total = content_range.split("/")[-1]
            return int(total)
    except Exception:
        return 0
    return 0


def _get_last_license_number() -> int:
    if not _supabase_enabled():
        return 0
    # Ordered by id rather than created_at: the schema does not promise a
    # timestamp column, and the id is monotonic anyway.
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_LICENCE}",
        "order": f"{COL_ID}.desc",
        "limit": "1",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return 0
        data = res.json()
        if not data:
            return 0
        return _parse_license_number(_flat_data(data[0]).get(COL_LICENCE_ID, ""))
    except Exception:
        return 0


def _next_local_counter() -> int:
    n = _read_local_counter()
    n += 1
    try:
        with open(LOCAL_COUNTER_FILE, "w", encoding="utf-8") as f:
            f.write(str(n))
    except Exception:
        pass
    return n


def _read_local_counter() -> int:
    n = 0
    try:
        if os.path.exists(LOCAL_COUNTER_FILE):
            with open(LOCAL_COUNTER_FILE, "r", encoding="utf-8") as f:
                n = int((f.read() or "0").strip())
    except Exception:
        n = 0
    return n


def _save_to_supabase(record: dict) -> tuple[bool, str]:
    if not _supabase_enabled():
        return True, ""
    try:
        payload = _data_payload(record)
        res = requests.post(_table_url(), headers=_supabase_headers(prefer="return=minimal"),
                            json=payload, timeout=10)
        if res.status_code in (200, 201, 204):
            return True, ""
        if res.status_code == 409:
            return False, "conflict"
        return False, f"Supabase error ({res.status_code}): {res.text}"
    except Exception as e:
        return False, f"Supabase error: {e}"


def _hash_password(password: str, salt: bytes | None = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    iterations = 120000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2${iterations}${_b64(salt)}${_b64(dk)}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        if stored.startswith("pbkdf2$"):
            parts = stored.split("$")
            if len(parts) != 4 or parts[0] != "pbkdf2":
                return False
            iterations = int(parts[1])
            salt = _b64d(parts[2])
            expected = _b64d(parts[3])
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
            return hmac.compare_digest(dk, expected)
        if stored.startswith("$2"):
            if bcrypt is None:
                return False
            return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
        return False
    except Exception:
        return False


def _verify_user_password(password: str) -> bool:
    """True if the password matches any user. Used by the download gate, which
    asks for a password without a username."""
    if not _supabase_enabled():
        return False
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_USER}",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return False
        for user in [_flat_data(row) for row in res.json()]:
            if _verify_password(password, user.get(COL_PASSWORD) or ""):
                return True
    except Exception:
        return False
    return False


# ---------------------------------------------------------------------------
# Storage: the build customers download
#
# The bucket holds exactly one object, and one row of the table remembers its
# path. Uploading replaces both, so a new build is live the moment it finishes
# uploading - no redeploy, which an environment variable would have needed.
# ---------------------------------------------------------------------------
def _storage_headers(extra: dict | None = None) -> dict:
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
    }
    if extra:
        headers.update(extra)
    return headers


def _storage_object_url(path: str) -> str:
    return f"{SUPABASE_URL.rstrip('/')}/storage/v1/object/{STORAGE_BUCKET}/{path.lstrip('/')}"


def _storage_upload(path: str, content: bytes, content_type: str) -> tuple[bool, str]:
    if not _supabase_enabled():
        return False, "Supabase is not configured"
    try:
        res = requests.post(
            _storage_object_url(path),
            headers=_storage_headers({
                "Content-Type": content_type or "application/octet-stream",
                # Re-uploading the same filename should replace it, not 409.
                "x-upsert": "true",
            }),
            data=content,
            timeout=300,
        )
        if res.status_code in (200, 201):
            return True, ""
        return False, f"Upload failed ({res.status_code}): {res.text[:300]}"
    except Exception as e:
        return False, f"Upload failed: {e}"


def _storage_delete(path: str) -> bool:
    if not path or not _supabase_enabled():
        return False
    try:
        res = requests.delete(_storage_object_url(path), headers=_storage_headers(), timeout=30)
        return res.status_code in (200, 204)
    except Exception:
        return False


def _storage_signed_url(path: str, expires: int = DOWNLOAD_LINK_TTL_SEC) -> str | None:
    """A time-limited link. Only works if the bucket is private, which is the
    point of asking for a password first."""
    if not _supabase_enabled():
        return None
    url = f"{SUPABASE_URL.rstrip('/')}/storage/v1/object/sign/{STORAGE_BUCKET}/{path.lstrip('/')}"
    try:
        res = requests.post(url, headers=_storage_headers({"Content-Type": "application/json"}),
                            json={"expiresIn": expires}, timeout=15)
        if not res.ok:
            return None
        signed = (res.json() or {}).get("signedURL") or ""
        if not signed:
            return None
        return f"{SUPABASE_URL.rstrip('/')}/storage/v1{signed}" if signed.startswith("/") \
            else f"{SUPABASE_URL.rstrip('/')}/storage/v1/{signed}"
    except Exception:
        return None


def _storage_public_url(path: str) -> str:
    return (f"{SUPABASE_URL.rstrip('/')}/storage/v1/object/public/"
            f"{STORAGE_BUCKET}/{path.lstrip('/')}")


def _download_url_for(path: str) -> str:
    """Signed if the bucket allows it, public otherwise. A public bucket makes
    the password gate decorative, so the signed form is tried first."""
    return _storage_signed_url(path) or _storage_public_url(path)


def _get_file_row() -> dict | None:
    """The single row naming the current build."""
    if not _supabase_enabled():
        return None
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_FILE}",
        COL_KEY: f"eq.{CURRENT_FILE_KEY}",
        "order": f"{COL_ID}.desc",
        "limit": "1",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return None
        rows = res.json()
        if rows:
            return _flat_data(rows[0])
        # Older deployments used key=current before the updater flow existed.
        params[COL_KEY] = "eq.current"
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return None
        rows = res.json()
        return _flat_data(rows[0]) if rows else None
    except Exception:
        return None


def _set_file_row(path: str, original_name: str) -> tuple[bool, str]:
    """Point the one file row at a new object, creating it the first time."""
    if not _supabase_enabled():
        return False, "Supabase is not configured"
    existing = _get_file_row()
    payload = _data_payload({
        COL_USERNAME: path,
        COL_CONTACT: original_name,
        COL_UPDATED_AT: _utc_now_text(),
    }, TYPE_FILE, CURRENT_FILE_KEY)
    try:
        if existing:
            row_key = existing.get(COL_KEY) or CURRENT_FILE_KEY
            url = f"{_table_url()}?{COL_TYPE}=eq.{TYPE_FILE}&{COL_KEY}=eq.{row_key}"
            res = requests.patch(url, headers=_supabase_headers(prefer="return=minimal"),
                                 json=payload, timeout=15)
        else:
            res = requests.post(_table_url(), headers=_supabase_headers(prefer="return=minimal"),
                                json=payload, timeout=15)
        if res.status_code in (200, 201, 204):
            return True, ""
        body = res.text or ""
        if "type_check" in body or "check constraint" in body:
            # The table was created before uploads existed, so its type check
            # still lists only licence and user. Say so rather than passing on
            # a constraint name.
            return False, (
                f"The table's type check does not allow '{TYPE_FILE}' yet. Run:\n"
                f"  alter table public.{TABLE} drop constraint {TABLE}_type_check;\n"
                f"  alter table public.{TABLE} add constraint {TABLE}_type_check\n"
                f"    check (type in ('{TYPE_LICENCE}', '{TYPE_USER}', '{TYPE_FILE}', '{TYPE_INSTALLATION}', '{TYPE_TEMPLATE}'));"
            )
        return False, f"Supabase error ({res.status_code}): {body[:300]}"
    except Exception as e:
        return False, f"Supabase error: {e}"


def _get_download_link() -> str | None:
    """Where the secure download sends someone once they prove they have a login.

    The uploaded build comes first. Letting APP_DOWNLOAD_URL win would mean an
    upload appeared to succeed while the button still pointed at the old file,
    and changing the variable needs a redeploy - the thing uploading avoids.
    """
    row = _get_file_row()
    stored_path = (row or {}).get(COL_USERNAME) or ""
    if stored_path:
        link = _download_url_for(stored_path)
        if link:
            return link

    if APP_DOWNLOAD_URL:
        if not APP_DOWNLOAD_URL.lower().startswith(("http://", "https://")):
            # Handing the browser a relative or malformed link would look like
            # a broken download rather than a misconfiguration.
            print(f"[config] APP_DOWNLOAD_URL is not a http(s) URL: {APP_DOWNLOAD_URL!r}")
            return None
        return APP_DOWNLOAD_URL

    if not _supabase_enabled():
        return None
    url = f"{SUPABASE_URL.rstrip('/')}/rest/v1/smci_files"
    params = {
        "select": "bucket_link",
        "title": "eq.smci_app",
        "limit": "1"
    }
    try:
        res = requests.get(url, headers=_supabase_headers(prefer="count=exact"), params=params, timeout=10)
        if not res.ok:
            return None
        data = res.json()
        if not data:
            return None
        return data[0].get("bucket_link")
    except Exception:
        return None


def _valid_contact(contact: str) -> bool:
    if not contact:
        return False
    email = re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", contact)
    phone = re.match(r"^[+]?\d[\d\s\-()]{6,}$", contact)
    return bool(email or phone)
def _get_auth_user(user_id: str) -> dict | None:
    """A login user by name. Filtered on type as well as username: without it,
    a licence row whose customer happened to share the name would be returned
    with no password at all."""
    if not _supabase_enabled():
        return None
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_USER}",
        COL_KEY: f"eq.{user_id}",
        "limit": "1",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return None
        data = res.json()
        if not data:
            return None
        return _flat_data(data[0])
    except Exception:
        return None


def _update_password(user_id: str, new_hash: str) -> tuple[bool, str]:
    if not _supabase_enabled():
        return False, "Supabase not configured"
    existing = _get_auth_user(user_id)
    if not existing:
        return False, "User not found"
    existing[COL_PASSWORD] = new_hash
    existing[COL_UPDATED_AT] = _utc_now_text()
    url = f"{_table_url()}?{COL_TYPE}=eq.{TYPE_USER}&{COL_KEY}=eq.{user_id}"
    try:
        res = requests.patch(url, headers=_supabase_headers(prefer="return=minimal"),
                             json=_data_payload(existing, TYPE_USER, user_id), timeout=10)
        if res.status_code in (200, 204):
            return True, ""
        return False, f"Supabase error ({res.status_code}): {res.text}"
    except Exception as e:
        return False, f"Supabase error: {e}"


def _list_users() -> list:
    """Login users, without their hashes. Nothing needs to see those."""
    if not _supabase_enabled():
        return []
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_USER}",
        "order": f"{COL_ID}.asc",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return []
        return [
            {COL_ID: row.get(COL_ID), COL_USERNAME: row.get(COL_USERNAME), COL_CONTACT: row.get(COL_CONTACT)}
            for row in (_flat_data(r) for r in res.json())
        ]
    except Exception:
        return []


def create_user(username: str, password: str, contact: str = "") -> tuple[bool, str]:
    """Add a login, or reset the password of one that exists.

    Shared by the developer console and create_user.py so the two cannot drift
    into disagreeing about what a user row looks like.
    """
    username = (username or "").strip()
    if not username:
        return False, "Username is required"
    if len(password or "") < 8:
        return False, "Password must be at least 8 characters"
    if not _supabase_enabled():
        return False, "Supabase is not configured"

    hashed = _hash_password(password)

    existing = _get_auth_user(username)
    if existing:
        ok, err = _update_password(username, hashed)
        return (True, f"Password updated for '{username}'") if ok else (False, err)

    record = {
        COL_TYPE: TYPE_USER,
        COL_USERNAME: username,
        COL_CONTACT: (contact or "").strip(),
        COL_PASSWORD: hashed,
        COL_UPDATED_AT: _utc_now_text(),
    }
    try:
        payload = _data_payload(record, TYPE_USER, username)
        res = requests.post(_table_url(), headers=_supabase_headers(prefer="return=minimal"),
                            json=payload, timeout=10)
        if res.status_code in (200, 201, 204):
            return True, f"User '{username}' created"
        return False, f"Supabase error ({res.status_code}): {res.text}"
    except Exception as e:
        return False, f"Supabase error: {e}"


def _create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {
        "user_id": user_id,
        "created": datetime.now(timezone.utc).timestamp()
    }
    return token


def _get_session(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    s = SESSIONS.get(token)
    if not s:
        return None
    if datetime.now(timezone.utc).timestamp() - s.get("created", 0) > SESSION_TTL_SEC:
        SESSIONS.pop(token, None)
        return None
    return s


def _require_auth(request: Request) -> tuple[bool, str | None]:
    if LOGIN_SCREEN_DISABLED:
        return True, TEMP_AUTH_USER_ID
    if not _supabase_enabled():
        return False, "Supabase not configured"
    session = _get_session(request)
    if not session:
        return False, "Not authenticated"
    return True, session["user_id"]


def _query_licenses(search: str, page: int, page_size: int) -> tuple[list, int]:
    if not _supabase_enabled():
        return [], 0
    page = max(page, 1)
    page_size = max(min(page_size, 50), 1)
    start = (page - 1) * page_size
    end = start + page_size - 1
    params = {
        "select": LICENCE_COLUMNS,
        COL_TYPE: f"eq.{TYPE_LICENCE}",
        "order": f"{COL_ID}.desc",
    }
    headers = _supabase_headers(prefer="count=exact")
    if not search:
        headers["Range"] = f"{start}-{end}"
    try:
        res = requests.get(_table_url(), headers=headers, params=params, timeout=10)
        if not res.ok:
            return [], 0
        data = [_flat_data(row) for row in res.json()]
        if search:
            q = search.strip().lower()
            data = [
                row for row in data
                if q in " ".join(str(row.get(k) or "") for k in (
                    COL_LICENCE_ID, COL_USERNAME, COL_ORGANIZATION, COL_CONTACT, COL_ACTIVATION_CODE
                )).lower()
            ]
            total = len(data)
            data = data[start:end + 1]
        else:
            content_range = res.headers.get("content-range") or res.headers.get("Content-Range")
            total = 0
            if content_range and "/" in content_range:
                total = int(content_range.split("/")[-1])
        # The UI predates the single table and still reads the old field names.
        return [_licence_for_ui(row) for row in data], total
    except Exception:
        return [], 0


def _query_rows(row_type: str, search: str = "", page: int = 1, page_size: int = 50,
                order: str | None = None) -> tuple[list, int]:
    if not _supabase_enabled():
        return [], 0
    page = max(page, 1)
    page_size = max(min(page_size, 100), 1)
    start = (page - 1) * page_size
    end = start + page_size - 1
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{row_type}",
        "order": order or f"{COL_ID}.desc",
    }
    headers = _supabase_headers(prefer="count=exact")
    if not search:
        headers["Range"] = f"{start}-{end}"
    try:
        res = requests.get(_table_url(), headers=headers, params=params, timeout=10)
        if not res.ok:
            return [], 0
        data = [_flat_data(row) for row in res.json()]
        if search:
            q = search.strip().lower()
            data = [row for row in data if q in json.dumps(row, sort_keys=True).lower()]
            total = len(data)
            data = data[start:end + 1]
        else:
            content_range = res.headers.get("content-range") or res.headers.get("Content-Range")
            total = 0
            if content_range and "/" in content_range:
                total = int(content_range.split("/")[-1])
        return data, total
    except Exception:
        return [], 0


def _installation_for_ui(row: dict) -> dict:
    active = bool(row.get("license_active"))
    return {
        "machine_id": row.get("machine_id") or row.get(COL_KEY),
        "device_code": row.get("device_code") or "",
        "installed_version": row.get("installed_version") or "",
        "channel": row.get("channel") or "",
        "license_status": "Active" if active else "Inactive",
        "license_active": active,
        "license_id": row.get("license_id") or "",
        "activation_code": row.get("activation_code") or "",
        "license_name": row.get("license_name") or row.get(COL_USERNAME) or "",
        "license_contact": row.get("license_contact") or row.get(COL_CONTACT) or "",
        "license_organization": row.get("license_organization") or row.get(COL_ORGANIZATION) or "",
        "license_expiry": row.get("license_expiry") or row.get(COL_VALIDTILL) or "",
        "first_seen_at": row.get("first_seen_at") or "",
        "last_seen_at": row.get("last_seen_at") or row.get(COL_UPDATED_AT) or "",
    }


def _template_for_ui(row: dict) -> dict:
    return {
        "key": row.get(COL_KEY) or "",
        "filename": row.get("filename") or "template.json",
        "template_name": row.get("template_name") or row.get("name") or "",
        "slave_count": row.get("slave_count") or 0,
        "steps": row.get("steps") or 0,
        "shared_by": row.get("shared_by") or "Unknown",
        "license_id": row.get("license_id") or "",
        "updated_at": row.get("shared_at") or row.get(COL_UPDATED_AT) or "",
        "sha256": row.get("sha256") or "",
    }


def _licence_for_ui(row: dict) -> dict:
    """Present a stored row under the names the licence file uses, so the UI
    and the .lic payload keep one vocabulary."""
    return {
        "license_id": row.get(COL_LICENCE_ID),
        "name": row.get(COL_USERNAME),
        "organization": row.get(COL_ORGANIZATION),
        "contact": row.get(COL_CONTACT),
        "expiry": row.get(COL_VALIDTILL),
        "activation_code": row.get(COL_ACTIVATION_CODE),
        "activated_machine_id": row.get(COL_ACTIVATED_MACHINE_ID),
        "activated_device_code": row.get(COL_ACTIVATED_DEVICE_CODE),
        "activated_at": row.get(COL_ACTIVATED_AT),
        "last_check_at": row.get(COL_LAST_CHECK_AT),
        "issued_at": row.get(COL_ISSUED_AT),
        "updated_at": row.get(COL_UPDATED_AT),
    }


def _get_license_by_id(license_id: str) -> dict | None:
    if not _supabase_enabled():
        return None
    params = {
        "select": ROW_COLUMNS,
        COL_TYPE: f"eq.{TYPE_LICENCE}",
        "limit": "200",
    }
    try:
        res = requests.get(_table_url(), headers=_supabase_headers(prefer="count=exact"),
                           params=params, timeout=10)
        if not res.ok:
            return None
        for row in res.json():
            flat = _flat_data(row)
            if flat.get(COL_LICENCE_ID) == license_id:
                return flat
    except Exception:
        return None
    return None


def _patch_flat_row(row_id, row_type: str, key: str, data: dict) -> tuple[bool, str]:
    url = f"{_table_url()}?{COL_ID}=eq.{row_id}"
    try:
        res = requests.patch(url, headers=_supabase_headers(prefer="return=minimal"),
                             json=_data_payload(data, row_type, key), timeout=10)
        if res.status_code in (200, 204):
            return True, ""
        if res.status_code == 409:
            return False, "conflict"
        return False, f"Supabase error ({res.status_code}): {res.text}"
    except Exception as e:
        return False, str(e)


@app.get("/")
async def index():
    if os.path.exists(INDEX_HTML):
        return FileResponse(INDEX_HTML)
    return HTMLResponse("License tool UI not found", status_code=404)


@app.get("/template")
async def template_editor():
    if os.path.exists(TEMPLATE_EDITOR_HTML):
        resp = FileResponse(TEMPLATE_EDITOR_HTML)
        resp.headers["Cache-Control"] = "no-store"
        return resp
    return HTMLResponse("Template editor UI not found", status_code=404)


@app.get("/template-editor/{asset_path:path}")
async def template_editor_asset(asset_path: str):
    root = os.path.abspath(TEMPLATE_EDITOR_DIR)
    path = os.path.abspath(os.path.join(root, asset_path or ""))
    if not path.startswith(root + os.sep) or not os.path.isfile(path):
        return Response(status_code=404)
    resp = FileResponse(path)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/template-editor/simulation-calibration")
async def template_editor_simulation_calibration():
    try:
        with open(SMCI_CONFIG_PATH, encoding="utf-8") as config_file:
            calibration = json.load(config_file).get("template_simulation_speed_test")
    except (OSError, ValueError):
        calibration = None
    try:
        has_base = isinstance(calibration, dict) and all(
            float(calibration.get(key) or 0) > 0 for key in (
                "movement_velocity", "movement_distance", "movement_duration", "movement_accel"
            )
        )
    except (TypeError, ValueError):
        has_base = False
    if not isinstance(calibration, dict) or not (has_base or calibration.get("movement_samples")):
        resp = JSONResponse({"error": "SMCI movement calibration is unavailable."}, status_code=503)
    else:
        keys = (
            "movement_velocity", "movement_distance", "movement_duration",
            "movement_accel", "movement_decel", "movement_samples",
        )
        resp = JSONResponse({key: calibration.get(key) for key in keys})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/cloud-show")
async def cloud_show():
    if os.path.exists(CLOUD_SHOW_HTML):
        resp = FileResponse(CLOUD_SHOW_HTML)
        resp.headers["Cache-Control"] = "no-store"
        return resp
    return HTMLResponse("Cloud show UI not found", status_code=404)


@app.get("/cloud-show/{asset_path:path}")
async def cloud_show_asset(asset_path: str):
    root = os.path.abspath(CLOUD_SHOW_DIR)
    path = os.path.abspath(os.path.join(root, asset_path or ""))
    # The containment check is the whole point: this is the only route here
    # that takes a path from the caller, and app.py sits one directory up.
    if not path.startswith(root + os.sep) or not os.path.isfile(path):
        return Response(status_code=404)
    resp = FileResponse(path)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _cloud_show_samples(block):
    """The usable measured rows in a calibration block, or []."""
    rows = block.get("movement_samples") if isinstance(block, dict) else None
    if not isinstance(rows, list):
        return []
    usable = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            if (float(row.get("distance") or 0) > 0
                    and float(row.get("duration") or 0) > 0
                    and float(row.get("velocity") or 0) > 0
                    and float(row.get("accel") or 0) > 0):
                usable.append(row)
        except (TypeError, ValueError):
            continue
    return usable


@app.get("/api/cloud-show/calibration")
async def cloud_show_calibration():
    """Measured rig timings, or the shipped default.

    Never 503, unlike the template-editor's own calibration route. A deployed
    licence-generator has no SMCI config.json to read - SMCI_CONFIG_PATH
    points at a local install - and a designer with no calibration cannot do
    anything at all. So a fallback ships with the app, and `verified` says
    which one the caller got so every predicted second can be labelled.
    """
    body = None
    try:
        with open(SMCI_CONFIG_PATH, encoding="utf-8") as config_file:
            block = json.load(config_file).get("template_simulation_speed_test")
        samples = _cloud_show_samples(block)
        if samples:
            body = dict(block)
            body["movement_samples"] = samples
            body["verified"] = True
            body["source"] = "smci"
            body.setdefault("rig_name", "this machine's SMCI install")
            body.setdefault("captured_at", "")
    except (OSError, ValueError, AttributeError):
        body = None

    if body is None:
        with open(CLOUD_SHOW_CALIBRATION, encoding="utf-8") as fh:
            body = json.load(fh)
        body["verified"] = False
        body["source"] = "default"

    resp = JSONResponse(body)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/logo.png")
async def get_logo():
    logo_path = os.path.join(BASE_DIR, "logo.png")
    if os.path.exists(logo_path):
        return FileResponse(logo_path)
    return Response(status_code=404)


@app.get("/smci_app_secure.zip")
async def get_zip():
    zip_path = os.path.join(BASE_DIR, "smci_app_secure.zip")
    if os.path.exists(zip_path):
        return FileResponse(zip_path, media_type="application/zip")
    return Response(status_code=404)


@app.get("/api/auth/me")
async def auth_me(request: Request):
    if LOGIN_SCREEN_DISABLED:
        return {"authenticated": True, "user_id": TEMP_AUTH_USER_ID, "login_disabled": True}
    ok, user_id = _require_auth(request)
    if not ok:
        return {"authenticated": False}
    return {"authenticated": True, "user_id": user_id}


@app.post("/api/auth/login")
async def auth_login(request: Request, body: dict):
    user_id = (body.get("user_id") or "").strip()
    password = body.get("password") or ""
    if not user_id or not password:
        return JSONResponse({"success": False, "error": "Missing user id or password"}, status_code=400)

    # The old two-table schema had a `status` column gating who could log in.
    # This one has no such field, so a user row existing is the permission -
    # to revoke access, delete the row.
    user = _get_auth_user(user_id)
    if not user:
        return JSONResponse({"success": False, "error": "Invalid credentials"}, status_code=401)
    if not _verify_password(password, user.get(COL_PASSWORD) or ""):
        return JSONResponse({"success": False, "error": "Invalid credentials"}, status_code=401)

    token = _create_session(user_id)
    resp = JSONResponse({"success": True, "user_id": user_id})
    # Secure only over https: forcing it on would silently drop the cookie for
    # anyone running this locally over http, which looks like a failed login.
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Lax",
                    secure=request.url.scheme == "https")
    return resp


@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        SESSIONS.pop(token, None)
    resp = JSONResponse({"success": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.post("/api/auth/update_password")
async def auth_update_password(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)

    current_password = body.get("current_password") or ""
    new_password = body.get("new_password") or ""
    if not current_password or not new_password:
        return JSONResponse({"success": False, "error": "Missing password"}, status_code=400)

    user = _get_auth_user(user_id)
    if not user or not _verify_password(current_password, user.get(COL_PASSWORD) or ""):
        return JSONResponse({"success": False, "error": "Current password invalid"}, status_code=401)

    new_hash = _hash_password(new_password)
    ok2, err = _update_password(user_id, new_hash)
    if not ok2:
        return JSONResponse({"success": False, "error": err}, status_code=500)
    return {"success": True}


@app.post("/api/download/verify")
async def download_verify(body: dict):
    password = body.get("password") or ""
    if not password:
        return JSONResponse({"success": False, "error": "Password is required"}, status_code=400)
    if not _verify_user_password(password):
        return JSONResponse({"success": False, "error": "Password not recognized"}, status_code=401)
    link = _get_download_link()
    if not link:
        return JSONResponse({"success": False, "error": "Download link not available"}, status_code=500)
    return {"success": True, "url": link}


@app.get("/api/licenses/next")
async def licenses_next(request: Request):
    ok, _ = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": "Not authenticated"}, status_code=401)
    if not _supabase_enabled():
        next_id = _format_license_id(_read_local_counter() + 1)
        return {"success": True, "next_id": next_id, "total": _read_local_counter()}
    total = _get_total_users()
    last = _get_last_license_number()
    next_id = _format_license_id(max(total, last) + 1)
    return {"success": True, "next_id": next_id, "total": total}


@app.get("/api/licenses")
async def licenses_list(request: Request, search: str = "", page: int = 1, page_size: int = 10):
    ok, _ = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": "Not authenticated"}, status_code=401)
    data, total = _query_licenses(search, page, page_size)
    return {"success": True, "items": data, "total": total, "page": page, "page_size": page_size}


@app.get("/api/installations")
async def installations_list(request: Request, search: str = "", page: int = 1, page_size: int = 50):
    ok, _ = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": "Not authenticated"}, status_code=401)
    rows, total = _query_rows(TYPE_INSTALLATION, search, page, page_size, order="updated_at.desc")
    return {
        "success": True,
        "items": [_installation_for_ui(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@app.get("/api/templates")
async def templates_list(request: Request, search: str = "", page: int = 1, page_size: int = 50):
    ok, _ = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": "Not authenticated"}, status_code=401)
    rows, total = _query_rows(TYPE_TEMPLATE, search, page, page_size, order="updated_at.desc")
    return {
        "success": True,
        "items": [_template_for_ui(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@app.post("/api/templates/unshare")
async def template_unshare(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)
    key = (body.get("key") or "").strip()
    if not key:
        return JSONResponse({"success": False, "error": "Missing template key"}, status_code=400)
    if not _supabase_enabled():
        return JSONResponse({"success": False, "error": "Supabase not configured"}, status_code=500)
    url = f"{_table_url()}?{COL_TYPE}=eq.{TYPE_TEMPLATE}&{COL_KEY}=eq.{key}"
    try:
        res = requests.delete(url, headers=_supabase_headers(prefer="return=minimal"), timeout=10)
        if res.status_code not in (200, 204):
            return JSONResponse({"success": False, "error": f"Supabase error ({res.status_code}): {res.text}"},
                                status_code=500)
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)
    return {"success": True, "key": key}


@app.post("/api/generate")
async def generate_license(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)

    name = (body.get("name") or "").strip()
    contact = (body.get("contact") or "").strip()
    organization = (body.get("organization") or "").strip()
    expiry = (body.get("expiry") or "").strip()  # MM-DD-YYYY
    if not name or not contact or not organization or not expiry:
        return JSONResponse({"success": False, "error": "All fields are required"}, status_code=400)

    # validate date
    exp_dt = datetime.strptime(expiry, "%m-%d-%Y").date()
    if exp_dt < datetime.now().date():
        return JSONResponse({"success": False, "error": "Expiry must be today or later"}, status_code=400)

    if not _valid_contact(contact):
        return JSONResponse({"success": False, "error": "Invalid contact (email or phone)"}, status_code=400)
    issued_at = datetime.now().strftime("%m-%d-%Y")

    if not _supabase_enabled():
        license_id = _format_license_id(_next_local_counter())
        code = _activation_code()
    else:
        license_id = ""
        base = max(_get_total_users(), _get_last_license_number())
        last_err = ""
        for i in range(1, 6):
            candidate = _format_license_id(base + i)
            code = _activation_code()
            record = {
                COL_TYPE: TYPE_LICENCE,
                COL_LICENCE_ID: candidate,
                COL_USERNAME: name,
                COL_CONTACT: contact,
                COL_ORGANIZATION: organization,
                COL_VALIDTILL: expiry,
                COL_ACTIVATION_CODE: code,
                COL_ISSUED_AT: issued_at,
                COL_UPDATED_AT: _utc_now_text(),
            }
            ok2, last_err = _save_to_supabase(record)
            if ok2:
                license_id = candidate
                break
            if last_err != "conflict":
                return JSONResponse({"success": False, "error": last_err}, status_code=500)
        if not license_id:
            return JSONResponse({"success": False, "error": "Failed to assign license id"}, status_code=500)

    return {
        "success": True,
        "license_id": license_id,
        "activation_code": code,
        "expiry": expiry,
        "issued_at": issued_at,
        "issued_by": user_id,
    }


@app.post("/api/reissue")
async def reissue_license(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)
        
    license_id = (body.get("license_id") or "").strip()
    if not license_id:
        return JSONResponse({"success": False, "error": "Missing license id"}, status_code=400)
        
    if not _supabase_enabled():
        return JSONResponse({"success": False, "error": "Supabase not configured"}, status_code=500)
        
    record = _get_license_by_id(license_id)
    if not record:
        return JSONResponse({"success": False, "error": "License not found"}, status_code=404)

    last_err = ""
    for _ in range(5):
        code = _activation_code()
        payload = {
            **record,
            COL_ACTIVATION_CODE: code,
            COL_ACTIVATED_MACHINE_ID: None,
            COL_ACTIVATED_DEVICE_CODE: None,
            COL_ACTIVATED_AT: None,
            COL_LAST_CHECK_AT: None,
            COL_UPDATED_AT: _utc_now_text(),
        }
        ok2, last_err = _patch_flat_row(record[COL_ID], TYPE_LICENCE, code, payload)
        if ok2:
            break
        if last_err != "conflict":
            return JSONResponse({"success": False, "error": last_err}, status_code=500)
    else:
        return JSONResponse({"success": False, "error": last_err or "Failed to assign activation code"},
                            status_code=500)

    return {
        "success": True,
        "license_id": license_id,
        "activation_code": code,
        "expiry": record.get(COL_VALIDTILL),
        "issued_by": user_id,
    }


@app.post("/api/licenses/update")
async def license_update(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)

    license_id = (body.get("license_id") or "").strip()
    expiry = (body.get("expiry") or "").strip()
    if not license_id or not expiry:
        return JSONResponse({"success": False, "error": "License ID and expiry are required"},
                            status_code=400)
    try:
        exp_dt = datetime.strptime(expiry, "%m-%d-%Y").date()
    except Exception:
        return JSONResponse({"success": False, "error": "Invalid expiry format"}, status_code=400)
    if exp_dt < datetime.now().date():
        return JSONResponse({"success": False, "error": "Expiry must be today or later"}, status_code=400)
    if not _supabase_enabled():
        return JSONResponse({"success": False, "error": "Supabase not configured"}, status_code=500)

    record = _get_license_by_id(license_id)
    if not record:
        return JSONResponse({"success": False, "error": "License not found"}, status_code=404)
    record[COL_VALIDTILL] = expiry
    record[COL_UPDATED_AT] = _utc_now_text()
    ok2, err = _patch_flat_row(record[COL_ID], TYPE_LICENCE,
                               record.get(COL_ACTIVATION_CODE) or record.get(COL_KEY), record)
    if not ok2:
        return JSONResponse({"success": False, "error": err}, status_code=500)
    return {"success": True, "license_id": license_id, "expiry": expiry}


@app.post("/api/licenses/remove")
async def license_remove(request: Request, body: dict):
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)

    license_id = (body.get("license_id") or "").strip()
    if not license_id:
        return JSONResponse({"success": False, "error": "Missing license id"}, status_code=400)
    if not _supabase_enabled():
        return JSONResponse({"success": False, "error": "Supabase not configured"}, status_code=500)

    record = _get_license_by_id(license_id)
    if not record:
        return JSONResponse({"success": False, "error": "License not found"}, status_code=404)
    url = f"{_table_url()}?{COL_ID}=eq.{record[COL_ID]}"
    try:
        res = requests.delete(url, headers=_supabase_headers(prefer="return=minimal"), timeout=10)
        if res.status_code not in (200, 204):
            return JSONResponse({"success": False, "error": f"Supabase error ({res.status_code}): {res.text}"},
                                status_code=500)
    except Exception as e:
        return JSONResponse({"success": False, "error": str(e)}, status_code=500)
    return {"success": True, "license_id": license_id}


@app.post("/api/generate_file")
async def generate_license_file(request: Request, body: dict):
    """Legacy .lic generator, kept as an archive path for file-license builds."""
    ok, user_id = _require_auth(request)
    if not ok:
        return JSONResponse({"success": False, "error": user_id}, status_code=401)

    name = (body.get("name") or "").strip()
    contact = (body.get("contact") or "").strip()
    organization = (body.get("organization") or "").strip()
    expiry = (body.get("expiry") or "").strip()
    license_id = (body.get("license_id") or "").strip() or _format_license_id(_read_local_counter() + 1)
    if not name or not contact or not organization or not expiry:
        return JSONResponse({"success": False, "error": "All fields are required"}, status_code=400)

    data = {
        "license_id": license_id,
        "name": name,
        "contact": contact,
        "organization": organization,
        "expiry": expiry,
        "license_key_hash": secrets.token_hex(32),
        "issued_at": datetime.now().strftime("%m-%d-%Y"),
        "issued_by": user_id,
    }
    lic_bytes = _sign_and_encrypt(data)
    headers = {
        "Content-Disposition": f"attachment; filename={license_id}.lic",
        "X-License-Id": license_id,
    }
    return Response(content=lic_bytes, media_type="application/octet-stream", headers=headers)

# ---------------------------------------------------------------------------
# Developer console routes
#
# 404 rather than 403 when closed: a refusal confirms there is something here
# to find, and this is the one page that can create a login.
# ---------------------------------------------------------------------------
DEV_CONSOLE_HTML = os.path.join(BASE_DIR, "dev_users.html")


@app.get(DEV_CONSOLE_ROUTE)
async def dev_console(request: Request):
    if not _dev_console_open(request):
        return Response(status_code=404)
    if not os.path.exists(DEV_CONSOLE_HTML):
        return HTMLResponse("Developer console UI not found", status_code=404)
    resp = FileResponse(DEV_CONSOLE_HTML)
    # Never let this page sit in a shared cache with its route in the URL.
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@app.get(DEV_CONSOLE_ROUTE + "/users")
async def dev_console_users(request: Request):
    if not _dev_console_open(request):
        return Response(status_code=404)
    return {"success": True, "items": _list_users(), "route": DEV_CONSOLE_ROUTE}


@app.get(DEV_CONSOLE_ROUTE + "/file")
async def dev_console_file(request: Request):
    if not _dev_console_open(request):
        return Response(status_code=404)
    row = _get_file_row()
    path = (row or {}).get(COL_USERNAME) or ""
    if not path:
        return {"success": True, "file": None}
    return {
        "success": True,
        "file": {
            "path": path,
            "name": (row or {}).get(COL_CONTACT) or path,
            "url": _download_url_for(path),
        },
    }


@app.post(DEV_CONSOLE_ROUTE + "/upload")
async def dev_console_upload(request: Request, file: UploadFile = File(...)):
    if not _dev_console_open(request):
        return Response(status_code=404)

    original = os.path.basename(file.filename or "").strip()
    if not original:
        return JSONResponse({"success": False, "error": "No file"}, status_code=400)

    # Keep the extension, put a random stem in front. Two builds uploaded
    # minutes apart would otherwise share a path, and a CDN that cached the
    # first would keep serving it.
    stem, ext = os.path.splitext(original)
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", stem)[:60] or "build"
    path = f"{safe}-{secrets.token_hex(6)}{ext}"

    content = await file.read()
    if not content:
        return JSONResponse({"success": False, "error": "File is empty"}, status_code=400)

    previous = (_get_file_row() or {}).get(COL_USERNAME) or ""

    # Upload before deleting: a failure here leaves the old build in place,
    # rather than leaving customers with no download at all.
    ok, err = _storage_upload(path, content, file.content_type or "application/octet-stream")
    if not ok:
        return JSONResponse({"success": False, "error": err}, status_code=500)

    ok, err = _set_file_row(path, original)
    if not ok:
        # The row still names the old object, so undo the orphan we just made.
        _storage_delete(path)
        return JSONResponse({"success": False, "error": err}, status_code=500)

    if previous and previous != path:
        _storage_delete(previous)

    return {
        "success": True,
        "message": f"Uploaded {original}",
        "file": {"path": path, "name": original, "url": _download_url_for(path)},
    }


@app.post(DEV_CONSOLE_ROUTE + "/create")
async def dev_console_create(request: Request, body: dict):
    # Gated identically to the page: protecting the HTML and leaving the write
    # open would be no protection at all.
    if not _dev_console_open(request):
        return Response(status_code=404)

    username = (body.get("username") or "").strip()
    contact = (body.get("contact") or "").strip()
    password = body.get("password") or ""
    confirm = body.get("confirm") or ""

    if password != confirm:
        return JSONResponse({"success": False, "error": "Passwords do not match"}, status_code=400)

    ok, message = create_user(username, password, contact)
    if not ok:
        return JSONResponse({"success": False, "error": message}, status_code=400)
    return {"success": True, "message": message}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9000)
