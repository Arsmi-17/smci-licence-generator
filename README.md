# SMCI License Generator

A FastAPI-based license generation tool with a web UI for authenticated users. Licenses are signed, encrypted, and optionally stored in Supabase.

## Features
- Web UI served from `index.html`
- User authentication against `type = 'user'` rows in Supabase `smci_data`
- Generates 6 character activation codes for the SMCI app
- Auto-increments license IDs like `SMCI-CLIENT-01`
- License reissue support for existing records
- Password hashing supports PBKDF2 and bcrypt

## Requirements
- Python 3.10+
- `fastapi`
- `uvicorn`
- `cryptography`
- `python-dotenv`
- `requests`
- `bcrypt` (optional, only required for bcrypt password hashes)

Install dependencies:

```bash
pip install -r requirements.txt
```

## Setup

### 1. Generate keys

Run:

```bash
python generate_keys.py
```

Copy the generated values into `.env` in the project root.

### 2. Configure `.env`

Create a `.env` file in the project root with this format:

Copy `.env.example` to `.env` and fill it in:

```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_SERVICE_ROLE_KEY=your-service-role-key
LICENSE_PRIVATE_KEY_B64=<base64-encoded-private-key>
LICENSE_ENC_KEY_B64=<base64-encoded-encryption-key>

# Optional
SUPABASE_TABLE=smci_data
APP_DOWNLOAD_URL=https://.../smci_app_secure.zip
DISABLE_LOGIN_SCREEN=0
DISABLE_SUPABASE_FEATURES=0
```

`APP_DOWNLOAD_URL` is only a fallback now. The download button points at
whatever build was last uploaded from the developer console; the variable is
used when nothing has been uploaded, and can be left empty. Uploading takes
effect immediately, where changing an environment variable would need a
redeploy.

## App download

The developer console uploads the build to a Supabase storage bucket
(`SUPABASE_BUCKET`, default `smci_files`) and points the single
`type = 'file'` row at it. Uploading again replaces both, so the bucket only
ever holds the current build.

Make the bucket **private**. The download is meant to be behind the password
prompt, and a public bucket makes that gate decorative - the URL works for
anyone who has ever seen it, forever. With a private bucket the link handed
out is signed and expires after an hour; if the bucket is public the code
falls back to the permanent public URL.

Order the download link is resolved in:

1. the uploaded build (`type = 'file'` row)
2. `APP_DOWNLOAD_URL`
3. the legacy `smci_files` table, if one still exists

## Versioned release builds

Use the root `build\build_release.bat` workflow for customer releases. It asks
whether the next version is patch/min, minor, or major, builds the installable
setup EXE, uploads it to the `smci-releases` bucket, and updates the latest
`type = 'version'` plus latest `type = 'file'` rows in `smci_data`. Both rows
use `key = 'windows:stable'`. The bucket path is stable:
`windows/stable/SMCI_Setup.exe`, so each upload replaces the previous customer
build instead of creating a new folder.

If upload or metadata publishing fails after the installer is built, run
`build\build_release.bat --resume 1.1.12` (replace the version as needed).
This reuses `build\releases\SMCI_Setup_<version>.exe`, checks its saved
checksum when a release manifest exists, and republishes without rebuilding
or increasing the version. For older builds without a manifest, it asks for
the release notes again.

Set `SUPABASE_RELEASE_BUCKET=your-bucket` in `licence-generator\.env` only if
you want a bucket name other than `smci-releases`.

**`.env` must never be committed.** `LICENSE_PRIVATE_KEY_B64` is the key that
signs licences: anyone holding it can mint licences your app accepts, and
rotating it invalidates every licence already issued. `SUPABASE_SERVICE_ROLE_KEY`
bypasses row level security entirely.

### 3. Configure Supabase

Licences, login users, uploaded files, versions, and installation tracking share
one JSON table:

```sql
create table public.smci_data (
  id          bigint generated always as identity primary key,
  type        text not null check (type in ('licence', 'user', 'file', 'version', 'installation')),
  key         text not null,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

create unique index smci_data_type_key_unique on public.smci_data (type, key);
create index smci_data_type_idx on public.smci_data (type);
create index smci_data_data_gin_idx on public.smci_data using gin (data);
```

Licence rows use the activation code as `key`. User rows use the username as
`key`. The current downloadable build uses `type = 'file'` and `key = 'current'`.

User rows keep `password_hash` in `data`, never the password. Anyone who can
read the table - or a backup of it - would otherwise have every login.

#### Creating the first login

Login is enforced, so make a user before you need one. Either the developer
console (below) or:

```bash
python create_user.py harsh --contact harsh@example.com
```

It asks for the password twice, hashes it, and writes a `type = 'user'` row.
Run it again for the same username to reset that password. Deleting the row
revokes access - there is no status flag.

## Developer console

A page for adding users, at a path you set in `.env`:

```env
DEV_USER_ROUTE=/x9k2m-user-console
```

Run the app and open `http://127.0.0.1:9000` + that path.

It **cannot** sit behind the login screen, because the first user has to come
from somewhere. What guards it instead is where the request came from:

- only from the machine running the server (a loopback client address)
- never when `VERCEL` / `VERCEL_ENV` is set, so the deployed copy has no such
  page at all

Closed, it answers `404` rather than `403` - a refusal would confirm there is
something there to find.

The obscure path is a nicety, not the lock. A secret URL committed to a repo
is not secret: it leaks through history, server logs, browser history and
referrer headers. Treat the path as public and the access rule as the control.

`DEV_USER_ROUTE_ALLOW_REMOTE=1` lifts both restrictions, for a self-hosted box
reached over a LAN. It is off by default, and turning it on puts an
unauthenticated user-creation page on whatever address the app is reachable
at, so do not set it on a public host.

Avoid `%` in the path - it starts a percent-escape in a URL, so a route like
`/%xuser%` is mangled or rejected before it reaches the app.

## Password Hashing

Supported password formats:

- PBKDF2:
  ```
pbkdf2$120000$<base64_salt>$<base64_hash>
```
- bcrypt:
  - Any bcrypt hash starting with `$2`

Generate a PBKDF2 password hash:

```bash
python -c "import os,hashlib,base64; salt=os.urandom(16); dk=hashlib.pbkdf2_hmac('sha256', b'YOUR_PASSWORD', salt, 120000); print('pbkdf2$120000$'+base64.b64encode(salt).decode()+'$'+base64.b64encode(dk).decode())"
```

## Run the app

Start the server:

```bash
python app.py
```

Open in your browser:

```text
http://localhost:9000
```

## Usage

1. Login with a Supabase user from `smci-auth`.
2. Generate a new license by entering:
   - Name
   - Contact (email or phone)
   - Organization
   - Expiry date
3. Give the displayed 6 character activation code to the customer.
4. Reissue a license using an existing `license_id` only when you want a fresh
   code and to clear the current device binding.

The customer app reads its activation settings from
`smci/security/activation_settings.py`, which the secure build compiles into a
`.pyd` module. Fill it before making the build:

```python
LICENSE_MODE = "code"
SUPABASE_URL = "https://your-project.supabase.co"
SUPABASE_ANON_KEY = "your-anon-key"
SUPABASE_TABLE = "smci_data"
```

After the first successful online activation, the app saves a signed local
offline state. It works offline until the expiry date. If the licence expires,
the app returns to the licence screen and checks Supabase again so an extended
expiry can refresh the local state.

## API Endpoints

- `GET /` - Serve the UI
- `GET /api/auth/me` - Check current session
- `POST /api/auth/login` - Login with `user_id` and `password`
- `POST /api/auth/logout` - Logout
- `POST /api/auth/update_password` - Update password
- `GET /api/licenses/next` - Get next license ID
- `GET /api/licenses` - List licenses
- `POST /api/generate` - Generate a new activation code
- `POST /api/reissue` - Reissue an existing license with a fresh activation code
- `POST /api/generate_file` - Legacy `.lic` file generator archive

## Notes

- `generate_keys.py` also prints `LICENSE_PUBLIC_KEY_B64`, but `app.py` only requires the private and encryption keys.
- `counter.txt` is included, but license storage and auth rely on Supabase.
- Authentication and license generation require Supabase to be configured correctly.

## Troubleshooting

- If login fails, verify `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`.
- If license generation fails, ensure the auth user is active and the license table exists.
- Ensure `LICENSE_PRIVATE_KEY_B64` and `LICENSE_ENC_KEY_B64` are valid Base64 values.
