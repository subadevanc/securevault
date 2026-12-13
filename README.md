# SecureVault

A self-hosted password manager built with Django. Each user keeps their credentials in an encrypted vault that opens only with a separate master password, with login lockout, OTP password reset, breach checking and a security audit page.

![CI](https://github.com/subadevanc/securevault/actions/workflows/ci.yml/badge.svg)

## Features

- **Encrypted vault:** every stored password is encrypted with Fernet (AES-128-CBC + HMAC-SHA256) before it reaches the database.
- **Master password:** a second password, hashed with Django's PBKDF2, is needed to add, view, edit or delete entries.
- **Login lockout:** 5 failed logins lock the account for 15 minutes.
- **Forgot password with OTP:** a 6-digit code from `secrets`, compared in constant time, with an attempt limit, a resend cooldown and a resend cap.
- **Breach check:** uses the Have I Been Pwned range API with k-anonymity, so only the first 5 characters of the SHA-1 hash leave the server.
- **Security audit:** flags weak and reused passwords across the vault.
- **Auto-lock:** the vault UI locks after 5 minutes of inactivity.

## Security design

| Threat | What SecureVault does |
| --- | --- |
| Database leak | Entries are Fernet ciphertext; login and master passwords are salted PBKDF2 hashes. |
| Online password guessing | Per-username lockout after 5 failures. |
| User enumeration on reset | The forgot-password page answers the same way whether or not the email exists. |
| OTP brute force | 5 attempts per code, 60s resend cooldown, 3 resends, then the flow restarts. |
| IDOR | Every entry lookup is scoped to `request.user`, so other users' IDs return 404. |
| CSRF / clickjacking | Django CSRF on every form (resend is POST-only), `X-Frame-Options: DENY`. |
| XSS | Template auto-escaping, `escapejs` in inline handlers, toasts render with `textContent`. |
| Session theft | HttpOnly, SameSite=Lax cookies, 30-minute sessions; Secure cookies, HSTS and HTTPS redirect in production. |
| Secrets in git | Keys come only from environment variables; the app refuses to start in production without them. |

### Known limits

- One server-side `VAULT_KEY` encrypts every user's entries. The master password gates access but does not derive the key, so anyone with both the database and the key can decrypt the vault. A per-user key derived from the master password (for example with Argon2id) would fix this and is the next planned change.
- Lockout is per username, so an attacker can lock a known user out. Rate limiting by IP would reduce that.
- The OTP is emailed, so the reset is only as strong as the user's mailbox.

## Run it locally

```bash
git clone https://github.com/subadevanc/securevault.git
cd securevault
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env            # then fill it in
export $(grep -v '^#' .env | xargs)
# DJANGO_DEBUG=True for local work
# VAULT_KEY: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

python manage.py migrate
python manage.py runserver
```

Open http://127.0.0.1:8000, register, then set your master password. Without `EMAIL_HOST_USER` and `EMAIL_HOST_PASSWORD`, OTP emails print to the console.

### Environment variables

| Name | Needed | Purpose |
| --- | --- | --- |
| `VAULT_KEY` | Always | Fernet key that encrypts vault entries. Losing it means losing the data. |
| `DJANGO_SECRET_KEY` | Production | Django signing key. A random one is used in debug mode. |
| `DJANGO_DEBUG` | No | `True` for local development. Defaults to `False`. |
| `DJANGO_ALLOWED_HOSTS` | Production | Comma-separated host names. |
| `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` | No | Gmail SMTP account for OTP mail. |

## Tests

```bash
DJANGO_DEBUG=True VAULT_KEY=<key> python manage.py test
```

21 tests cover encryption, lockout, IDOR on edit and delete, the reset flow, enumeration, OTP limits and the HIBP k-anonymity request. CI runs them on every push, along with `check --deploy` against production settings.

## Tech

Python 3.12, Django 5, cryptography (Fernet), Bootstrap 5, SQLite.
