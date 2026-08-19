# Auth-as-a-Service

Standalone JWT auth microservice — DRF, with hand-rolled refresh token
rotation + reuse detection (not simplejwt's built-in rotation flag).

## Setup

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # edit SECRET_KEY at minimum
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

- Swagger UI: http://localhost:8000/api/docs/
- Raw OpenAPI schema (import this into Postman later): http://localhost:8000/api/schema/
- Admin: http://localhost:8000/admin/

## What's already built

- `accounts/models.py` — `User` (email-based, UUID pk), `RefreshToken`
  (hash-stored, family-tracked for reuse detection), `LoginAttempt`
  (rate-limit log).
- `accounts/serializers.py` — input validation for register/login/refresh.
- `accounts/utils.py` — `generate_raw_refresh_token()`, `hash_token()`,
  `get_client_ip()`.
- `RegisterView` and `MeView` — fully implemented (mechanical, not the
  learning focus).
- URL routing, settings (JWT lifetimes, DRF defaults, Swagger config).

## What you're building (`accounts/views.py`)

Each has a docstring in the file with the exact steps — this is just
the map:

| View | What it proves you understand |
|---|---|
| `LoginView` | Credential checking without leaking which field was wrong; rate-limiting via `LoginAttempt`, keyed both by email and IP |
| `RefreshView` | Token rotation on every refresh, **and** reuse detection — if a blacklisted token is presented again, kill the whole token family |
| `LogoutView` | Immediate revocation (blacklist), not just "let it expire" |

## Testing checklist (once views are done)

Don't just test the happy path. Walk through these in Postman:

1. Register → login → hit `/me/` with the access token. Should work.
2. Wait for access token to expire (or just test with a manually
   expired one) → hit `/me/` → should 401.
3. Use the refresh token → get a new pair → confirm the OLD refresh
   token no longer works (should 401 if reused).
4. **The reuse-detection test**: refresh once (token A → token B).
   Then try to refresh using token A again (simulating a stolen,
   replayed token). Confirm token B *also* gets blacklisted — that's
   the "kill the whole family" logic actually working.
5. 5 failed logins in a row with wrong password → 6th attempt should
   429 even with the CORRECT password, until the window passes.
6. Logout → confirm that refresh token is dead immediately after.

Build the Postman collection with an environment that auto-captures
`access`/`refresh` from login responses into variables, so you're not
copy-pasting tokens between requests — that's the actual Postman skill
this project is meant to build.