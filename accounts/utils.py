import hashlib
import secrets


def generate_raw_refresh_token() -> str:
    """
    Generates the opaque string we hand to the CLIENT as their refresh
    token. `secrets.token_urlsafe` is used (not `uuid4`) because it's
    built specifically for security-sensitive tokens — 32 bytes here
    gives ~256 bits of entropy, safely unguessable.

    Important: this raw value is what the client stores. We never
    store this raw value in our own DB — see hash_token() below.
    """
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """
    We store only the HASH of a refresh token in the RefreshToken
    model, never the raw value — same principle as password hashing.
    If the database were ever leaked, raw tokens in plaintext would
    let an attacker impersonate every user directly. A SHA-256 hash
    lets us look up "does this presented token match a record?"
    without ever persisting the usable secret.

    (SHA-256 is fine here, unlike passwords — this token already has
    256 bits of entropy from secrets.token_urlsafe, so it isn't
    vulnerable to brute-force/rainbow-table attacks the way
    human-chosen passwords are. That's why passwords need bcrypt/
    Argon2-style slow hashing and this doesn't.)
    """
    return hashlib.sha256(raw_token.encode()).hexdigest()


def get_client_ip(request) -> str:
    """
    Pulls the real client IP, accounting for the possibility of a
    reverse proxy (Railway/Render both sit behind one) — proxies set
    X-Forwarded-For, and request.META['REMOTE_ADDR'] alone would just
    give you the proxy's own IP otherwise.
    """
    forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '0.0.0.0')
