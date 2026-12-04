"""Login for core-console.

Credentials come from secrets/core-console.env (written by Deploy-Core.ps1 -Action Login):
    CORE_CONSOLE_USER           the user name
    CORE_CONSOLE_PASSWORD_HASH  pbkdf2_sha256:<iterations>:<salt hex>:<hash hex>
    CORE_CONSOLE_SESSION_KEY    random hex, signs session cookies
The password itself is never stored. Sessions are signed cookies (HttpOnly,
SameSite=Strict) that expire. Repeated failures lock the login for a while.

Demo mode: when nobody has set a login, the first Up makes one for this machine
(user CoreAdmin, a random password) and also leaves the password in the file as
    CORE_CONSOLE_DEMO_PASSWORD
so the sign-in page can fill it in. Setting your own login with -Action Login
writes the file without that line, which turns demo mode off.
"""
import hashlib
import hmac
import os
import threading
import time

USER = os.environ.get("CORE_CONSOLE_USER", "")
PASSWORD_HASH = os.environ.get("CORE_CONSOLE_PASSWORD_HASH", "")
SESSION_KEY = bytes.fromhex(os.environ.get("CORE_CONSOLE_SESSION_KEY", "") or "00")
SESSION_HOURS = float(os.environ.get("CORE_CONSOLE_SESSION_HOURS", "12"))
COOKIE = "core_session"
DEMO_PASSWORD = os.environ.get("CORE_CONSOLE_DEMO_PASSWORD", "")

LOCK_AFTER = 5          # failures ...
LOCK_WINDOW = 300       # ... within this many seconds lock the login ...
LOCK_FOR = 300          # ... for this many seconds

_fail_times = []
_locked_until = 0.0
_lock = threading.Lock()


def configured():
    return bool(USER and PASSWORD_HASH.startswith("pbkdf2_sha256:") and len(SESSION_KEY) >= 16)


def demo():
    """The generated password to fill in on the sign-in page, or "" outside demo mode."""
    return DEMO_PASSWORD if (configured() and DEMO_PASSWORD) else ""


def check_password(user, password):
    if not configured():
        return False
    try:
        _, iters, salt, want = PASSWORD_HASH.split(":")
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iters))
    except Exception:
        return False
    return hmac.compare_digest(user, USER) & hmac.compare_digest(got.hex(), want.lower())


def locked_for():
    with _lock:
        return max(0, int(_locked_until - time.time()))


def record_failure():
    global _locked_until
    now = time.time()
    with _lock:
        _fail_times.append(now)
        while _fail_times and _fail_times[0] < now - LOCK_WINDOW:
            _fail_times.pop(0)
        if len(_fail_times) >= LOCK_AFTER:
            _locked_until = now + LOCK_FOR
            _fail_times.clear()


def record_success():
    with _lock:
        _fail_times.clear()


def _sign(text):
    return hmac.new(SESSION_KEY, text.encode(), hashlib.sha256).hexdigest()


def make_session(user):
    exp = int(time.time() + SESSION_HOURS * 3600)
    body = f"{user}|{exp}"
    return f"{body}|{_sign(body)}", int(SESSION_HOURS * 3600)


def session_user(cookie):
    if not cookie or not configured():
        return None
    try:
        user, exp, sig = cookie.rsplit("|", 2)
    except ValueError:
        return None
    if not hmac.compare_digest(sig, _sign(f"{user}|{exp}")):
        return None
    if int(exp) < time.time() or user != USER:
        return None
    return user
