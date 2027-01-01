"""Authelia Admin - small web UI to manage Authelia config, users and passwords."""
import base64
import difflib
import glob
import hashlib
import hmac
import json
import struct
import subprocess
import urllib.parse
import os
import re
import secrets
import shutil
import tempfile
import unicodedata
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from zoneinfo import ZoneInfo

import yaml
from argon2 import PasswordHasher
from zxcvbn import zxcvbn
from argon2.exceptions import VerifyMismatchError
from flask import (Flask, abort, flash, g, has_request_context, jsonify, make_response, redirect, render_template,
                   request, send_from_directory, session, url_for)


from secretenv import secret_env, stop

try:  # QR codes for TOTP setup; optional (the secret can always be typed in by hand)
    import segno
except ImportError:
    segno = None

try:  # passkeys (WebAuthn); the app still runs without the library, just without passkeys
    from webauthn import (base64url_to_bytes, generate_authentication_options,
                          generate_registration_options, verify_authentication_response,
                          verify_registration_response)
    from webauthn.helpers import bytes_to_base64url, options_to_json_dict
    from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                          PublicKeyCredentialDescriptor,
                                          ResidentKeyRequirement,
                                          UserVerificationRequirement)
    WEBAUTHN_OK = True
except ImportError:
    WEBAUTHN_OK = False

CONFIG_DIR = os.environ.get("AUTHELIA_CONFIG_DIR", "/config")
CONFIG_FILE = os.path.join(CONFIG_DIR, os.environ.get("AUTHELIA_CONFIG_FILE", "configuration.yml"))
USERS_FILE = os.path.join(CONFIG_DIR, os.environ.get("AUTHELIA_USERS_FILE", "users_database.yml"))
BACKUP_DIR = os.path.join(CONFIG_DIR, "backups")
MAX_BACKUPS = int(os.environ.get("MAX_BACKUPS", "30"))
# Restart through the Docker API: a socket proxy (DOCKER_HOST=tcp://socket-proxy:2375) or the Docker socket.
AUTHELIA_CONTAINER = os.environ.get("AUTHELIA_CONTAINER", "")
# Socket-free restart: the button creates this file and a host-side systemd path unit restarts Authelia.
# With both set, the Docker API is tried first and the flag file is the fallback.
RESTART_FLAG_FILE = os.environ.get("RESTART_FLAG_FILE", "")
# Optional: Authelia's address as seen from this container (e.g. http://authelia:9091). After a restart the
# page polls Authelia's /api/health through this app and reports when Authelia is back up.
AUTHELIA_URL = os.environ.get("AUTHELIA_URL", "").strip().rstrip("/")
if AUTHELIA_URL and not re.match(r"^https?://", AUTHELIA_URL):
    print("WARNING: AUTHELIA_URL must start with http:// or https://, ignoring it", flush=True)
    AUTHELIA_URL = ""

# Time zone for backup timestamps, e.g. TZ=Asia/Jerusalem (uses the tzdata pip package, so it
# works even though the runtime image has no system zoneinfo). Falls back to UTC if invalid.
try:
    TZINFO = ZoneInfo(os.environ.get("TZ") or "UTC")
except Exception:
    print("WARNING: invalid TZ %r, using UTC" % os.environ.get("TZ"), flush=True)
    TZINFO = ZoneInfo("UTC")


def now():
    return datetime.now(TZINFO)

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")

# Passkeys: ADMIN_RP_ID is the site's domain (e.g. admin.example.com) and ADMIN_ORIGIN its full
# https origin (https://admin.example.com). A passkey is bound to that domain. Needs HTTPS.
RP_ID = os.environ.get("ADMIN_RP_ID", "").strip()
RP_ORIGIN = os.environ.get("ADMIN_ORIGIN", "").strip().rstrip("/")
RP_NAME = os.environ.get("ADMIN_RP_NAME", "Authelia Admin")
PASSKEY_FILE = os.environ.get("PASSKEY_FILE") or os.path.join(CONFIG_DIR, "admin_passkeys.json")
PASSKEY_ONLY = os.environ.get("ADMIN_PASSKEY_ONLY", "false").lower() == "true"
PASSKEYS_ENABLED = WEBAUTHN_OK and bool(RP_ID and RP_ORIGIN)
ADMIN_HANDLE = hashlib.sha256(("authelia-admin:" + ADMIN_USER).encode()).digest()  # stable, not guessable from the name


# TOTP (RFC 6238, SHA-1, 6 digits, 30 s): a second step for PASSWORD sign-in. The secret lives in the
# environment (no database). Passkey sign-in skips it, since a passkey already proves two factors.
def _norm_secret(s):
    return re.sub(r"[\s-]", "", s or "").upper()


def _b32(secret):
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def valid_totp_secret(secret):
    try:
        return len(secret) >= 16 and len(_b32(secret)) >= 10
    except Exception:
        return False


TOTP_SECRET = _norm_secret(secret_env("ADMIN_TOTP_SECRET"))
if TOTP_SECRET and not valid_totp_secret(TOTP_SECRET):
    stop("The TOTP secret (ADMIN_TOTP_SECRET or ADMIN_TOTP_SECRET_FILE) is not a valid base32 secret "
                     "(at least 16 characters, A-Z and 2-7). Generate one on the Security page.")


def totp_at(secret, counter, digits=6):
    mac = hmac.new(_b32(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)).zfill(digits)


_totp_last = {}  # secret -> last accepted time step (replay guard, per worker process)


def totp_verify(secret, code, record=True, window=1):
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return False
    step_now = int(time.time() // 30)
    hit = None
    for step in range(step_now - window, step_now + window + 1):  # tolerate 30 s of clock drift
        if hmac.compare_digest(totp_at(secret, step), code):
            hit = step
    if hit is None:
        return False
    if record:
        if hit <= _totp_last.get(secret, -1):
            return False  # this code was already used
        _totp_last[secret] = hit
    return True


def totp_uri(secret):
    issuer = urllib.parse.quote(RP_NAME)
    return (f"otpauth://totp/{issuer}:{urllib.parse.quote(ADMIN_USER)}?secret={secret}"
            f"&issuer={issuer}&algorithm=SHA1&digits=6&period=30")
ADMIN_PASSWORD = secret_env("ADMIN_PASSWORD")                 # or ADMIN_PASSWORD_FILE
# Safest way to supply the hash: a file, ADMIN_PASSWORD_HASH_FILE (no compose `$` escaping needed).
ADMIN_PASSWORD_HASH = secret_env("ADMIN_PASSWORD_HASH")

# Authelia's documented argon2id defaults.
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)


def hash_problem(h, from_file):
    """Why `h` isn't a usable argon2 hash, in words that point at the usual mistake; None if it's fine.
    Checked once at start, so a broken hash stops the container instead of failing every sign-in later.
    The hash itself is never printed."""
    where = "ADMIN_PASSWORD_HASH_FILE" if from_file else "ADMIN_PASSWORD_HASH"
    if "\n" in h:
        return f"{where} has more than one line; it must hold only the hash, on a single line."
    if h[:1] in "'\"" or h[-1:] in "'\"":
        return f"{where} is wrapped in quotes; remove them" + (" from the file." if from_file else ".")
    if any(c.isspace() for c in h):
        return f"{where} contains spaces; it must be the hash alone."
    if "$$" in h:
        return (f"{where} has doubled dollar signs ($$). Write each $ once"
                + (" in the file; $$ is only for a hash written straight into the compose file." if from_file
                   else ": compose turns $$ into $, so $$ here means the value was escaped twice."))
    if not h.startswith("$argon2"):
        return (f"{where} doesn't start with $argon2." + (
            "" if from_file else " Compose probably replaced the $... parts as variables: write every $ as $$ "
                                 "in the compose file, or better use ADMIN_PASSWORD_HASH_FILE."))
    try:
        ph.verify(h, "")       # a real verify, so damaged parameters or base64 are caught too
    except VerifyMismatchError:
        return None            # valid hash (of some other password, as expected)
    except Exception as e:
        return f"{where} isn't a valid argon2 hash ({e}). Generate it again, see the README."
    return f"{where} is the hash of an empty password. Choose a real password."


if ADMIN_PASSWORD_HASH:
    _problem = hash_problem(ADMIN_PASSWORD_HASH, bool(os.environ.get("ADMIN_PASSWORD_HASH_FILE", "").strip()))
    if _problem:
        stop(_problem)

if not (ADMIN_PASSWORD or ADMIN_PASSWORD_HASH):
    stop("Set ADMIN_PASSWORD, ADMIN_PASSWORD_HASH or ADMIN_PASSWORD_HASH_FILE (argon2id) to protect this UI.")

# The example compose file's placeholders are public, so starting with one would be an open door: anyone could
# sign in with the example password, and a known SECRET_KEY lets anyone forge a signed-in session cookie.
_PLACEHOLDERS = {"change-me-now", "generate-with-openssl-rand-hex-32"}


def is_placeholder(value):
    v = (value or "").strip().lower()
    return v in _PLACEHOLDERS or v.startswith(("change-me", "change_me", "changeme"))


if ADMIN_PASSWORD and not ADMIN_PASSWORD_HASH and is_placeholder(ADMIN_PASSWORD):   # the hash wins when both are set
    stop("ADMIN_PASSWORD is still the example value. Choose your own password, or better set ADMIN_PASSWORD_HASH "
         "(see the README).")

import mimetypes
mimetypes.add_type("application/manifest+json", ".webmanifest")   # served from /static for app installs

app = Flask(__name__)

# Behind a reverse proxy every request seems to come from the proxy, so the login lockout would count
# all clients together. TRUST_PROXY=1 makes the app use the client address from the proxy's
# X-Forwarded-For header (number = proxies in front of the app). Only enable it when the proxy is the
# ONLY way to reach this container (e.g. publish the port on 127.0.0.1 or use a private Docker network),
# otherwise anyone could fake that header to dodge the lockout.
_trust = int(os.environ.get("TRUST_PROXY", "0") or 0)
if _trust > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_trust)
# Sign out after this many minutes without activity (page loads, actions, typing or clicking in a page).
# Background refreshes (dashboard status, restart status, the editor's change check) don't count.
# ADMIN_IDLE_TIMEOUT=0 turns it off (the session then still ends an hour after the last request).
try:
    IDLE_TIMEOUT = max(0, int(os.environ.get("ADMIN_IDLE_TIMEOUT", "30"))) * 60
except ValueError:
    IDLE_TIMEOUT = 30 * 60

FIXED_SECRET_KEY = secret_env("SECRET_KEY")   # SECRET_KEY or SECRET_KEY_FILE; empty = random per start
if is_placeholder(FIXED_SECRET_KEY):
    stop("SECRET_KEY is still the example value, which anyone can read; with it a signed-in session can be forged. "
         "Generate your own: openssl rand -hex 32")
if PASSKEYS_ENABLED and not FIXED_SECRET_KEY:
    # passkey entries are signed with a key derived from SECRET_KEY; without it anyone who can write the
    # Authelia folder could add a passkey of their own (and every restart signs everyone out)
    stop("Passkeys are on (ADMIN_RP_ID is set) but SECRET_KEY is not. Set SECRET_KEY (or SECRET_KEY_FILE) to "
         "your own value: openssl rand -hex 32")
# On unless COOKIE_SECURE=false, which is only for plain http on a trusted network.
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").strip().lower() != "false"
app.config.update(
    SECRET_KEY=FIXED_SECRET_KEY or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=max(3600, IDLE_TIMEOUT + 300),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

# No leading "-": the name is passed to the authelia CLI, which would read it as a flag.
USERNAME_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_failed = {}  # ip -> (count, first_ts)


# ---------- helpers ----------
def check_admin_password(pw: str) -> bool:
    if ADMIN_PASSWORD_HASH:
        try:
            return ph.verify(ADMIN_PASSWORD_HASH, pw)
        except Exception:
            return False
    return hmac.compare_digest(pw.encode(), ADMIN_PASSWORD.encode())


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["can_restart"] = bool(AUTHELIA_CONTAINER or RESTART_FLAG_FILE)
app.jinja_env.globals["tzname"] = str(TZINFO)
app.jinja_env.globals["admin_user"] = ADMIN_USER
app.jinja_env.globals["idle_minutes"] = IDLE_TIMEOUT // 60
app.jinja_env.filters["clock"] = lambda ts: datetime.fromtimestamp(ts, TZINFO).strftime("%H:%M") if ts else ""
app.jinja_env.globals["audit_problem"] = lambda: audit_error
app.jinja_env.globals["uid_gid"] = f"{os.getuid()}:{os.getgid()}"
app.jinja_env.globals["audit_file"] = os.environ.get("AUDIT_LOG_FILE") or os.path.join(CONFIG_DIR, "admin_audit.log")


# Changes are made one at a time: two saves arriving together (e.g. from two tabs) would otherwise both read
# users_database.yml before either writes it, and the second would silently undo the first. The app runs
# a single gunicorn worker process, so a thread lock is enough.
_change_lock = threading.Lock()

# Requests the browser makes on its own: they don't count as activity for the idle sign-out
PASSIVE_ENDPOINTS = {"dashboard_status", "restart_status", "config_fingerprint", "session_status", "static", "healthz"}


@app.before_request
def larger_uploads_for_import():
    # set before the CSRF check reads the form; everything else keeps the 2 MB limit
    if request.endpoint == "import_zip":
        request.max_content_length = 100 * 1024 * 1024


@app.errorhandler(413)
def too_large(e):
    flash("That upload is too large (the limit for an import is 100 MB).", "error")
    return redirect(url_for("backups") if session.get("auth") else url_for("login"))


@app.before_request
def idle_sign_out():
    if not (IDLE_TIMEOUT and session.get("auth")):
        return None
    t = time.time()
    seen = session.get("seen") or t
    if t - seen >= IDLE_TIMEOUT:
        audit("Signed out (inactivity)", "", f"no activity for {IDLE_TIMEOUT // 60} minutes")
        session.clear()
        # stored for the login page, also when a background check is what notices
        flash(f"You were signed out after {IDLE_TIMEOUT // 60} minutes without activity. "
              "Configuration edits are kept in this browser and can be restored.", "error")
        if request.endpoint in PASSIVE_ENDPOINTS or request.is_json or request.headers.get("X-CSRF-Token"):
            return jsonify(ok=False, signed_in=False, signed_out=True, error="Signed out after inactivity."), 401
        return redirect(url_for("login"))
    if request.endpoint not in PASSIVE_ENDPOINTS:
        session["seen"] = t
    return None


@app.route("/session/status")
def session_status():
    """How long until the idle sign-out (passive: doesn't count as activity). Polled by every page."""
    if not session.get("auth"):
        return jsonify(signed_in=False)
    left = IDLE_TIMEOUT - (time.time() - (session.get("seen") or time.time())) if IDLE_TIMEOUT else None
    # rounded up: "0" only once the time is really up (the next request then signs out)
    import math
    resp = jsonify(signed_in=True, timeout=IDLE_TIMEOUT, left=None if left is None else max(0, math.ceil(left)))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/session/ping", methods=["POST"])
def session_ping():
    """The page reports keyboard/mouse activity (counts as activity; see idle_sign_out)."""
    if not session.get("auth"):
        return jsonify(signed_in=False), 401
    return jsonify(ok=True, left=IDLE_TIMEOUT)


@app.before_request
def one_change_at_a_time():
    if request.method == "POST" and not request.path.startswith(("/restart/status", "/passkeys/login", "/session/ping")):
        _change_lock.acquire()
        g.holds_change_lock = True


@app.teardown_request
def release_change_lock(exc):
    if g.pop("holds_change_lock", False):
        _change_lock.release()


@app.before_request
def protect():
    if request.method == "POST":
        sent = request.form.get("csrf", "") or request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent, session.get("csrf", "x")):
            # Usually the session ended (logout, timeout, or the container restarted without SECRET_KEY),
            # not an attack. Explain it instead of showing a bare "Bad Request".
            if request.is_json or request.headers.get("X-CSRF-Token"):
                return jsonify(ok=False, error="Your session expired. Reload the page and log in again."), 400
            if not session.get("auth"):
                flash("Your session expired, so that action was not carried out. Log in and try again "
                      "(configuration edits are kept in this browser and can be restored).", "error")
                return redirect(url_for("login"))
            flash("The page was out of date, so that action was not carried out. Please try again.", "error")
            return redirect(request.path)


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


# ---------- admin action log ----------
# One JSON object per line. Capped at about 1 MB: the previous file is kept as <name>.1, so roughly the
# last 2 MB of history (thousands of entries) is available.
AUDIT_FILE = os.environ.get("AUDIT_LOG_FILE") or os.path.join(CONFIG_DIR, "admin_audit.log")
AUDIT_MAX_BYTES = 1_000_000
# How far back the Activity page goes (sign-ins and admin actions), and a safety cap on rows per list.
try:
    ACTIVITY_DAYS = max(1, int(os.environ.get("ACTIVITY_DAYS", "30")))
except ValueError:
    ACTIVITY_DAYS = 30
ACTIVITY_MAX_ROWS = 2000


def audit(action, target="", detail=""):
    """Record an admin action. Never lets a logging problem break the action itself."""
    # "admin" only when signed in: a failed sign-in can come from anyone. Outside a request (the automatic
    # database backup) there is no admin or IP: the entry is marked "automatic".
    in_request = has_request_context()
    entry = {"time": now().isoformat(timespec="seconds"),
             "admin": (ADMIN_USER if session.get("auth") else "") if in_request else "automatic",
             "via": session.get("via", "") if in_request else "",
             "ip": request.remote_addr if in_request else "", "action": action,
             "target": str(target)[:200], "detail": str(detail)[:500]}
    global audit_error
    try:
        if os.path.exists(AUDIT_FILE) and os.path.getsize(AUDIT_FILE) > AUDIT_MAX_BYTES:
            os.replace(AUDIT_FILE, AUDIT_FILE + ".1")
        with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        audit_error = None
    except OSError as e:
        # shown on the dashboard and the Activity page, so a broken log doesn't go unnoticed
        audit_error = f"{e.strerror or e} ({e.filename or AUDIT_FILE})"
        app.logger.exception("Couldn't write the admin action log %s", AUDIT_FILE)


audit_error = None   # last problem writing the admin action log, None while it works
if os.path.exists(AUDIT_FILE) and not os.access(AUDIT_FILE, os.W_OK):
    audit_error = f"Permission denied ({AUDIT_FILE})"
elif not os.path.exists(AUDIT_FILE) and not os.access(os.path.dirname(AUDIT_FILE) or ".", os.W_OK):
    audit_error = f"Permission denied ({os.path.dirname(AUDIT_FILE)})"


def read_audit(limit=200, days=None):
    """Newest first; with `days`, only entries from the last `days` days."""
    lines = []
    for path in (AUDIT_FILE, AUDIT_FILE + ".1"):
        try:
            with open(path, encoding="utf-8") as fh:
                lines += fh.readlines()[::-1]   # current file first, then the older .1 file
        except OSError:
            continue
        if len(lines) >= limit:
            break
    cutoff = now() - timedelta(days=days) if days else None
    out = []
    for ln in lines:
        if len(out) >= limit:
            break
        try:
            e = json.loads(ln)
            e["when"] = datetime.fromisoformat(e["time"]) if e.get("time") else None
        except (ValueError, KeyError, TypeError):
            continue
        if cutoff and e["when"] and e["when"] < cutoff:
            continue
        out.append(e)
    return out


def backup_name(base):
    """Path for a new backup of `base` named by the current time; a second backup within the same second
    gets -2, -3, ... instead of overwriting the first (these names still sort in time order)."""
    stamp = now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"{base}.{stamp}")
    n = 2
    while os.path.exists(dest):
        dest = os.path.join(BACKUP_DIR, f"{base}.{stamp}-{n}")
        n += 1
    return dest


def backup(path):
    """Copy path into the backups folder; returns the backup's path (None if there was nothing to back up)."""
    if not os.path.exists(path):
        return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    dest = backup_name(os.path.basename(path))
    shutil.copy2(path, dest)
    olds = sorted(glob.glob(os.path.join(BACKUP_DIR, os.path.basename(path) + ".*")))
    for old in olds[:-MAX_BACKUPS]:
        os.remove(old)
    return dest


def atomic_write(path, text):
    """Back up, then replace path with text. Returns the backup's path."""
    bk = backup(path)
    # Write in place of a temp file in the same dir, then replace (Authelia's watcher sees one event).
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        try:
            shutil.copymode(path, tmp)
        except FileNotFoundError:
            pass
        try:
            os.replace(tmp, path)
        except OSError:
            # single-file bind mounts can't be replaced; write in place
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            os.remove(tmp)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return bk


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data.get("users") or {}


def save_users(users):
    atomic_write(USERS_FILE, yaml.safe_dump({"users": users}, sort_keys=True, allow_unicode=True,
                                            default_flow_style=False))


def users_watched():
    """True if Authelia reloads users_database.yml by itself (authentication_backend.file.watch: true).
    Otherwise it only reads the file at start, so user changes need a restart."""
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
        return ((cfg.get("authentication_backend") or {}).get("file") or {}).get("watch") is True
    except Exception:
        return False


def after_user_change(message):
    """Back to the Users list after a change; offers a restart when Authelia won't pick it up by itself."""
    flash(message, "ok")
    return redirect(url_for("users") if users_watched() else url_for("users", changed=1))


def parse_groups(raw):
    return sorted({g.strip() for g in re.split(r"[,\n]", raw or "") if g.strip()})


def password_policy():
    """Authelia's password_policy from configuration.yml, as {'standard': {...}} or {'zxcvbn': {...}} or {};
    None if the file exists but can't be read, so callers don't silently skip a policy that may be there.
    Authelia applies it only to passwords users set themselves, so this app checks it for the ones set here.
    Only this file is read: a policy in another of Authelia's config files isn't seen."""
    if not os.path.exists(CONFIG_FILE):
        return {}
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
        pol = (cfg.get("password_policy") or {}) if isinstance(cfg, dict) else {}
    except Exception:
        return None
    if not isinstance(pol, dict):
        return {}
    for kind in ("zxcvbn", "standard"):
        sub = pol.get(kind) or {}
        if isinstance(sub, dict) and sub.get("enabled") is True:
            return {kind: sub}
    return {}


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def policy_min_length(pol):
    """The shortest password allowed: Authelia's min_length when larger, never under 8."""
    return max(8, _int(((pol or {}).get("standard") or {}).get("min_length"), 8))


def policy_min_score(pol):
    """zxcvbn min_score; 0, empty or invalid means Authelia's default of 3."""
    return min(4, _int(pol["zxcvbn"].get("min_score"), 3) or 3)


# Character classes as Authelia's Go code sees them (unicode.IsUpper / IsLower / IsNumber, and punctuation
# or symbol for special), so a space doesn't count as a special character.
_CHAR_RULES = (("require_uppercase", "an uppercase letter", lambda c: unicodedata.category(c) == "Lu"),
               ("require_lowercase", "a lowercase letter", lambda c: unicodedata.category(c) == "Ll"),
               ("require_number", "a number", lambda c: unicodedata.category(c).startswith("N")),
               ("require_special", "a special character", lambda c: unicodedata.category(c)[0] in "PS"))
_POLICY_UNREADABLE = ("configuration.yml can't be read, so Authelia's password policy can't be checked. "
                      "Fix the file on the Configuration page first.")


def password_form_ctx():
    """Template values for the password fields: the rules to show and the browser's minlength."""
    pol = password_policy()
    return dict(pw_rules=password_rules(pol), pw_min=policy_min_length(pol))


def password_rules(pol):
    """Short description of the active policy, for the password fields."""
    if pol is None:
        return "configuration.yml can't be read, so passwords can't be checked against Authelia's policy"
    if "zxcvbn" in pol:
        return f"min 8, strength score {policy_min_score(pol)} of 4 (Authelia's zxcvbn policy)"
    if "standard" in pol:
        s = pol["standard"]
        parts = [f"min {policy_min_length(pol)}"]
        parts += [label for key, label, _ in _CHAR_RULES if s.get(key) is True]
        return ", ".join(parts) + " (Authelia's password policy)"
    return "min 8"


def validate_password(pw):
    if len(pw) < 8:
        return "Password must be at least 8 characters."
    if len(pw) > 128:
        return "Password must be at most 128 characters."
    pol = password_policy()
    if pol is None:
        return _POLICY_UNREADABLE
    if "standard" in pol:
        s = pol["standard"]
        min_len, max_len = policy_min_length(pol), _int(s.get("max_length"), 0)
        if len(pw) < min_len:
            return f"Password must be at least {min_len} characters (Authelia's password policy)."
        if max_len > 0 and len(pw) > max_len:
            return f"Password must be at most {max_len} characters (Authelia's password policy)."
        missing = [label for key, label, test in _CHAR_RULES
                   if s.get(key) is True and not any(test(c) for c in pw)]
        if missing:
            return "Password needs " + ", ".join(missing) + " (Authelia's password policy)."
    if "zxcvbn" in pol:
        min_score = policy_min_score(pol)
        score = zxcvbn(pw)["score"]
        if score < min_score:
            return (f"Password is too weak: strength {score} of 4, Authelia's policy needs {min_score}. "
                    "Make it longer or less predictable, or use Generate.")
    return None


# ---------- auth ----------
def load_passkeys():
    try:
        with open(PASSKEY_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_passkeys(items):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(PASSKEY_FILE), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(items, fh, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, PASSKEY_FILE)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


# ---- passkey signing ----
# Each entry carries an HMAC made with a key derived from SECRET_KEY, which lives in the compose file, not
# in the Authelia folder. Someone who can only write to that folder can't add or alter a passkey: entries
# without a valid signature are ignored for sign-in and shown as "not trusted" on the Security page, where
# a signed-in admin can trust them. Needs a fixed SECRET_KEY; without one (random per start) signing is off.
PASSKEY_SIGNING = bool(FIXED_SECRET_KEY)
_PK_KEY = hmac.new(app.config["SECRET_KEY"].encode(), b"authelia-admin passkey signing v1",
                   hashlib.sha256).digest()
_PK_SIGNED_FIELDS = ("id", "public_key", "name", "created")


def pk_signature(p):
    msg = json.dumps({k: p.get(k) for k in _PK_SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hmac.new(_PK_KEY, msg.encode(), hashlib.sha256).hexdigest()


def pk_sign(p):
    if PASSKEY_SIGNING:
        p["sig"] = pk_signature(p)
    return p


def pk_trusted(p):
    if not PASSKEY_SIGNING:
        return True
    return isinstance(p.get("sig"), str) and hmac.compare_digest(p["sig"], pk_signature(p))


def trusted_passkeys():
    """The passkeys that may be used to sign in."""
    return [p for p in load_passkeys() if pk_trusted(p)]


def password_login_allowed():
    """Password sign-in is only switched off when passkey-only mode is on AND a trusted passkey exists, so
    untrusted or deleted passkeys never lock you out."""
    return not (PASSKEY_ONLY and PASSKEYS_ENABLED and trusted_passkeys())


def login_ctx():
    return dict(show_passkey=PASSKEYS_ENABLED and bool(trusted_passkeys()), password_ok=password_login_allowed())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not password_login_allowed():
            flash("Password sign-in is disabled. Use a passkey.", "error")
            return render_template("login.html", **login_ctx()), 403
        ip = request.remote_addr
        count, first = _failed.get(ip, (0, time.time()))
        if time.time() - first > 900:
            count, first = 0, time.time()
        if count >= 5:
            if count == 5:
                audit("Sign-in blocked", "", "too many failed attempts from this IP")
                _failed[ip] = (count + 1, first)
            flash("Too many failed attempts. Try again in 15 minutes.", "error")
            return render_template("login.html", **login_ctx()), 429
        u, p = request.form.get("username", ""), request.form.get("password", "")
        if hmac.compare_digest(u, ADMIN_USER) and check_admin_password(p):
            session.clear()
            if TOTP_SECRET:  # password is right; the one-time code is still needed
                session["pw_ok"] = time.time()
                return redirect(url_for("login_totp"))
            _failed.pop(ip, None)
            session["auth"] = True
            session["via"] = "password"
            session["since"] = time.time()
            session.permanent = True
            audit("Signed in")
            return redirect(url_for("dashboard"))
        _failed[ip] = (count + 1, first)
        audit("Sign-in failed", u[:64], "wrong user name or password")
        flash("Invalid credentials.", "error")
    return render_template("login.html", **login_ctx())


@app.route("/login/totp", methods=["GET", "POST"])
def login_totp():
    if not TOTP_SECRET:
        return redirect(url_for("login"))
    t = session.get("pw_ok")
    if not t or time.time() - t > 300:  # the password step must have happened in the last 5 minutes
        session.clear()
        flash("Sign-in expired. Start again.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        ip = request.remote_addr
        count, first = _failed.get(ip, (0, time.time()))
        if time.time() - first > 900:
            count, first = 0, time.time()
        if count >= 5:
            flash("Too many failed attempts. Try again in 15 minutes.", "error")
            return render_template("login_totp.html"), 429
        if totp_verify(TOTP_SECRET, request.form.get("code", "")):
            _failed.pop(ip, None)
            session.clear()
            session["auth"] = True
            session["via"] = "password + TOTP"
            session["since"] = time.time()
            session.permanent = True
            audit("Signed in")
            return redirect(url_for("dashboard"))
        _failed[ip] = (count + 1, first)
        audit("Sign-in failed", ADMIN_USER, "wrong TOTP code")
        flash("That code didn't work. Check the code and your phone's clock.", "error")
    return render_template("login_totp.html")


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("auth"):
        audit("Signed out")
    session.clear()
    return redirect(url_for("login"))


@app.route("/healthz")
def healthz():
    """Unauthenticated liveness probe for Docker's HEALTHCHECK: the config folder must be usable."""
    if os.path.isdir(CONFIG_DIR) and os.access(CONFIG_DIR, os.R_OK | os.W_OK):
        return "ok", 200
    return "config folder not accessible", 503


# ---------- passkeys (WebAuthn) ----------
def _pk_error(msg, code=400):
    return jsonify(ok=False, error=msg), code


def security_page(new_secret=None, verified=None):
    qr = None
    if new_secret and segno:
        qr = segno.make(totp_uri(new_secret), error="m").svg_inline(
            scale=5, border=3, dark="#000000", light="#ffffff", omitsize=True,  # viewBox only, so CSS can scale it
            title="Authenticator setup QR code")
    resp = make_response(render_template(
        "security.html", page="security",
        passkeys=[dict(p, trusted=pk_trusted(p)) for p in load_passkeys()],
        enabled=PASSKEYS_ENABLED, lib_ok=WEBAUTHN_OK, rp_id=RP_ID, origin=RP_ORIGIN,
        passkey_only=PASSKEY_ONLY, totp_enabled=bool(TOTP_SECRET),
        new_secret=new_secret, verified=verified, qr=qr))
    resp.headers["Cache-Control"] = "no-store"  # may contain a fresh TOTP secret
    return resp


@app.route("/security")
@login_required
def security():
    return security_page()


@app.route("/security/totp/new", methods=["POST"])
@login_required
def totp_new():
    """Show a fresh random secret (not stored anywhere) with a QR code, to be confirmed and then put in the env."""
    return security_page(new_secret=base64.b32encode(secrets.token_bytes(20)).decode())


@app.route("/security/totp/check", methods=["POST"])
@login_required
def totp_check():
    secret = _norm_secret(request.form.get("secret", ""))
    if not valid_totp_secret(secret):
        abort(400)
    ok = totp_verify(secret, request.form.get("code", ""), record=False)
    flash("Code is correct." if ok else "That code didn't work. Check the code and your phone's clock.",
          "ok" if ok else "error")
    return security_page(new_secret=secret, verified=ok)


@app.route("/passkeys/register/options", methods=["POST"])
@login_required
def pk_register_options():
    if not PASSKEYS_ENABLED:
        return _pk_error("Passkeys are not configured.", 404)
    existing = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(p["id"])) for p in load_passkeys()]
    opts = generate_registration_options(
        rp_id=RP_ID, rp_name=RP_NAME, user_name=ADMIN_USER, user_id=ADMIN_HANDLE,
        exclude_credentials=existing,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED))
    session["pk_reg"] = bytes_to_base64url(opts.challenge)
    return jsonify(options_to_json_dict(opts))


@app.route("/passkeys/register/verify", methods=["POST"])
@login_required
def pk_register_verify():
    if not PASSKEYS_ENABLED:
        return _pk_error("Passkeys are not configured.", 404)
    data = request.get_json(silent=True) or {}
    chal = session.pop("pk_reg", None)
    cred = data.get("credential")
    if not chal or not isinstance(cred, dict):
        return _pk_error("Registration expired. Try again.")
    try:
        v = verify_registration_response(
            credential=cred, expected_challenge=base64url_to_bytes(chal),
            expected_rp_id=RP_ID, expected_origin=RP_ORIGIN, require_user_verification=True)
    except Exception as e:
        return _pk_error(f"Registration failed: {e}")
    items = load_passkeys()
    cid = bytes_to_base64url(v.credential_id)
    if any(p.get("id") == cid for p in items):
        return _pk_error("That passkey is already registered.")
    transports = (cred.get("response") or {}).get("transports")
    items.append({
        "id": cid,
        "public_key": bytes_to_base64url(v.credential_public_key),
        "sign_count": v.sign_count,
        "name": (str(data.get("name") or "").strip()[:60] or "Passkey"),
        "created": now().isoformat(timespec="seconds"),
        "last_used": None,
        "synced": bool(v.credential_backed_up),
        "transports": [t for t in transports if isinstance(t, str)] if isinstance(transports, list) else [],
    })
    pk_sign(items[-1])
    save_passkeys(items)
    audit("Passkey added", items[-1]["name"])
    flash("Passkey added.", "ok")
    return jsonify(ok=True)


@app.route("/passkeys/<pid>/delete", methods=["POST"])
@login_required
def pk_delete(pid):
    items = load_passkeys()
    left = [p for p in items if p.get("id") != pid]
    if len(left) == len(items):
        abort(404)
    save_passkeys(left)
    audit("Passkey removed", next((p.get("name", "") for p in items if p.get("id") == pid), ""))
    flash("Passkey removed.", "ok")
    return redirect(url_for("security"))


@app.route("/passkeys/<pid>/trust", methods=["POST"])
@login_required
def pk_trust(pid):
    """Sign a passkey that has no valid signature (added before signing existed, or outside this app)."""
    if not PASSKEY_SIGNING:
        abort(404)
    items = load_passkeys()
    p = next((x for x in items if x.get("id") == pid), None)
    if not p:
        abort(404)
    pk_sign(p)
    save_passkeys(items)
    audit("Passkey trusted", p.get("name", ""), "created " + str(p.get("created") or "unknown"))
    flash(f"Passkey '{p.get('name', 'Passkey')}' is trusted and can be used to sign in.", "ok")
    return redirect(url_for("security"))


@app.route("/passkeys/login/options", methods=["POST"])
def pk_login_options():
    if not (PASSKEYS_ENABLED and trusted_passkeys()):
        return _pk_error("Passkey sign-in is not available.", 404)
    opts = generate_authentication_options(rp_id=RP_ID,
                                           user_verification=UserVerificationRequirement.REQUIRED)
    session["pk_auth"] = bytes_to_base64url(opts.challenge)
    return jsonify(options_to_json_dict(opts))


@app.route("/passkeys/login/verify", methods=["POST"])
def pk_login_verify():
    if not (PASSKEYS_ENABLED and trusted_passkeys()):
        return _pk_error("Passkey sign-in is not available.", 404)
    ip = request.remote_addr
    count, first = _failed.get(ip, (0, time.time()))
    if time.time() - first > 900:
        count, first = 0, time.time()
    if count >= 5:
        return _pk_error("Too many failed attempts. Try again in 15 minutes.", 429)
    chal = session.pop("pk_auth", None)
    cred = (request.get_json(silent=True) or {}).get("credential")
    items = load_passkeys()
    # only a trusted (correctly signed) passkey can sign in
    pk = next((p for p in items if isinstance(cred, dict) and p.get("id") == cred.get("id") and pk_trusted(p)), None)
    verified = None
    if chal and pk:
        try:
            verified = verify_authentication_response(
                credential=cred, expected_challenge=base64url_to_bytes(chal),
                expected_rp_id=RP_ID, expected_origin=RP_ORIGIN,
                credential_public_key=base64url_to_bytes(pk["public_key"]),
                credential_current_sign_count=int(pk.get("sign_count") or 0),
                require_user_verification=True)
        except Exception:
            verified = None
    if not verified:
        _failed[ip] = (count + 1, first)
        audit("Sign-in failed", ADMIN_USER, "passkey not accepted")
        return _pk_error("Passkey sign-in failed.", 401)
    pk["sign_count"] = verified.new_sign_count
    pk["last_used"] = now().isoformat(timespec="seconds")
    save_passkeys(items)
    _failed.pop(ip, None)
    session.clear()
    session["auth"] = True
    session["via"] = "passkey: " + pk.get("name", "Passkey")
    session["since"] = time.time()
    session.permanent = True
    audit("Signed in")
    return jsonify(ok=True, next=url_for("dashboard"))


# ---------- users ----------
# ---------- dashboard (home page) ----------
_BK_STAMP = re.compile(r"\.(\d{8}-\d{6})(?:-\d+)?$")


def backup_time(name):
    """Backups are named <file>.<YYYYMMDD-HHMMSS> in TZ (copies keep the source's mtime, so use the name)."""
    m = _BK_STAMP.search(name)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y%m%d-%H%M%S").replace(tzinfo=TZINFO)
    except ValueError:
        return None


@app.route("/")
@login_required
def dashboard():
    all_users = load_users()
    active = {n: u for n, u in all_users.items() if not u.get("disabled")}
    users_info = {"total": len(all_users), "disabled": len(all_users) - len(active),
                  "admins": sum(1 for u in all_users.values() if "admins" in (u.get("groups") or []))}

    # security and recent sign-ins, from Authelia's database (None if it isn't available)
    sec = None
    con = authelia_db()
    if con:
        try:
            since = now() - timedelta(hours=24)
            rows = con.execute("SELECT time, successful, banned, username FROM authentication_logs "
                               "ORDER BY id DESC LIMIT 1000").fetchall()
            recent, fail24 = [], 0
            for r in rows:
                t = db_time(r["time"])
                if len(recent) < 5:
                    recent.append({"time": t, "user": r["username"], "ok": bool(r["successful"]),
                                   "banned": bool(r["banned"])})
                if t and t >= since and not r["successful"]:
                    fail24 += 1
            sec = {"bans": len(active_bans(con)), "fail24": fail24, "recent": recent}
        finally:
            con.close()
        info = user_security_info() or {}
        sec["no2fa"] = sum(1 for n in active if not has_2fa(info.get(n)))
        sec["active"] = len(active)
        sec["duo"] = duo_configured()

    # backups: count and the latest per file
    latest, count = {}, 0
    for f in glob.glob(os.path.join(BACKUP_DIR, "*")):
        if not os.path.isfile(f):
            continue
        count += 1
        n = os.path.basename(f)
        base, t = _BK_STAMP.sub("", n), backup_time(n)
        if t and (base not in latest or t > latest[base]):
            latest[base] = t
    backups_info = {"count": count, "latest": sorted(latest.items(), key=lambda kv: kv[1], reverse=True)[:4]}

    # configuration: when it last changed, and whether that was through this app
    cfg_changed = None
    try:
        cfg_changed = datetime.fromtimestamp(os.path.getmtime(CONFIG_FILE), TZINFO)
    except OSError:
        pass
    audit_recent = read_audit(200)
    cfg_by = None
    for a in audit_recent:
        if a.get("action") == "Configuration saved" or (a.get("action") == "Backup restored"
                                                        and a.get("target") == os.path.basename(CONFIG_FILE)):
            # the file's time and the logged save are the same moment (allow a few seconds)
            if cfg_changed and a.get("when") and abs((a["when"] - cfg_changed).total_seconds()) <= 5:
                cfg_by = a.get("admin") or "admin"
            break

    return render_template("dashboard.html", page="dashboard", users_info=users_info, sec=sec,
                           backups_info=backups_info, cfg_changed=cfg_changed, cfg_by=cfg_by,
                           actions=audit_recent[:5], known=set(all_users), authelia_url=bool(AUTHELIA_URL))


_validation_cache = {}   # fingerprint of configuration.yml -> (ok, problems)
_authelia_version = None
_authelia_version_failed_at = 0.0


def authelia_version():
    """Version of the built-in Authelia CLI. Cached once known; after a failure it is retried 5 minutes later."""
    global _authelia_version, _authelia_version_failed_at
    if _authelia_version is None and AUTHELIA_BIN and time.time() - _authelia_version_failed_at > 300:
        try:
            out = subprocess.run([AUTHELIA_BIN, "--version"], capture_output=True, text=True, timeout=20,
                                 env=CLI_ENV).stdout
            m = re.search(r"v?(\d+\.\d+\.\d+)", out)
            if not m:
                raise ValueError(f"unexpected output: {out.strip()[:100]!r}")
            _authelia_version = "v" + m.group(1)
        except Exception as e:
            _authelia_version_failed_at = time.time()
            print(f"Authelia version check failed (retrying in 5 minutes): {e}", flush=True)
    return _authelia_version or ""


# Newest Authelia release on GitHub, to tell when the image's built-in Authelia CLI (used for validation and
# the editor's schema) is behind. Cached for 6 hours; after a failure it is retried 10 minutes later.
# UPDATE_CHECK=false turns it off.
UPDATE_CHECK = os.environ.get("UPDATE_CHECK", "true").lower() != "false"
_release_cache = {"at": 0.0, "version": None}


def latest_authelia_release():
    if not UPDATE_CHECK:
        return None
    age = time.time() - _release_cache["at"]
    if age < (6 * 3600 if _release_cache["version"] else 600) and _release_cache["at"]:
        return _release_cache["version"]
    import urllib.request
    version = None
    try:
        req = urllib.request.Request("https://api.github.com/repos/authelia/authelia/releases/latest",
                                     headers={"Accept": "application/vnd.github+json",
                                              "User-Agent": "authelia-admin-update-check"})
        with urllib.request.urlopen(req, timeout=8) as r:
            tag = json.load(r).get("tag_name", "")
        m = re.match(r"v?(\d+\.\d+\.\d+)$", tag)
        if not m:
            raise ValueError(f"unexpected tag {tag!r}")
        version = "v" + m.group(1)
    except Exception as e:
        version = None   # offline or rate-limited: no notice, try again in 10 minutes
        print(f"Update check failed (retrying in 10 minutes): {e}", flush=True)
    _release_cache.update(at=time.time(), version=version)
    return version


def version_tuple(v):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


@app.route("/dashboard/status")
@login_required
def dashboard_status():
    """The two slower checks, loaded by the dashboard after it opens."""
    text = read_text(CONFIG_FILE)
    fp = fingerprint(text)
    if fp not in _validation_cache:
        ok, out = authelia_validate(text)
        problems = 0
        if ok is False:
            errors = out.split("with warnings")[0]
            problems = len(re.findall(r"^\s*-\s", errors, flags=re.M)) or 1
        _validation_cache.clear()
        _validation_cache[fp] = (ok, problems)
    ok, problems = _validation_cache[fp]
    built, latest = authelia_version(), latest_authelia_release()
    update = bool(version_tuple(built) and version_tuple(latest) and version_tuple(latest) > version_tuple(built))
    resp = jsonify(authelia=authelia_health(), config_ok=ok, config_problems=problems,
                   version=built, latest=latest, update=update, checked=now().strftime("%H:%M"))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/users")
@login_required
def users():
    info = user_security_info()   # 2FA methods and last sign-in per user, from Authelia's database
    return render_template("users.html", users=load_users(), page="users", sec=info,
                           changed=request.args.get("changed") == "1")


# ---------- Authelia's database (read-only, except Reset 2FA's Duo step): sign-ins, bans, 2FA registrations ----------
def authelia_db():
    """Read-only connection to Authelia's SQLite database, or None if it isn't there or has no tables yet."""
    import sqlite3
    path = db_path()
    if not os.path.isfile(path):
        return None
    try:
        con = sqlite3.connect(f"file:{urllib.parse.quote(path)}?mode=ro", uri=True, timeout=3)
        con.row_factory = sqlite3.Row
        con.execute("SELECT 1 FROM authentication_logs LIMIT 1")
        return con
    except sqlite3.Error:
        return None


# e.g. "2026-11-20 14:34:00.123456789+02:00", "2026-11-20T12:34:00Z", "2026-11-20 12:34:00"
_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?")


def db_time(value):
    """Authelia's timestamps as an aware datetime in TZ, or None. Authelia writes them with the offset of
    its own time zone (its container's TZ); a value without an offset (SQLite's CURRENT_TIMESTAMP) is UTC."""
    if not value:
        return None
    m = _TS_RE.match(str(value))
    if not m:
        return None
    dt = datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    off = m.group(3)
    if off and off != "Z":
        sign = 1 if off[0] == "+" else -1
        digits = off[1:].replace(":", "")
        tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    else:
        tz = timezone.utc
    return dt.replace(tzinfo=tz).astimezone(TZINFO)


def fmt_time(dt):
    if not dt:
        return ""
    today = now().date()
    if dt.date() == today:
        return dt.strftime("Today %H:%M:%S")
    return dt.strftime("%Y-%m-%d %H:%M")


app.jinja_env.filters["when"] = fmt_time


def fmt_short(dt):
    """14:44 for today, 18 Nov 14:44 otherwise."""
    if not dt:
        return ""
    return dt.strftime("%H:%M") if dt.date() == now().date() else dt.strftime("%d %b %H:%M")


app.jinja_env.filters["short"] = fmt_short


def active_bans(con):
    """Bans that are in force now: not revoked, not expired, and either permanent or not yet past `expires`."""
    out = []
    cur = now()
    for kind, table, col in (("user", "banned_user", "username"), ("ip", "banned_ip", "ip")):
        try:
            rows = con.execute(f"SELECT id, time, expires, expired, revoked, {col} AS target, source, reason "
                               f"FROM {table} WHERE revoked = 0 AND expired IS NULL ORDER BY time DESC").fetchall()
        except Exception:
            continue   # older Authelia without ban tables
        for r in rows:
            until = db_time(r["expires"])
            if until and until <= cur:
                continue
            out.append({"kind": kind, "id": r["id"], "target": r["target"], "since": db_time(r["time"]),
                        "until": until, "source": r["source"], "reason": r["reason"] or ""})
    return out


def has_2fa(s):
    """True if a user_security_info entry has any second factor: TOTP, a passkey, or Duo."""
    return bool(s and (s.get("totp") or s.get("passkeys") or s.get("duo")))


def duo_configured():
    """True if configuration.yml sets up Authelia's Duo Push (duo_api with a hostname, not disabled)."""
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            duo = (yaml.safe_load(fh) or {}).get("duo_api")
    except Exception:
        return False
    return isinstance(duo, dict) and bool(duo.get("hostname")) and duo.get("disable") is not True


def user_security_info():
    """{username: {"totp": bool, "passkeys": n, "duo": method|None, "last": datetime|None, "banned": bool}};
    None if no database. "duo" is the Duo method the user picked in Authelia (push, call, sms), or "push"
    when Duo is their chosen second factor but no device is saved yet."""
    con = authelia_db()
    if not con:
        return None
    info = {}
    def get(u):
        return info.setdefault(u, {"totp": False, "passkeys": 0, "duo": None, "last": None, "banned": False})
    try:
        for r in con.execute("SELECT username FROM totp_configurations"):
            get(r["username"])["totp"] = True
        for r in con.execute("SELECT username, COUNT(*) AS n FROM webauthn_credentials GROUP BY username"):
            get(r["username"])["passkeys"] = r["n"]
        if duo_configured():
            for r in con.execute("SELECT username FROM user_preferences WHERE second_factor_method = 'mobile_push'"):
                get(r["username"])["duo"] = "push"
            for r in con.execute("SELECT username, method FROM duo_devices"):
                get(r["username"])["duo"] = r["method"] or "push"
        for r in con.execute("SELECT username, MAX(time) AS t FROM authentication_logs WHERE successful = 1 "
                             "GROUP BY username"):
            get(r["username"])["last"] = db_time(r["t"])
        for b in active_bans(con):
            if b["kind"] == "user":
                get(b["target"])["banned"] = True
    except Exception:
        app.logger.exception("Reading Authelia's database failed")
    finally:
        con.close()
    return info


@app.route("/activity")
@login_required
def activity():
    audit = read_audit(ACTIVITY_MAX_ROWS + 1, days=ACTIVITY_DAYS)
    common = {"page": "activity", "known": set(load_users()), "days": ACTIVITY_DAYS, "cap": ACTIVITY_MAX_ROWS,
              "audit": audit[:ACTIVITY_MAX_ROWS], "audit_capped": len(audit) > ACTIVITY_MAX_ROWS}
    con = authelia_db()
    if not con:
        return render_template("activity.html", nodb=True, db=db_path(), **common)
    try:
        bans = active_bans(con)
        cutoff = now() - timedelta(days=ACTIVITY_DAYS)
        since = now() - timedelta(hours=24)
        logs, ok24, fail24, capped = [], 0, 0, False
        # Newest first. Old entries are skipped rather than ending the scan, so the list doesn't rely on rows
        # being stored in time order; the scan itself is bounded.
        cur = con.execute("SELECT time, successful, banned, username, auth_type, remote_ip FROM authentication_logs "
                          "ORDER BY id DESC LIMIT 50000")
        for r in cur:
            t = db_time(r["time"])
            if t and t < cutoff:
                continue
            if len(logs) >= ACTIVITY_MAX_ROWS:
                capped = True
                break
            logs.append({"time": t, "ok": bool(r["successful"]), "banned": bool(r["banned"]),
                         "user": r["username"], "method": r["auth_type"], "ip": r["remote_ip"] or ""})
            if t and t >= since:
                if r["successful"]:
                    ok24 += 1
                else:
                    fail24 += 1
    finally:
        con.close()
    return render_template("activity.html", bans=bans, logs=logs, ok24=ok24, fail24=fail24, logs_capped=capped,
                           **common)


@app.route("/activity/unban", methods=["POST"])
@login_required
def unban():
    kind = request.form.get("kind")
    ban_id = request.form.get("id", "")
    target = request.form.get("target", "")
    if kind not in ("user", "ip") or not ban_id.isdigit():
        abort(400)
    if not AUTHELIA_BIN:
        flash("authelia binary not available in this image.", "error")
        return redirect(url_for("activity"))
    r = subprocess.run([AUTHELIA_BIN, "storage", "bans", kind, "revoke", "--id", ban_id, "--config", CONFIG_FILE],
                       capture_output=True, text=True, timeout=30, env=CLI_ENV)
    if r.returncode == 0:
        audit("Unbanned " + ("user" if kind == "user" else "IP"), target)
        flash(f"Unbanned {'user' if kind == 'user' else 'IP'} {target}. They can sign in again.", "ok")
    else:
        flash(f"Unban failed: {cli_message(r.stdout + r.stderr)}", "error")
    back = request.form.get("back", "")
    if not back.startswith("/") or back.startswith("//"):
        back = url_for("activity")
    return redirect(back)


@app.route("/users/new", methods=["GET", "POST"])
@login_required
def user_new():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        all_users = load_users()
        err = None
        if not USERNAME_RE.match(name):
            err = "Username may contain letters, digits, . _ - (max 64), and may not start with -."
        elif name in all_users:
            err = "User already exists."
        else:
            err = validate_password(pw)
        if err:
            flash(err, "error")
        else:
            all_users[name] = {
                "disabled": False,
                "displayname": request.form.get("displayname", "").strip() or name,
                "password": ph.hash(pw),
                "email": request.form.get("email", "").strip(),
                "groups": parse_groups(request.form.get("groups")),
            }
            save_users(all_users)
            audit("User created", name, "groups: " + (", ".join(all_users[name]["groups"]) or "none"))
            return after_user_change(f"User '{name}' created.")
    return render_template("user_form.html", user=None, name="", page="users", **password_form_ctx())


@app.route("/users/<name>", methods=["GET", "POST"])
@login_required
def user_edit(name):
    all_users = load_users()
    if name not in all_users:
        abort(404)
    u = all_users[name]
    if request.method == "POST":
        action = request.form.get("action")
        if action == "delete":
            del all_users[name]
            save_users(all_users)
            audit("User deleted", name)
            return after_user_change(f"User '{name}' deleted.")
        if action == "password":
            pw = request.form.get("password", "")
            err = validate_password(pw)
            if err:   # stay on the user's page to try again
                flash(err, "error")
                return redirect(url_for("user_edit", name=name))
            u["password"] = ph.hash(pw)
            save_users(all_users)
            audit("Password set", name)
            return after_user_change(f"Password for '{name}' updated.")
        before = {k: u.get(k) for k in ("displayname", "email", "groups", "disabled")}
        u["displayname"] = request.form.get("displayname", "").strip() or name
        u["email"] = request.form.get("email", "").strip()
        u["groups"] = parse_groups(request.form.get("groups"))
        u["disabled"] = request.form.get("disabled") == "on"
        save_users(all_users)
        changes = []
        for k, label in (("displayname", "name"), ("email", "email"), ("groups", "groups"), ("disabled", "disabled")):
            if before[k] != u[k]:
                old, new = before[k], u[k]
                if k == "groups":
                    old, new = ", ".join(old or []) or "none", ", ".join(new or []) or "none"
                changes.append(f"{label}: {old} → {new}")
        if changes:
            audit("User updated", name, "; ".join(changes))
        if changes:
            return after_user_change(f"User '{name}' updated.")
        flash(f"No changes to '{name}'.", "ok")
        return redirect(url_for("users"))
    return render_template("user_form.html", user=u, name=name, page="users", **password_form_ctx())


@app.route("/users/<name>/reset2fa", methods=["POST"])
@login_required
def user_reset_2fa(name):
    """Remove a user's TOTP and WebAuthn registrations from Authelia's SQLite storage via the CLI."""
    if name not in load_users():
        abort(404)
    if not AUTHELIA_BIN:
        flash("authelia binary not available in this image.", "error")
        return redirect(url_for("user_edit", name=name))
    # "--" ends the options, so a name starting with "-" (possible in a hand-edited users file) stays a name
    cmds = [("TOTP", ["storage", "user", "totp", "delete"]),
            ("WebAuthn", ["storage", "user", "webauthn", "delete", "--all"])]
    msgs, failed = [], False
    for label, c in cmds:
        r = subprocess.run([AUTHELIA_BIN, *c, "--config", CONFIG_FILE, "--", name],
                           capture_output=True, text=True, timeout=30, env=CLI_ENV)
        out = cli_message(r.stdout + r.stderr)
        low = out.lower()
        if "schema outdated" in low and "version 0" in low:
            # Same cause for both commands: report it once, in plain words.
            flash("2FA reset for '%s' failed: Authelia's database has no tables yet. Authelia creates them the "
                  "first time it starts with this configuration; start Authelia once, then try again." % name, "error")
            return redirect(url_for("user_edit", name=name))
        # "nothing registered" is not a failure
        nothing = r.returncode != 0 and bool(re.search(r"not found|no rows|no (totp|webauthn)", low))
        bad = r.returncode != 0 and not nothing
        failed = failed or bad
        msgs.append(f"{label}: " + (out if bad else "nothing registered" if nothing else "removed"))
    duo_msg, duo_bad = reset_duo_device(name)
    if duo_msg:
        msgs.append("Duo: " + duo_msg)
        failed = failed or duo_bad
    audit("2FA reset" + (" (partly failed)" if failed else ""), name, " | ".join(msgs))
    flash("2FA reset for '%s'. %s" % (name, " | ".join(msgs)), "error" if failed else "ok")
    return redirect(url_for("user_edit", name=name))


def reset_duo_device(name):
    """Forget the Duo device and method `name` picked in Authelia, so Authelia asks again at the next sign-in.
    Returns (message, failed); message is "" when there's nothing to say (no Duo in use, nothing saved).

    Authelia's CLI has no Duo command, so this is the one place the app writes to Authelia's database itself.
    It is safe: it only removes a preference, never the user's Duo enrollment (that stays in Duo), so the user
    still has to approve on an enrolled device. A database backup is taken first, the delete is one row in a
    short transaction, and it waits for Authelia if Authelia is writing at that moment."""
    import sqlite3
    path = db_path()
    if not os.path.isfile(path):
        return "", False
    try:
        con = sqlite3.connect(path, timeout=30)
        try:
            row = con.execute("SELECT method FROM duo_devices WHERE username = ?", (name,)).fetchone()
        finally:
            con.close()
    except sqlite3.Error as e:
        if "no such table" in str(e):
            return "", False
        return f"not checked ({e})", True
    if not row:
        return ("nothing saved" if duo_configured() else ""), False
    try:
        backup, _ = make_db_backup()
    except Exception as e:
        return f"device choice not cleared, because the database backup failed first ({e})", True
    try:
        con = sqlite3.connect(path, timeout=30)
        try:
            with con:                                   # one transaction: commits, or rolls back on error
                con.execute("DELETE FROM duo_devices WHERE username = ?", (name,))
        finally:
            con.close()
    except sqlite3.Error as e:
        return f"device choice not cleared ({e}); nothing was changed", True
    return (f"device choice cleared; Authelia asks which device at the next sign-in "
            f"(database backed up first as {os.path.basename(backup)})"), False


def cli_message(text):
    """Authelia CLI output without colour codes and without the usage/help text it prints after an error."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text or "")
    text = re.split(r"\n\s*Usage:", text, maxsplit=1)[0].strip()
    return re.sub(r"^Error:\s*", "", text)


# ---------- configuration ----------
AUTHELIA_BIN = shutil.which("authelia")
# Authelia treats every AUTHELIA_* env var as a config key and warns about unknown ones,
# so hide this app's own settings from the CLI (real keys like AUTHELIA_STORAGE_* pass through).
_OWN_ENV = {"AUTHELIA_CONFIG_DIR", "AUTHELIA_CONFIG_FILE", "AUTHELIA_USERS_FILE",
            "AUTHELIA_CONTAINER", "AUTHELIA_DB_FILE", "AUTHELIA_URL"}
# The CLI doesn't need this app's own secrets.
_OWN_SECRETS = {"ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH", "SECRET_KEY", "ADMIN_TOTP_SECRET"}
CLI_ENV = {k: v for k, v in os.environ.items() if k not in _OWN_ENV | _OWN_SECRETS}


def authelia_validate(text):
    """Run `authelia validate-config` on text. Returns (ok, output) or (None, msg) if unavailable."""
    if not AUTHELIA_BIN:
        return None, "authelia binary not found in this image"
    fd, tmp = tempfile.mkstemp(suffix=".yml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        r = subprocess.run([AUTHELIA_BIN, "validate-config", "--config", tmp],
                           capture_output=True, text=True, timeout=30, env=CLI_ENV)
        out = re.sub(r"\x1b\[[0-9;]*m", "", (r.stdout + r.stderr))
        # drop the usage/help block the CLI prints after "Error: configuration validation failed"
        out = re.sub(r"\n\s*Usage:.*?(?=\n\s*Configuration |\Z)", "\n", out, flags=re.S).strip()
        return r.returncode == 0, out
    except Exception as e:
        return None, str(e)
    finally:
        os.path.exists(tmp) and os.remove(tmp)


def read_text(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def make_diff(old, new, old_name, new_name):
    """Unified diff as [(css_class, line)] for colouring in the templates; [] when identical."""
    out = []
    for line in difflib.unified_diff(old.splitlines(), new.splitlines(), old_name, new_name,
                                     lineterm="", n=3):
        if line.startswith(("+++", "---")):
            cls = "hdr"
        elif line.startswith("@@"):
            cls = "hunk"
        elif line.startswith("+"):
            cls = "add"
        elif line.startswith("-"):
            cls = "del"
        else:
            cls = ""
        out.append((cls, line))
    return out


@app.route("/config", methods=["GET", "POST"])
@login_required
def config():
    disk = read_text(CONFIG_FILE)
    disk_fp = fingerprint(disk)
    if request.method == "POST":
        text = request.form.get("content", "").replace("\r\n", "\n")
        action = request.form.get("action", "save")
        # Fingerprint of the file as it was when the page was first opened; kept across Validate/Show changes.
        base = request.form.get("base") or disk_fp
        overwrote = action == "overwrite"
        if overwrote:   # the user chose to replace a file that changed elsewhere
            base, action = disk_fp, "save"
        from_backup = os.path.basename(request.form.get("from_backup", ""))

        def page(**kw):
            return render_template("config.html", content=text, page="config", base=base, disk=disk,
                                   from_backup=from_backup, **kw)

        if action == "diff":
            d = make_diff(disk, text, "current", "edited")
            if not d:
                flash("No changes compared to the current file.", "ok")
            return page(diff=d)
        if action == "save" and base != disk_fp:
            flash("Not saved: configuration.yml was changed outside this page since you opened it. "
                  "Review the difference below, then load the current file or overwrite it.", "error")
            return page(conflict=True, diff=make_diff(disk, text, "on disk now", "your edits"))
        try:
            parsed = yaml.safe_load(text)
            if not isinstance(parsed, dict):
                raise ValueError("Top level of configuration must be a mapping.")
        except Exception as e:
            flash(f"Invalid YAML, not saved: {e}", "error")
            return page()
        ok, out = authelia_validate(text)
        if action == "validate":
            if ok is None:
                flash(f"Validation unavailable: {out}", "error")
            else:
                flash("Authelia validation passed." if ok else "Authelia validation failed.", "ok" if ok else "error")
            return page(vout=out)
        if ok is False and request.form.get("force") != "on":
            flash("Authelia validation failed, not saved. Fix the errors or tick 'Save anyway'.", "error")
            return page(vout=out, failed=True)
        bk = atomic_write(CONFIG_FILE, text)
        delta = [l for l in difflib.unified_diff(disk.splitlines(), text.splitlines(), lineterm="", n=0)
                 if not l.startswith(("---", "+++", "@@"))]
        added = sum(1 for l in delta if l.startswith("+"))
        removed = sum(1 for l in delta if l.startswith("-"))
        notes = [f"+{added} −{removed} lines"]
        if from_backup:
            notes.append("from backup " + from_backup)
        if overwrote:
            notes.append("overwrote a change made outside the editor")
        if ok is False:
            notes.append("saved although Authelia's validation failed")
        if bk:
            notes.append("previous version backed up as " + os.path.basename(bk))
        audit("Configuration saved", os.path.basename(CONFIG_FILE), "; ".join(notes))
        flash("Configuration saved (backup created). Restart Authelia to apply.", "ok")
        return redirect(url_for("config", saved=1))

    # "Open in editor" from a configuration backup: the backup's text as unsaved edits of the current file
    from_backup = request.args.get("from_backup", "")
    if from_backup:
        path = os.path.realpath(os.path.join(BACKUP_DIR, os.path.basename(from_backup)))
        if (os.path.dirname(path) != os.path.realpath(BACKUP_DIR) or not os.path.isfile(path)
                or not os.path.basename(path).startswith(os.path.basename(CONFIG_FILE) + ".")):
            abort(404)
        flash(f"Loaded {os.path.basename(path)} into the editor. It isn't saved yet: review the changes, "
              "then Validate & save to apply it.", "ok")
        return render_template("config.html", content=read_text(path), page="config", base=disk_fp, disk=disk,
                               from_backup=os.path.basename(path))
    return render_template("config.html", content=disk, page="config", saved=bool(request.args.get("saved")),
                           ondisk=True, base=disk_fp)


def fingerprint(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@app.route("/config/fingerprint")
@login_required
def config_fingerprint():
    """Polled by the editor to notice changes made elsewhere (e.g. over SSH) while the page is open."""
    resp = jsonify(fp=fingerprint(read_text(CONFIG_FILE)))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/restart", methods=["POST"])
@login_required
def restart():
    if not (AUTHELIA_CONTAINER or RESTART_FLAG_FILE):
        abort(404)
    # Back to the page the button was on, without ?saved=1 (so the restart prompt doesn't reappear).
    # ?restarting=<mode> makes the page show a live status card (see /restart/status and app.js).
    ref = urllib.parse.urlparse(request.referrer or "").path or url_for("config")
    if not ref.startswith("/") or ref.startswith("//"):
        ref = url_for("config")
    failed = None
    if AUTHELIA_CONTAINER:
        try:
            docker_restart()
        except Exception as e:
            failed = docker_error(e)
            print(f"Restart through the Docker API failed: {e}", flush=True)
            if not RESTART_FLAG_FILE:
                flash(f"Restart failed: {failed}", "error")
                return redirect(ref)
        else:
            audit("Restarted", AUTHELIA_CONTAINER, docker_via())
            return redirect(ref + "?restarting=socket")
    try:
        with open(RESTART_FLAG_FILE, "w") as fh:
            fh.write(now().isoformat() + "\n")
    except Exception as e:
        flash(f"Couldn't create the restart request file: {e}" + (f" (and the Docker API restart failed: {failed})" if failed else ""), "error")
        return redirect(ref)
    if failed:
        flash(f"Restart through the Docker API failed ({failed}), so the host service was asked instead.", "warn")
        audit("Restart requested", "Authelia", "flag file (Docker API failed)")
    else:
        audit("Restart requested", "Authelia", "flag file")
    return redirect(ref + "?restarting=flag")


def docker_via():
    return "socket proxy" if os.environ.get("DOCKER_HOST", "").startswith(("tcp://", "http://", "https://")) else "Docker socket"


def docker_restart():
    """Restart Authelia's container by name: POST /containers/<name>/restart (plus GET /version to pick the
    API version), so a socket proxy can allow exactly these two requests."""
    import docker
    client = docker.from_env(timeout=30)
    try:
        client.api.restart(AUTHELIA_CONTAINER, timeout=10)
    finally:
        client.close()


def docker_error(e):
    """A short, actionable reason for a failed Docker API restart."""
    text = str(e)
    code = getattr(getattr(e, "response", None), "status_code", None) or getattr(e, "status_code", None)
    if code == 404 or "No such container" in text:
        return f"no container named {AUTHELIA_CONTAINER!r} (check AUTHELIA_CONTAINER)"
    if code == 403 or " 403 " in text or "Forbidden" in text:
        return (f"the socket proxy refused it; allow GET /version and POST "
                f"/containers/{AUTHELIA_CONTAINER}/restart for this container")
    if "No such file" in text or "Permission denied" in text:
        return ("can't use the Docker socket; set DOCKER_HOST to a socket proxy, or mount "
                "/var/run/docker.sock with group_add")
    if "Connection" in text or "connect" in text or "Max retries" in text or "timed out" in text:
        return f"can't reach Docker at {os.environ.get('DOCKER_HOST') or 'the Docker socket'}"
    return text[:200]


def authelia_health():
    """'up' / 'down' from Authelia's /api/health, or None when AUTHELIA_URL is not set."""
    if not AUTHELIA_URL:
        return None
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

    def probe():
        with urllib.request.urlopen(AUTHELIA_URL + "/api/health", timeout=2) as r:
            return "up" if r.status == 200 else "down"
    # A hard limit: while Authelia's container is stopped, resolving its name can hang longer than
    # urlopen's timeout (DNS lookups aren't covered by it).
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(probe).result(timeout=2.5)
    except (FutureTimeout, Exception):
        return "down"
    finally:
        pool.shutdown(wait=False)


@app.route("/restart/status")
@login_required
def restart_status():
    """Polled by the page after a restart. flag: pending (host service hasn't picked it up) / done."""
    flag = None
    if RESTART_FLAG_FILE:
        flag = "pending" if os.path.exists(RESTART_FLAG_FILE) else "done"
    health = None if flag == "pending" else authelia_health()   # not needed until the host picked it up
    resp = jsonify(flag=flag, authelia=health, container=AUTHELIA_CONTAINER or "authelia")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/restart/withdraw", methods=["POST"])
@login_required
def restart_withdraw():
    """Remove a restart request the host service didn't pick up, so it can't restart Authelia later by
    surprise (for example when the service is fixed hours afterwards)."""
    if not RESTART_FLAG_FILE:
        return jsonify(ok=False, error="Flag-file restart isn't configured."), 404
    try:
        os.remove(RESTART_FLAG_FILE)
        removed = True
    except FileNotFoundError:
        removed = False   # picked up in the meantime
    if removed:
        audit("Restart request withdrawn", "Authelia", "not picked up by the host service")
    return jsonify(ok=True, withdrawn=removed)


# ---------- backups ----------
def db_path():
    """SQLite file: storage.local.path from configuration.yml, else AUTHELIA_DB_FILE, else /config/db.sqlite3."""
    p = None
    try:
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            p = ((yaml.safe_load(fh) or {}).get("storage") or {}).get("local", {}).get("path")
    except Exception:
        pass
    return p or os.environ.get("AUTHELIA_DB_FILE") or os.path.join(CONFIG_DIR, "db.sqlite3")


def is_db_backup(name):
    return name.startswith(os.path.basename(db_path()) + ".")


BACKUP_GROUPS = [("config", "Configuration", "configuration.yml backups"),
                 ("users", "Users", "users_database.yml backups"),
                 ("db", "Database", "SQLite database backups (download only)"),
                 ("other", "Other", "Unrecognised files in the backups folder")]


def backup_category(name):
    if is_db_backup(name):
        return "db"
    base = name.rsplit(".", 1)[0]
    if base == os.path.basename(CONFIG_FILE):
        return "config"
    if base == os.path.basename(USERS_FILE):
        return "users"
    return "other"


@app.route("/backups")
@login_required
def backups():
    files = sorted((f for f in glob.glob(os.path.join(BACKUP_DIR, "*")) if os.path.isfile(f)), reverse=True)
    by_cat = {key: [] for key, _, _ in BACKUP_GROUPS}
    for f in files:
        n = os.path.basename(f)
        by_cat[backup_category(n)].append({"name": n, "size": os.path.getsize(f), "db": is_db_backup(n)})
    groups = [{"key": k, "title": t, "hint": h, "items": by_cat[k]}
              for k, t, h in BACKUP_GROUPS if by_cat[k] or k != "other"]
    at, keep, source = db_backup_schedule()
    return render_template("backups.html", groups=groups, page="backups", db_file=db_path(),
                           imported=bool(request.args.get("imported")), restored=bool(request.args.get("restored")),
                           db_exists=os.path.isfile(db_path()), db_auto=at, db_keep=keep, db_source=source,
                           db_time_value="%02d:%02d" % (at or ENV_DB_BACKUP_AT or (3, 0)),
                           db_next=next_db_backup(), db_last=latest_db_backup_time(), db_state=db_backup_state)


@app.route("/backups/schedule", methods=["POST"])
@login_required
def backup_schedule():
    """Save the automatic database backup schedule (overrides DB_BACKUP_TIME / DB_BACKUP_KEEP)."""
    if request.form.get("reset"):
        data = load_settings()
        data.pop("db_backup", None)
        save_settings(data)
        at, keep, _ = db_backup_schedule()
        audit("Backup schedule reset", "database", "back to the compose settings")
        flash("Backup schedule reset to the settings in the compose file.", "ok")
        return redirect(url_for("backups"))
    enabled = request.form.get("enabled") == "on"
    at = _parse_time(request.form.get("time"))
    try:
        keep = int(request.form.get("keep", ""))
    except ValueError:
        keep = 0
    if enabled and not at:
        flash("Enter the time as HH:MM, for example 03:00.", "error")
        return redirect(url_for("backups"))
    if not 1 <= keep <= 100:
        flash("Keep between 1 and 100 database backups.", "error")
        return redirect(url_for("backups"))
    data = load_settings()
    data["db_backup"] = {"time": "%02d:%02d" % at if enabled else "off", "keep": keep}
    save_settings(data)
    detail = (f"daily at {data['db_backup']['time']}" if enabled else "automatic off") + f", keep {keep}"
    audit("Backup schedule changed", "database", detail)
    flash("Backup schedule saved: " + (f"daily at {data['db_backup']['time']}" if enabled
                                       else "automatic backups off") + f", keeping the last {keep}.", "ok")
    return redirect(url_for("backups"))


@app.route("/backups/new-db", methods=["POST"])
@login_required
def backup_db():
    src = db_path()
    if not os.path.isfile(src):
        flash(f"Database not found at {src}. Check storage.local.path and the /config mount.", "error")
        return redirect(url_for("backups"))
    try:
        dest, method = make_db_backup()
    except Exception as e:
        flash(f"Database backup failed: {e}", "error")
        return redirect(url_for("backups"))
    audit("Database backed up", os.path.basename(dest), method)
    flash(f"Database backed up as {os.path.basename(dest)} ({method}).", "ok")
    return redirect(url_for("backups"))


def make_db_backup():
    """Back up Authelia's SQLite database into the backups folder; keeps the newest N (the backup schedule).
    Returns (path, method). Raises on failure (nothing half-written is left behind)."""
    src = db_path()
    if not os.path.isfile(src):
        raise FileNotFoundError(f"database not found at {src}")
    os.makedirs(BACKUP_DIR, exist_ok=True)
    base = os.path.basename(src)
    dest = backup_name(base)
    try:
        try:
            import sqlite3
            s = sqlite3.connect(src, timeout=30)
            d = sqlite3.connect(dest)
            try:
                s.backup(d)  # online backup: consistent even while Authelia is running
            finally:
                d.close()
                s.close()
            method = "SQLite online backup"
        except ImportError:
            shutil.copy2(src, dest)
            method = "file copy (sqlite3 module unavailable; stop Authelia first for a guaranteed-consistent copy)"
        os.chmod(dest, 0o600)  # contains 2FA secrets
    except Exception:
        if os.path.exists(dest):
            os.remove(dest)
        raise
    for old in sorted(glob.glob(os.path.join(BACKUP_DIR, base + ".*")))[:-db_backup_schedule()[1]]:
        os.remove(old)
    return dest, method


# ---- automatic daily database backup ----
# Defaults from DB_BACKUP_TIME (HH:MM in TZ, default 03:00, or "off") and DB_BACKUP_KEEP (default 7);
# a schedule saved on the Backups page (admin_settings.json in the Authelia folder) takes precedence.
SETTINGS_FILE = os.environ.get("ADMIN_SETTINGS_FILE") or os.path.join(CONFIG_DIR, "admin_settings.json")
_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def _parse_time(value):
    m = _TIME_RE.match(str(value or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


_env_time = os.environ.get("DB_BACKUP_TIME", "03:00").strip().lower()
ENV_DB_BACKUP_AT = _parse_time(_env_time)
if _env_time not in ("off", "false", "") and not ENV_DB_BACKUP_AT:
    print(f"WARNING: invalid DB_BACKUP_TIME {_env_time!r} (use HH:MM or off); automatic database backups are off",
          flush=True)
try:
    ENV_DB_BACKUP_KEEP = max(1, int(os.environ.get("DB_BACKUP_KEEP", "7")))
except ValueError:
    ENV_DB_BACKUP_KEEP = 7
db_backup_state = {"last": None, "error": None}   # last automatic run (datetime) / last error message


def load_settings():
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(SETTINGS_FILE) or ".", prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, SETTINGS_FILE)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def db_backup_schedule():
    """(time (h, m) or None when off, number kept, where it comes from: 'page' or 'env')."""
    s = load_settings().get("db_backup")
    if isinstance(s, dict):
        at = None if s.get("time") == "off" else _parse_time(s.get("time"))
        try:
            keep = max(1, min(100, int(s.get("keep", ENV_DB_BACKUP_KEEP))))
        except (TypeError, ValueError):
            keep = ENV_DB_BACKUP_KEEP
        if at or s.get("time") == "off":
            return at, keep, "page"
    return ENV_DB_BACKUP_AT, ENV_DB_BACKUP_KEEP, "env"


def latest_db_backup_time():
    base = os.path.basename(db_path())
    times = [backup_time(os.path.basename(f)) for f in glob.glob(os.path.join(BACKUP_DIR, base + ".*"))]
    times = [t for t in times if t]
    return max(times) if times else None


def next_db_backup():
    at = db_backup_schedule()[0]
    if not at:
        return None
    n = now()
    t = n.replace(hour=at[0], minute=at[1], second=0, microsecond=0)
    return t if t > n else t + timedelta(days=1)


def _run_db_backup():
    if not os.path.isfile(db_path()):
        return   # Authelia hasn't created its database (yet)
    try:
        dest, method = make_db_backup()
        db_backup_state.update(last=now(), error=None)
        audit("Database backed up (automatic)", os.path.basename(dest), method)
    except Exception as e:
        db_backup_state.update(last=now(), error=str(e))
        app.logger.exception("Automatic database backup failed")
        audit("Database backup failed (automatic)", os.path.basename(db_path()), str(e))


def _db_backup_loop():
    """Re-reads the schedule every 20 seconds, so a change on the Backups page applies right away."""
    time.sleep(120)   # let the app start first
    # catch up after downtime: automatic backups are on and the last database backup is over a day old
    last = latest_db_backup_time()
    if db_backup_schedule()[0] and (last is None or now() - last > timedelta(hours=25)):
        _run_db_backup()
    done_for = None
    while True:
        time.sleep(20)
        at = db_backup_schedule()[0]
        if not at:
            continue
        n = now()
        slot = n.replace(hour=at[0], minute=at[1], second=0, microsecond=0)
        # within 5 minutes after the scheduled time (a busy or briefly suspended host may wake up late)
        if timedelta(0) <= n - slot < timedelta(minutes=5) and done_for != slot:
            done_for = slot
            _run_db_backup()


threading.Thread(target=_db_backup_loop, name="db-backup", daemon=True).start()


# ---------- export / import of the whole Authelia folder ----------
def export_parts():
    """(name in the zip, path on disk) for everything an export contains, if it exists."""
    parts = [(os.path.basename(CONFIG_FILE), CONFIG_FILE), (os.path.basename(USERS_FILE), USERS_FILE),
             (os.path.basename(PASSKEY_FILE), PASSKEY_FILE), (os.path.basename(SETTINGS_FILE), SETTINGS_FILE),
             (os.path.basename(AUDIT_FILE), AUDIT_FILE),
             (os.path.basename(AUDIT_FILE) + ".1", AUDIT_FILE + ".1")]
    return [(n, p) for n, p in parts if os.path.isfile(p)]


@app.route("/backups/export")
@login_required
def export_zip():
    import io
    import sqlite3
    import zipfile
    with_backups = request.args.get("backups") == "1"
    buf = io.BytesIO()
    names, skipped = [], []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path in export_parts():
            try:
                with open(path, "rb") as fh:   # an unreadable file is skipped (and listed), not fatal
                    z.writestr(name, fh.read())
                names.append(name)
            except OSError as e:
                skipped.append(f"{name} ({e.strerror or e})")
        db = db_path()
        if os.path.isfile(db):   # consistent copy, safe while Authelia is running
            fd, tmp = tempfile.mkstemp(suffix=".sqlite3")
            os.close(fd)
            try:
                s, d = sqlite3.connect(db, timeout=30), sqlite3.connect(tmp)
                try:
                    s.backup(d)
                finally:
                    d.close()
                    s.close()
                z.write(tmp, os.path.basename(db))
                names.append(os.path.basename(db))
            finally:
                os.remove(tmp)
        if with_backups and os.path.isdir(BACKUP_DIR):
            for f in sorted(glob.glob(os.path.join(BACKUP_DIR, "*"))):
                if os.path.isfile(f):
                    try:
                        with open(f, "rb") as fh:
                            z.writestr("backups/" + os.path.basename(f), fh.read())
                    except OSError as e:
                        skipped.append(f"backups/{os.path.basename(f)} ({e.strerror or e})")
        z.writestr("manifest.json", json.dumps({
            "app": "authelia-admin", "exported": now().isoformat(timespec="seconds"),
            "authelia": authelia_version(), "files": names, "skipped": skipped,
            "backups_included": with_backups}, indent=2))
    audit("Exported", "Authelia folder", ", ".join(names) + (" + backups" if with_backups else "")
          + ("; skipped (unreadable): " + ", ".join(skipped) if skipped else ""))
    resp = make_response(buf.getvalue())
    resp.headers["Content-Type"] = "application/zip"
    resp.headers["Content-Disposition"] = f'attachment; filename="authelia-export-{now().strftime("%Y%m%d-%H%M")}.zip"'
    return resp


IMPORT_KINDS = {"config": "configuration.yml", "users": "users_database.yml", "db": "database",
                "passkeys": "admin passkeys"}
IMPORT_TEXT_LIMIT = 5 * 1024 * 1024      # unpacked size limits for files in an imported zip
IMPORT_DB_LIMIT = 200 * 1024 * 1024


@app.route("/backups/import", methods=["POST"])
@login_required
def import_zip():
    import sqlite3
    import zipfile

    up = request.files.get("archive")
    chosen = set(request.form.getlist("parts")) & set(IMPORT_KINDS)
    force = request.form.get("force") == "on"
    back = redirect(url_for("backups"))
    if not up or not up.filename:
        flash("Choose an export zip to import.", "error")
        return back
    if not chosen:
        flash("Choose at least one part to import.", "error")
        return back
    try:
        z = zipfile.ZipFile(up.stream)
    except zipfile.BadZipFile:
        flash("That file isn't a zip archive.", "error")
        return back
    # Find the files by name, at the top of the zip or inside one folder; nothing else is read
    wanted = {"config": os.path.basename(CONFIG_FILE), "users": os.path.basename(USERS_FILE),
              "db": os.path.basename(db_path()), "passkeys": os.path.basename(PASSKEY_FILE)}
    found = {}
    for info in z.infolist():
        parts = info.filename.replace("\\", "/").strip("/").split("/")
        if info.is_dir() or len(parts) > 2 or (len(parts) == 2 and parts[0] == "backups"):
            continue
        for kind, name in wanted.items():
            if parts[-1] == name and kind not in found:
                found[kind] = info
    todo = [k for k in IMPORT_KINDS if k in chosen and k in found]
    missing = [IMPORT_KINDS[k] for k in IMPORT_KINDS if k in chosen and k not in found]
    if not todo:
        flash("The zip doesn't contain the chosen parts (" + ", ".join(missing) + ").", "error")
        return back
    # Unpack with a size cap, reading in chunks so a zip bomb (or a zip that lies about its sizes) can't fill memory
    data = {}
    for k in todo:
        limit = IMPORT_DB_LIMIT if k == "db" else IMPORT_TEXT_LIMIT
        if found[k].file_size > limit:
            data = None
        else:
            chunks, size = [], 0
            with z.open(found[k]) as fh:
                while chunk := fh.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        data = None
                        break
                    chunks.append(chunk)
            if data is not None:
                data[k] = b"".join(chunks)
        if data is None:
            flash(f"Not imported: {IMPORT_KINDS[k]} in the zip is larger than {limit // (1024 * 1024)} MB "
                  "when unpacked.", "error")
            return back

    # check everything before changing anything
    try:
        if "config" in data:
            text = data["config"].decode("utf-8")
            if not isinstance(yaml.safe_load(text), dict):
                raise ValueError("configuration.yml: the top level must be a mapping")
            ok, out = authelia_validate(text)
            if ok is False and not force:
                flash("Not imported: the configuration in the zip fails Authelia's validation. Tick 'Import "
                      "anyway' to import it regardless. " + out.split("\n\n")[0][:600], "error")
                return back
        if "users" in data:
            u = yaml.safe_load(data["users"].decode("utf-8"))
            if not isinstance(u, dict) or not isinstance(u.get("users"), dict):
                raise ValueError("users_database.yml: no 'users' section")
        if "passkeys" in data and not isinstance(json.loads(data["passkeys"].decode("utf-8")), list):
            raise ValueError("admin passkeys: not a list")
        if "db" in data and not data["db"].startswith(b"SQLite format 3\x00"):
            raise ValueError("database: not an SQLite database")
    except (ValueError, UnicodeDecodeError, yaml.YAMLError) as e:
        flash(f"Not imported: {e}.", "error")
        return back

    # apply; every file is backed up before it's replaced
    done = []
    if "config" in data:
        atomic_write(CONFIG_FILE, data["config"].decode("utf-8"))
        done.append(IMPORT_KINDS["config"])
    if "users" in data:
        atomic_write(USERS_FILE, data["users"].decode("utf-8"))
        done.append(IMPORT_KINDS["users"])
    if "passkeys" in data:
        backup(PASSKEY_FILE)
        save_passkeys(json.loads(data["passkeys"].decode("utf-8")))
        done.append(IMPORT_KINDS["passkeys"])
    if "db" in data:
        if os.path.isfile(db_path()):
            make_db_backup()
        fd, tmp = tempfile.mkstemp(suffix=".sqlite3")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data["db"])
            s, d = sqlite3.connect(tmp), sqlite3.connect(db_path(), timeout=30)
            try:
                s.backup(d)   # writes into the live database safely, page by page
            finally:
                d.close()
                s.close()
        finally:
            os.remove(tmp)
        done.append(IMPORT_KINDS["db"])
    audit("Imported", up.filename[:100], ", ".join(done) + ("; validation skipped" if force else ""))
    note = " Not in the zip: " + ", ".join(missing) + "." if missing else ""
    flash("Imported " + ", ".join(done) + " (the previous versions were backed up)." + note, "ok")
    # Authelia only needs a restart for what it reads: configuration, users, database (not the admin passkeys)
    if {"config", "users", "db"} & set(data):
        return redirect(url_for("backups", imported=1))
    return back


@app.route("/backups/<name>/download")
@login_required
def backup_download(name):
    path = os.path.realpath(os.path.join(BACKUP_DIR, name))
    if os.path.dirname(path) != os.path.realpath(BACKUP_DIR) or not os.path.isfile(path):
        abort(404)
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)


@app.route("/backups/<name>", methods=["GET", "POST"])
@login_required
def backup_view(name):
    path = os.path.realpath(os.path.join(BACKUP_DIR, name))
    if os.path.dirname(path) != os.path.realpath(BACKUP_DIR) or not os.path.isfile(path):
        abort(404)
    if is_db_backup(name):  # binary file: download only, restore is manual
        return redirect(url_for("backups"))
    with open(path, encoding="utf-8") as fh:
        content = fh.read()
    base = name.rsplit(".", 1)[0]
    target = CONFIG_FILE if base == os.path.basename(CONFIG_FILE) else USERS_FILE if base == os.path.basename(USERS_FILE) else None
    if request.method == "POST":
        if not target:
            abort(400)
        atomic_write(target, content)
        audit("Backup restored", base, "from " + name)
        flash(f"Restored {base} from {name}.", "ok")
        # Authelia still runs with the old file: offer a restart, unless it reloads the users file by itself
        if target == USERS_FILE and users_watched():
            return redirect(url_for("backups"))
        return redirect(url_for("backups", restored=1))
    # What a restore would change: current file -> this backup.
    diff = make_diff(read_text(target), content, "current", name) if target else []
    return render_template("backup_view.html", name=name, content=content, page="backups", diff=diff,
                           is_config=target == CONFIG_FILE)


@app.route("/backups/<name>/delete", methods=["POST"])
@login_required
def backup_delete(name):
    path = os.path.realpath(os.path.join(BACKUP_DIR, name))
    if os.path.dirname(path) != os.path.realpath(BACKUP_DIR) or not os.path.isfile(path):
        abort(404)
    os.remove(path)
    audit("Backup deleted", name)
    flash(f"Backup {name} deleted.", "ok")
    return redirect(url_for("backups"))


@app.errorhandler(OSError)
def file_error(e):
    """A file couldn't be read or written (usually folder permissions): explain it instead of a bare 500.
    Nothing is half-written: backups are taken first and files are replaced atomically."""
    app.logger.exception("File error on %s %s", request.method, request.path)
    where = getattr(e, "filename", None) or "a file"
    reason = e.strerror or str(e)
    hint = ""
    if isinstance(e, PermissionError):
        hint = (" Check that the container's user (%d:%d) can write the Authelia folder and its backups "
                "folder, for example with: sudo chown -R %d:%d <your Authelia folder>"
                % (os.getuid(), os.getgid(), os.getuid(), os.getgid()))
    msg = f"Nothing was changed: couldn't access {where} ({reason}).{hint}"
    if request.is_json or request.headers.get("X-CSRF-Token"):
        return jsonify(ok=False, error=msg), 500
    if request.method == "GET":   # a page couldn't load: show the reason (a redirect could loop)
        return render_template("error.html", message=msg, page=None), 500
    flash(msg, "error")
    # back to the page the action came from (a config edit is kept in the browser and offered for restore)
    back = urllib.parse.urlparse(request.referrer or "").path
    if not back.startswith("/") or back.startswith("//"):
        back = url_for("users")
    return redirect(back)


@app.after_request
def headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                                               "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    return resp
