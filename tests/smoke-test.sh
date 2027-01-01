#!/usr/bin/env bash
# Smoke test for an Authelia Admin image: starts it with the sample data in tests/fixtures, signs in, opens
# every page and tries the main actions. Exits non-zero if anything fails, so CI publishes only images
# that pass (see .github/workflows/docker.yml).
#
#   tests/smoke-test.sh <image>          e.g. tests/smoke-test.sh authelia-admin:test
#
# Needs docker, curl and openssl. Works on Linux and in Git Bash on Windows (Docker Desktop).
set -uo pipefail

IMAGE="${1:?usage: tests/smoke-test.sh <image>}"
PORT="${PORT:-18099}"
NAME="aa-smoke-$$"
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="$(mktemp -d)"          # mounted as /config
WORK="$(mktemp -d)"          # cookie jar and responses (not mounted)
B="http://127.0.0.1:${PORT}"
JAR="$WORK/cookies"
FAILED=0
PASSED=0

cp "$HERE"/fixtures/* "$DATA"/
chmod -R a+rwX "$DATA"
ADMIN_PW="smoke-$(openssl rand -hex 8)"

NAME2="$NAME-files"          # second container: secrets from *_FILE variables
SECRETS="$(mktemp -d)"       # mounted as /run/secrets in it

cleanup() {
  if [ "$FAILED" -gt 0 ]; then
    echo "---- container log (last 40 lines) ----"
    docker logs "$NAME" 2>&1 | tail -40
  fi
  docker rm -f "$NAME" "$NAME2" >/dev/null 2>&1
  rm -rf "$DATA" "$WORK" "$SECRETS"
}
trap cleanup EXIT

ok()   { PASSED=$((PASSED + 1)); echo "  ok    $1"; }
fail() { FAILED=$((FAILED + 1)); echo "  FAIL  $1"; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else fail "$name"; fi; }

# On Git Bash, Docker Desktop needs a Windows path for the bind mount
MOUNT="$DATA"
if command -v cygpath >/dev/null 2>&1; then MOUNT="$(cygpath -w "$DATA")"; fi

echo "Starting $IMAGE"
# Hardened as recommended in docker-compose.yml, so a change that writes outside /config or /tmp fails here
MSYS_NO_PATHCONV=1 docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -e ADMIN_USER=admin -e ADMIN_PASSWORD="$ADMIN_PW" -e SECRET_KEY="$(openssl rand -hex 32)" \
  -e COOKIE_SECURE=false -e TZ=Asia/Jerusalem -v "$MOUNT:/config" "$IMAGE" >/dev/null || { echo "docker run failed"; exit 1; }

up=0
for _ in $(seq 1 40); do
  if curl -fs "$B/healthz" >/dev/null 2>&1; then up=1; break; fi
  sleep 0.5
done
check "container starts and /healthz answers" [ "$up" = 1 ]
[ "$up" = 1 ] || exit 1

# Browsers fetch the app manifest without cookies; it must not redirect to the sign-in page
check "app manifest is served without signing in" bash -c \
  "curl -fs -o /dev/null -w '%{http_code} %{content_type}' '$B/static/manifest.webmanifest' | grep -q '^200 application/manifest+json'"

# helpers: GET/POST with the session cookie; the last response body is in $WORK/body, final URL in $WORK/url
get()  { curl -s -L -b "$JAR" -c "$JAR" -o "$WORK/body" -w '%{url_effective} %{http_code}' "$B$1" > "$WORK/url"; }
post() { local path="$1"; shift; curl -s -L -b "$JAR" -c "$JAR" -o "$WORK/body" -w '%{url_effective} %{http_code}' "$@" "$B$path" > "$WORK/url"; }
csrf() { grep -o 'name="csrf" value="[^"]*"' "$WORK/body" | head -1 | sed 's/.*value="//; s/"$//'; }
body_has() { grep -q -- "$1" "$WORK/body"; }
landed_on() { [ "$(awk '{print $1}' "$WORK/url" | sed -E 's#^https?://[^/]+##')" = "$1" ]; }   # exact path (and query)
status_is() { awk '{print $2}' "$WORK/url" | grep -qx -- "$1"; }

echo "Sign-in"
get /login
check "without passkeys the sign-in page is the plain password form" bash -c "grep -q 'name=\"password\"' '$WORK/body' && \
  grep -q 'data-csrf=' '$WORK/body' && ! grep -qE 'data-signin-choice|data-pk-login' '$WORK/body'"
T="$(csrf)"
post /login --data-urlencode "csrf=$T" --data-urlencode "username=admin" --data-urlencode "password=wrong-password"
check "wrong password is refused" body_has "Invalid credentials"
get /login
T="$(csrf)"
post /login --data-urlencode "csrf=$T" --data-urlencode "username=admin" --data-urlencode "password=$ADMIN_PW"
check "sign-in lands on the dashboard" body_has "<h1>Dashboard</h1>"

echo "Pages"
for page in "/users|Users" "/users/alice|Edit alice" "/config|configuration.yml" "/activity|Admin actions" \
            "/backups|Backups" "/security|Security"; do
  path="${page%%|*}"; marker="${page#*|}"
  get "$path"
  check "$path opens" bash -c "awk '{print \$2}' '$WORK/url' | grep -qx 200 && grep -q -- '$marker' '$WORK/body'"
done

echo "Editor files"
check "editor bundle is served" bash -c "[ \$(curl -s -b '$JAR' '$B/static/editor.js' | wc -c) -gt 100000 ]"
check "Authelia schema is served" bash -c "curl -s -b '$JAR' '$B/static/config-schema.json' | grep -q '\$defs'"

echo "Checks against the built-in Authelia CLI"
CFG="$(cat "$DATA/configuration.yml")"
get /dashboard/status
check "dashboard status: configuration valid" body_has '"config_ok":true'
get /config
T="$(csrf)"
BASE="$(grep -o 'name="base" value="[^"]*"' "$WORK/body" | sed 's/.*value="//; s/"$//')"
post /config --data-urlencode "csrf=$T" --data-urlencode "action=validate" --data-urlencode "base=$BASE" \
     --data-urlencode "content=$CFG"
check "Validate only passes for the sample configuration" body_has "Authelia validation passed"

echo "Changes"
post /config --data-urlencode "csrf=$T" --data-urlencode "action=save" --data-urlencode "base=$BASE" \
     --data-urlencode "content=$CFG"
check "saving the configuration works" landed_on "/config?saved=1"
check "a configuration backup was taken" bash -c "ls '$DATA'/backups/configuration.yml.* >/dev/null 2>&1"
get /users/alice
T="$(csrf)"
post /users/alice --data-urlencode "csrf=$T" --data-urlencode "displayname=Alice Changed" \
     --data-urlencode "email=alice@example.com" --data-urlencode "groups=admins"
check "saving a user returns to the Users list" landed_on "/users?changed=1"
check "the Users list offers an Authelia restart (users file not watched)" body_has "Users changed"
check "the user change is in users_database.yml" grep -q "Alice Changed" "$DATA/users_database.yml"
OLD_HASH="$(grep -A6 '^  bob:' "$DATA/users_database.yml" | grep password)"
get /users/bob
T="$(csrf)"
post /users/bob --data-urlencode "csrf=$T" --data-urlencode "action=password" --data-urlencode "password=New-smoke-pw-123"
NEW_HASH="$(grep -A6 '^  bob:' "$DATA/users_database.yml" | grep password)"
check "setting a password stores a new argon2id hash" bash -c "[ '$OLD_HASH' != '$NEW_HASH' ] && echo '$NEW_HASH' | grep -q 'argon2id'"
# restoring one backup: Authelia still runs with the old file, so the Backups page offers a restart
restore_newest() {  # $1: file name; restores its newest backup
  local b; b="$(ls -t "$DATA/backups" | grep "^$1\." | head -1)"
  get "/backups/$b"; T="$(csrf)"
  post "/backups/$b" --data-urlencode "csrf=$T"
}
restart_offered() { landed_on "/backups?restored=1" && body_has "Backup restored" && body_has "to apply the restored file"; }
cp "$DATA/configuration.yml" "$WORK/cfg-before-restore"
restore_newest configuration.yml
check "restoring a configuration backup offers an Authelia restart" restart_offered
cat "$WORK/cfg-before-restore" > "$DATA/configuration.yml"
restore_newest users_database.yml
check "restoring a users backup offers an Authelia restart (users file not watched)" restart_offered
# with authentication_backend.file.watch: true Authelia reloads the file itself, so no restart prompt
awk '{print} /^    path: \/config\/users_database.yml/ {print "    watch: true"}' "$DATA/configuration.yml" \
  > "$WORK/cfg" && cat "$WORK/cfg" > "$DATA/configuration.yml"
get /users/alice
T="$(csrf)"
post /users/alice --data-urlencode "csrf=$T" --data-urlencode "displayname=Alice Watched" \
     --data-urlencode "email=alice@example.com" --data-urlencode "groups=admins"
no_prompt() { landed_on "/users" && ! body_has "Users changed"; }
check "no restart prompt when Authelia watches the users file" no_prompt
restore_newest users_database.yml
no_restore_prompt() { landed_on "/backups" && body_has "Restored users_database.yml" && ! body_has "Backup restored"; }
check "no restart prompt after a users restore either, when Authelia watches the file" no_restore_prompt
get /users/new
T="$(csrf)"
post /users/new --data-urlencode "csrf=$T" --data-urlencode "username=-all" --data-urlencode "password=Smoke-pw-12345" \
     --data-urlencode "displayname=Dash" --data-urlencode "email=dash@example.com"
check "a username starting with - is refused" bash -c "body_has() { grep -q -- \"\$1\" '$WORK/body'; }; \
  body_has 'may not start with' && ! grep -q -- '^  -all:' '$DATA/users_database.yml'"
# Authelia's password_policy also applies to passwords set here
set_bob_pw() {
  get /users/bob; T="$(csrf)"
  post /users/bob --data-urlencode "csrf=$T" --data-urlencode "action=password" --data-urlencode "password=$1"
}
cp "$DATA/configuration.yml" "$WORK/cfg-before-policy"
printf 'password_policy:\n  standard:\n    enabled: true\n    min_length: 10\n    require_number: true\n    require_special: true\n' \
  >> "$DATA/configuration.yml"
set_bob_pw "Long enough password"
check "the standard password policy refuses a password without a number or special character (a space isn't special)" \
  bash -c "grep -q 'needs a number, a special character' '$WORK/body'"
check "the password field's minlength follows the policy" grep -q 'minlength="10"' "$WORK/body"
cat "$WORK/cfg-before-policy" > "$DATA/configuration.yml"
printf 'password_policy:\n  zxcvbn:\n    enabled: true\n    min_score: 4\n' >> "$DATA/configuration.yml"
BEFORE_PW="$(grep -A6 '^  bob:' "$DATA/users_database.yml" | grep password)"
set_bob_pw "Password1!"
check "the zxcvbn policy refuses a weak password" bash -c "grep -q 'too weak' '$WORK/body' && \
  [ \"\$(grep -A6 '^  bob:' '$DATA/users_database.yml' | grep password)\" = '$BEFORE_PW' ]"
set_bob_pw "vX7#qL2m!Rt9@wZp4Kd"
check "the zxcvbn policy accepts a strong password" landed_on "/users"
cat "$WORK/cfg-before-policy" > "$DATA/configuration.yml"
printf 'password_policy:\n  zxcvbn:\n    enabled: true\n    min_score: 0\n' >> "$DATA/configuration.yml"
set_bob_pw "password123"
check "zxcvbn min_score 0 means Authelia's default of 3" bash -c "grep -q 'policy needs 3' '$WORK/body'"
printf 'not: [valid yaml\n' >> "$DATA/configuration.yml"
set_bob_pw "vX7#qL2m!Rt9@wZp4Kd"
check "an unreadable configuration.yml refuses the password instead of skipping the policy" \
  bash -c "grep -q 't be read, so Authelia' '$WORK/body'"
cat "$WORK/cfg-before-policy" > "$DATA/configuration.yml"

echo "Reset 2FA"
CFG="--config=/config/configuration.yml"   # before any "--", after which everything is a name
cli() { MSYS_NO_PATHCONV=1 docker exec "$NAME" /usr/local/bin/authelia "$@"; }
cli storage migrate up "$CFG" >/dev/null 2>&1
# a hand-edited user whose name starts with "-": the CLI must get it as a name, not an option
cp "$DATA/users_database.yml" "$WORK/users-before-dash"
printf '  -dash:\n    disabled: false\n    displayname: Dash\n    email: dash@example.com\n    groups: []\n    password: x\n' \
  >> "$DATA/users_database.yml"
reset_2fa() {
  cli storage user totp generate "$CFG" -- "$1" >/dev/null 2>&1
  get "/users/$1"; T="$(csrf)"
  post "/users/$1/reset2fa" --data-urlencode "csrf=$T"
}
reset_2fa bob
check "Reset 2FA removes a registered TOTP" body_has "TOTP: removed"
check "Reset 2FA then finds nothing left" bash -c "! MSYS_NO_PATHCONV=1 docker exec '$NAME' /usr/local/bin/authelia \
  storage user totp delete '$CFG' bob >/dev/null 2>&1"
reset_2fa -dash
check "Reset 2FA works for a name starting with -" body_has "TOTP: removed"
cat "$WORK/users-before-dash" > "$DATA/users_database.yml"
# Duo Push: alice picked a Duo device in Authelia; the app shows it and Reset 2FA forgets the choice
cp "$DATA/configuration.yml" "$WORK/cfg-before-duo"
printf 'duo_api:\n  hostname: api-123456.duosecurity.com\n  integration_key: DIXXXXXXXXXXXXXXXXXX\n  secret_key: smoke-test-not-a-real-duo-secret\n' \
  >> "$DATA/configuration.yml"
docker exec "$NAME" python -c "import sqlite3; c = sqlite3.connect('/config/db.sqlite3'); \
c.execute(\"INSERT INTO duo_devices (username, device, method) VALUES ('alice', 'DPXXXXXXXXXXXXXXXXXX', 'push')\"); c.commit()"
duo_rows() { docker exec "$NAME" python -c "import sqlite3; \
print(sqlite3.connect('/config/db.sqlite3').execute(\"SELECT COUNT(*) FROM duo_devices WHERE username = 'alice'\").fetchone()[0])"; }
get /users
check "the Users page shows Duo as a 2FA method" body_has 'title="Duo, method: push"'
get /
check "the dashboard shows Duo Push as configured, linking to the duo_api section" body_has "/config#duo_api"
get /users/alice; T="$(csrf)"
post /users/alice/reset2fa --data-urlencode "csrf=$T"
check "Reset 2FA forgets the Duo device choice, after a database backup" bash -c \
  "grep -q 'device choice cleared' '$WORK/body' && grep -q 'backed up first as' '$WORK/body'"
check "the Duo row is gone from Authelia's database" [ "$(duo_rows)" = 0 ]
cat "$WORK/cfg-before-duo" > "$DATA/configuration.yml"
check "actions are recorded in the admin log" bash -c "grep -q 'Configuration saved' '$DATA/admin_audit.log' && grep -q 'Password set' '$DATA/admin_audit.log'"

echo "Security"
curl -s -D "$WORK/headers" -o /dev/null "$B/login"
check "security headers are sent" bash -c "grep -qi '^referrer-policy: same-origin' '$WORK/headers' && \
  grep -i '^content-security-policy:' '$WORK/headers' | grep -q \"frame-ancestors 'none'\""
# a zip whose users_database.yml unpacks to 6 MB (over the 5 MB limit); built with the image's own Python
docker exec "$NAME" python -c "import io, sys, zipfile; b = io.BytesIO(); z = zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED); \
z.writestr('users_database.yml', 'users: {}\n' + '#' * (6 * 1024 * 1024)); z.close(); sys.stdout.buffer.write(b.getvalue())" \
  > "$WORK/big.zip"
BIG="$WORK/big.zip"
if command -v cygpath >/dev/null 2>&1; then BIG="$(cygpath -m "$BIG")"; fi   # Windows curl needs a Windows path
BEFORE="$(md5sum < "$DATA/users_database.yml")"
get /backups
T="$(csrf)"
post /backups/import -F "csrf=$T" -F "parts=users" -F "archive=@$BIG;type=application/zip"
check "an import that unpacks too large is refused" bash -c "grep -q 'larger than 5 MB' '$WORK/body' && \
  [ \"\$(md5sum < '$DATA/users_database.yml')\" = '$BEFORE' ]"

echo "Secrets from files"
# password hash, session key and TOTP secret as files, the way the README recommends
FILE_PW="files-$(openssl rand -hex 8)"
MSYS_NO_PATHCONV=1 docker exec "$NAME" /usr/local/bin/authelia crypto hash generate argon2 --password "$FILE_PW" \
  | sed 's/^Digest: //' > "$SECRETS/admin_password_hash"
openssl rand -hex 32 > "$SECRETS/secret_key"
printf 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' > "$SECRETS/admin_totp_secret"
chmod -R a+rX "$SECRETS"
SMOUNT="$SECRETS"
if command -v cygpath >/dev/null 2>&1; then SMOUNT="$(cygpath -w "$SECRETS")"; fi
P2=$((PORT + 1))
B2="http://127.0.0.1:${P2}"
MSYS_NO_PATHCONV=1 docker run -d --name "$NAME2" -p "127.0.0.1:${P2}:8080" -e ADMIN_USER=admin \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -e ADMIN_PASSWORD_HASH_FILE=/run/secrets/admin_password_hash -e SECRET_KEY_FILE=/run/secrets/secret_key \
  -e ADMIN_TOTP_SECRET_FILE=/run/secrets/admin_totp_secret -e COOKIE_SECURE=false \
  -v "$MOUNT:/config" -v "$SMOUNT:/run/secrets:ro" "$IMAGE" >/dev/null
up2=0
for _ in $(seq 1 40); do
  if curl -fs "$B2/healthz" >/dev/null 2>&1; then up2=1; break; fi
  sleep 0.5
done
check "starts with ADMIN_PASSWORD_HASH_FILE, SECRET_KEY_FILE and ADMIN_TOTP_SECRET_FILE" [ "$up2" = 1 ]
J2="$WORK/cookies2"
curl -s -c "$J2" -b "$J2" -o "$WORK/body2" "$B2/login"
T2="$(grep -o 'name="csrf" value="[^"]*"' "$WORK/body2" | head -1 | sed 's/.*value="//; s/"$//')"
curl -s -c "$J2" -b "$J2" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$T2" \
  --data-urlencode "username=admin" --data-urlencode "password=$FILE_PW" "$B2/login" > "$WORK/url2"
check "the password from the hash file works and the TOTP step follows" grep -q '/login/totp$' "$WORK/url2"
docker rm -f "$NAME2" >/dev/null 2>&1
# a *_FILE that points nowhere must stop the container (not run without the secret, nor restart workers forever)
MSYS_NO_PATHCONV=1 docker run -d --name "$NAME2" -e ADMIN_USER=admin -e ADMIN_PASSWORD=x \
  -e SECRET_KEY_FILE=/run/secrets/missing "$IMAGE" >/dev/null
stopped=0
for _ in $(seq 1 30); do
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME2")" = false ]; then stopped=1; break; fi
  sleep 1
done
docker logs "$NAME2" > "$WORK/missing.log" 2>&1
check "a missing secret file stops the container" bash -c \
  "[ '$stopped' = 1 ] && grep -q 'Cannot read SECRET_KEY_FILE' '$WORK/missing.log'"
# settings that must stop the container: name, expected log text, docker run arguments
refuses() {
  local name="$1" text="$2"; shift 2
  docker rm -f "$NAME2" >/dev/null 2>&1
  MSYS_NO_PATHCONV=1 docker run -d --name "$NAME2" -e ADMIN_USER=admin "$@" "$IMAGE" >/dev/null
  local stopped=0
  for _ in $(seq 1 30); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$NAME2")" = false ]; then stopped=1; break; fi
    sleep 1
  done
  docker logs "$NAME2" > "$WORK/refuse.log" 2>&1
  check "$name" bash -c "[ '$stopped' = 1 ] && grep -q '$text' '$WORK/refuse.log'"
}
refuses "the example password stops the container" "ADMIN_PASSWORD is still the example value" \
  -e ADMIN_PASSWORD=change-me-now -e SECRET_KEY="$(openssl rand -hex 32)"
refuses "the example SECRET_KEY stops the container" "SECRET_KEY is still the example value" \
  -e ADMIN_PASSWORD="$ADMIN_PW" -e SECRET_KEY=generate-with-openssl-rand-hex-32
refuses "passkeys without SECRET_KEY stop the container" "Passkeys are on" \
  -e ADMIN_PASSWORD="$ADMIN_PW" -e ADMIN_RP_ID=admin.example.com -e ADMIN_ORIGIN=https://admin.example.com
# a broken ADMIN_PASSWORD_HASH stops the start with a message naming the mistake
GOOD_HASH="$(cat "$SECRETS/admin_password_hash")"
refuses "a hash with doubled \$\$ stops the container" "doubled dollar signs" \
  -e ADMIN_PASSWORD_HASH="${GOOD_HASH//\$/\$\$}"
refuses "a quoted hash stops the container" "wrapped in quotes" -e ADMIN_PASSWORD_HASH="\"$GOOD_HASH\""
refuses "a hash whose \$ parts compose replaced stops the container" "t start with" \
  -e ADMIN_PASSWORD_HASH="${GOOD_HASH#\$argon2id\$v}"
refuses "a damaged hash stops the container" "a valid argon2 hash" -e ADMIN_PASSWORD_HASH="${GOOD_HASH%????}!!!!"
docker rm -f "$NAME2" >/dev/null 2>&1

echo "Container"
check "no errors in the container log" bash -c "! docker logs '$NAME' 2>&1 | grep -qE 'Traceback|ERROR in app'"

echo
echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
