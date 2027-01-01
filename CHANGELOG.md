# Changelog

All notable changes to Authelia Admin. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Images are tagged by build date and time (for example `2026.11.20-1408`) rather than version numbers, so
entries are headed by date. Changes not yet in a published image are listed under **Unreleased**.

## Unreleased

Nothing yet.

## 2027-01-01 (image `2027.01.01-2021`)

### Fixed
- Restoring a single configuration or users backup now offers **Restart Authelia now**, like an import does.
  Before, it only said "Restored" while Authelia kept running with the old file. There is no prompt after a
  users restore when the configuration has `authentication_backend.file.watch: true`.

## 2026-12-29 (image `2026.12.29-0721`)

### Changed
- Configuration editor: @codemirror/view 6.44.3 → 6.44.5 (bug fixes).

## 2026-12-22 (image `2026.12.22-1132`)

### Changed
- urllib3 2.8.0 → 2.8.1, webauthn 3.0.1 → 3.1.0 (passkeys), PyYAML 6.0.4 → 6.0.5, and in the configuration
  editor @codemirror/lang-yaml 6.1.3 → 6.1.4.
- Dependabot now opens **one pull request a week** with every outdated dependency (Python packages, the
  editor's npm packages and the GitHub Actions), tested once, with one notification that lists each package
  and its old and new version. Before, each update had its own pull request and email.

## 2026-12-15 (image `2026.12.15-1228`)

### Changed
- Configuration editor: @codemirror/view 6.44.2 → 6.44.3 (bug fixes).

## 2026-12-12 (image `2026.12.12-2029`)

### Fixed
- The dashboard's **Duo Push** row opens the configuration editor at the `duo_api` section instead of the top
  of the file. The editor opens on any top-level section named in the address, for example `/config#duo_api`.

## 2026-12-12 (image `2026.12.12-2022`)

### Added
- Duo Push support for Authelia's users, when `duo_api` is set in `configuration.yml`:
  - the Users page shows a **Duo** badge for users who picked a Duo device or chose Duo as their second
    factor;
  - the dashboard counts them as having 2FA (before, Duo-only users were counted as "without 2FA") and shows
    Duo Push as configured;
  - **Reset 2FA** also forgets the user's chosen Duo device, so Authelia asks which device at the next sign-in.
    Authelia's CLI has no Duo command, so this is the one place the app writes to Authelia's database itself:
    it takes a database backup first and deletes that one row in a single transaction. The user's Duo
    enrollment and phones stay in Duo; the page links to the Duo Admin Panel for those.

## 2026-12-12 (image `2026.12.12-2007`)

### Changed
- Sign-in page leads with the passkey once one is registered: a larger logo and one **Sign in with a passkey**
  button, with **Use password instead** opening the password form. The browser remembers the last choice, and
  a wrong password comes back on the password form. Without a passkey the page is the plain password form, as
  before.

## 2026-12-08 (image `2026.12.08-0639`)

### Changed
- cryptography 50.0.2 → 51.0.1 and pyOpenSSL 26.4.0 → 26.5.1 (used by passkeys). Dependabot now proposes
  the two together, because each pyOpenSSL release only accepts a range of cryptography versions.

## 2026-12-04 (image `2026.12.04-2047`)

### Changed
- `ADMIN_PASSWORD_HASH` is checked fully at start (parsed and verified once), not only for a leading `$argon2`.
  A malformed hash stops the container with a message naming the likely mistake: doubled `$$` in a file, `$`
  not doubled in compose, quotes, more than one line, spaces, or a damaged value. Before, such a hash let the
  container start and then refused every sign-in.

### Fixed
- README: the "Generate an admin password hash" command added `$$` at the end of the hash instead of doubling
  each `$`, so its output didn't work in compose.

## 2026-12-04 (image `2026.12.04-2027`)

### Fixed
- Password policy check, closer to Authelia's own:
  - a space no longer counts as a special character (only punctuation and symbols do);
  - zxcvbn `min_score: 0` means Authelia's default of 3 instead of turning the check off;
  - if `configuration.yml` can't be parsed, setting a password is refused instead of skipping the policy;
  - the password fields' browser minimum follows the policy's `min_length`.
- Reset 2FA passes the username after `--`, so a name starting with `-` (possible in a hand-edited users file)
  isn't read as a CLI option.

## 2026-12-04 (image `2026.12.04-2011`)

### Removed
- The sign-in page's warning about plain `http` with `COOKIE_SECURE` on. Over plain HTTP sign-in still fails
  with "Bad CSRF token"; the README's troubleshooting table explains it.

## 2026-12-04 (image `2026.12.04-1500`)

### Security
- Passwords set or created here follow Authelia's `password_policy` from `configuration.yml`: the standard
  rules (length, uppercase, lowercase, number, special character) or the zxcvbn strength score. Authelia only
  applies the policy to passwords users change themselves. The password fields show the active rules, and
  **Generate** always makes a password with every character type.

### Removed
- The Security page's warning about passkeys without `SECRET_KEY`; the app no longer starts in that state.

## 2026-12-04 (image `2026.12.04-1449`)

### Security
- The app refuses to start with the example compose file's placeholders: `ADMIN_PASSWORD` "change-me-now"
  (when no hash is set) and `SECRET_KEY` "generate-with-openssl-rand-hex-32", or any value starting with
  "change-me". Both are public, and a known `SECRET_KEY` would let anyone forge a signed-in session.
- **`COOKIE_SECURE` now defaults to true**: the session cookie is sent over HTTPS only. If you open the app
  over plain `http://` from another machine, set `COOKIE_SECURE=false`; the sign-in page says so when needed.
- With passkeys on (`ADMIN_RP_ID` set), the app refuses to start without `SECRET_KEY`, which signs the stored
  passkeys.
- The `authelia` CLI no longer gets the app's own secrets (`ADMIN_PASSWORD`, `ADMIN_PASSWORD_HASH`,
  `SECRET_KEY`, `ADMIN_TOTP_SECRET`) in its environment.
- New usernames may not start with `-`, which the CLI would read as an option in Reset 2FA.

## 2026-12-02 (image `2026.12.02-2221`)

### Added
- After creating, editing or deleting a user or setting a password, the Users page offers **Restart Authelia
  now**, because Authelia reads `users_database.yml` only at start. The prompt is skipped when the
  configuration has `authentication_backend.file.watch: true`, since Authelia then reloads the file itself.

## 2026-12-02 (image `2026.12.02-2205`)

### Added
- Secrets from files (Docker or Compose secrets): `SECRET_KEY_FILE`, `ADMIN_TOTP_SECRET_FILE` and
  `ADMIN_PASSWORD_FILE`, like the existing `ADMIN_PASSWORD_HASH_FILE`, so the values stay out of the compose file
  and `docker inspect`. The file wins when both are set (with a warning); an unreadable or empty file stops the
  start with a message naming it. `AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE` already worked (Authelia's CLI reads
  it) and is now documented.

### Fixed
- A setup error at start (an invalid password hash or TOTP secret, an unreadable secret file) now stops the
  container with the reason in its log. Before, the web server kept restarting its worker, so the container
  stayed up as "unhealthy" and the reason was buried in a fast-repeating log.

### Documentation
- New "Secrets in files" how-to, and the example compose file has the Compose `secrets:` setup ready to
  uncomment.
- The examples add container hardening: `read_only`, `cap_drop: [ALL]`, `no-new-privileges` and a `/tmp` tmpfs.
- New reverse proxy guidance: a shared Docker network with no published port, and when `TRUST_PROXY` is safe
  to set (only when the proxy is the only way in).
- A `secrets` folder is ignored by git and left out of the image build.

## 2026-12-02 (image `2026.12.02-1958`)

### Security
- Import refuses a zip whose files unpack too large (5 MB for the configuration, users and passkeys files,
  200 MB for the database), so a crafted zip can no longer use up the container's memory.
- Extra security headers: `Referrer-Policy: same-origin`, and `frame-ancestors 'none'`, `base-uri 'self'` and
  `form-action 'self'` in the content security policy.

## 2026-12-02 (image `2026.12.02-1829`)

### Added
- Installable as an app: a web app manifest and app icons, so Chrome and Edge on the desktop open it in its own
  window (no tabs or address bar), like on phones. The window's title bar follows the light/dark theme.
  Reinstall it if you installed it before.

## 2026-12-01 (image `2026.12.01-0740`)

### Changed
- Configuration editor: CodeMirror updates (@codemirror/commands 6.11.2, @codemirror/search 6.7.3,
  @codemirror/view 6.44.2).

## 2026-11-26 (image `2026.11.26-2020`)

### Fixed
- The "Authelia version up to date" tag no longer disappears for an hour after one failed check: the GitHub
  release check is retried after 10 minutes, the built-in version check is retried too (it used to give up
  until the next restart), and the reason for a failure is written to the container log.

### Changed
- The dashboard's Authelia card no longer has its own Restart button; use Restart Authelia in the sidebar
  (or the top bar on phones).

## 2026-11-26 (image `2026.11.26-2011`)

### Changed
- Dashboard spacing loosened to halfway between the original and the compact layout.

## 2026-11-26 (image `2026.11.26-2005`)

### Changed
- The workflows read the Docker Hub user name from the `DOCKERHUB_USERNAME` repository variable instead of a
  secret.
- More compact dashboard (smaller gaps and padding, tighter list rows), about 90 px shorter, so it fits
  smaller windows without a scroll bar. Phone layout unchanged.
- Image cleanup keeps the newest 3 images instead of 5 (Docker Hub and GHCR). A manual **Docker Hub cleanup**
  workflow (Actions tab) cleans up Docker Hub without a build.

## 2026-11-26 (image `2026.11.26-1947`)

### Fixed
- No more scroll bar when everything fits: less empty space below the page content, and the configuration
  editor now sizes itself to the window instead of a fixed 65% of its height.

## 2026-11-26 (image `2026.11.26-1929`)

### Added
- Restart through a Docker socket proxy (`AUTHELIA_CONTAINER` with `DOCKER_HOST`). The restart is sent by
  container name, so the proxy can be limited to restarting only Authelia. With `RESTART_FLAG_FILE` also set,
  the proxy is tried first and the flag file is the fallback, with a warning saying why. README has an
  example proxy setup.

## 2026-11-26 (image `2026.11.26-1847`)

### Changed
- Log out asks for confirmation first (sidebar and the phone account menu). Idle sign-out is unchanged.

## 2026-11-26 (image `2026.11.26-1104`)

### Changed
- PyYAML 6.0.3 → 6.0.4 (bug fixes).
- Dependabot updates are no longer merged automatically. Each pull request still gets a test build, then
  you are notified (a label and a comment mentioning you, with the update type and the test result) to
  review and merge it yourself.

## 2026-11-25 (image `2026.11.25-0651`)

### Fixed
- The sign-in page's theme selector is centred under the form, in line with the rest of the page.

## 2026-11-25 (image `2026.11.25-0645`)

### Changed
- The sign-in page now has a **Theme: Auto | Light | Dark** selector under the form instead of the corner
  button. Auto follows the device's light or dark setting; the choice is remembered and carries over after
  signing in.

## 2026-11-25 (image `2026.11.25-0621`)

### Changed
- The theme switch on the sign-in page is now a labelled button in the top-right corner ("Light mode" /
  "Dark mode") instead of a small round icon in the bottom-right corner. The choice carries over after
  signing in.

### Fixed
- "Your recent actions" (account menu) and "All admin actions" (dashboard) now open the Activity page at
  the top of the Admin actions section; on phones it was hidden under the sticky top bar, so the list
  seemed to start in the middle.

## 2026-11-25 (image `2026.11.25-0612`)

### Changed
- On phones, the initials in the top bar open an **account menu** instead of the Security page: who is
  signed in, how and since when, the idle sign-out time, links to Security and to your recent actions,
  and **Log out**. The separate Log out button in the phone top bar is gone (the desktop sidebar keeps
  its Log out button).

## 2026-11-25 (image `2026.11.25-0556`)

### Changed
- **New phone layout**: a top bar with the logo, square Restart / Log out / light-dark buttons and an avatar
  with the admin's initials (opens Security), and a tab bar where all six pages fit across the screen
  (icon above a short label, the current page underlined). It stays at the top while scrolling. The
  desktop sidebar is unchanged.

### Added
- `scripts/install-restart-service.sh`: sets up the host side of the Restart button (flag-file mode) in
  one command. It creates, enables and starts the systemd path and service units for your Authelia folder
  and container, checks the prerequisites first, removes an old unanswered request, and supports
  `--dry-run` and `--uninstall`. It finds the Authelia container by itself (made from the
  `authelia/authelia` image); with several, it lists them and asks for `--container`.
- A screenshot of the Backups page in the README.

## 2026-11-21 (image `2026.11.21-1850`)

### Added
- **Backup schedule on the Backups page**: turn the automatic database backup on or off, set its time and
  how many to keep. Saved in `admin_settings.json` in the Authelia folder; it takes precedence over
  `DB_BACKUP_TIME` / `DB_BACKUP_KEEP`, and **Reset to compose settings** goes back to them. Changes apply
  without a restart and are recorded in the admin log. The settings file is included in exports.

## 2026-11-21 (image `2026.11.21-1131`)

### Changed
- The Import button on the Backups page has the same colour as the other main buttons.

## 2026-11-21 (image `2026.11.21-1114`)

### Changed
- After a successful import, the Backups page asks whether to restart Authelia now (as after saving the
  configuration), when the import changed something Authelia uses (configuration, users or database).

## 2026-11-21 (image `2026.11.21-1108`)

### Added
- **Sign-out after inactivity**: after `ADMIN_IDLE_TIMEOUT` minutes (default 30; `0` turns it off) without
  activity, with a warning and a **Stay signed in** button a minute before. Background refreshes (dashboard,
  restart status, the editor's change check) don't count as activity; several tabs stay in sync. Recorded
  in the admin log.
- **Export and import** on the Backups page: one zip with `configuration.yml`, `users_database.yml`, a
  consistent copy of the database, the admin passkeys and the admin log (optionally the backups folder);
  files that can't be read are skipped and listed in the zip's manifest. Import chosen parts from such a
  zip: the configuration is validated first (refused if invalid, unless "Import anyway"), and every
  replaced file is backed up. Both are recorded in the admin log.

### Changed
- Before, an open dashboard kept the admin session alive indefinitely (its refreshes renewed the session);
  sessions now end after real inactivity.

## 2026-11-21 (image `2026.11.21-0806`)

### Added
- **Automatic daily database backup** at `DB_BACKUP_TIME` (default 03:00; `off` to disable), keeping the
  last `DB_BACKUP_KEEP` (default 7) database backups, with a catch-up run after downtime. Shown on the
  Backups page and recorded in the admin log.
- **Screenshots** in the README (also shown on Docker Hub).

### Changed
- Database backups are pruned by `DB_BACKUP_KEEP` (default 7) instead of `MAX_BACKUPS` (30).

## 2026-11-21 (image `2026.11.21-0736`)

### Changed
- The dashboard's version tag reads "Authelia version up to date" instead of just "up to date".

## 2026-11-21 (image `2026.11.21-0715`)

### Added
- **Smoke test before publishing**: each platform image is started with sample data and checked
  (`tests/smoke-test.sh`: sign-in, every page, validation, saving configuration and users, passwords,
  backups, admin log). Nothing is pushed if a check fails; Dependabot updates are merged only if it passes.
- **Automatic cleanup** after each build: only the images behind the newest 5 tags are kept. On GHCR,
  untagged leftovers are removed too. Docker Hub cleanup needs a `DOCKERHUB_CLEANUP_TOKEN` secret.
- **Authelia update notice** on the dashboard: the Authelia card shows "up to date" while the Authelia
  used for config checks (built into the admin image) is the latest release, and a notice to pull a new
  admin image when a newer release is out (`UPDATE_CHECK=false` turns the check off).
- The built-in Authelia CLI now reports its real version (`authelia --version` shows e.g.
  `v4.39.28-dirty`) instead of "untagged-unknown".

### Changed
- A restart request the host service doesn't pick up within 20 seconds is withdrawn, so Authelia can't
  restart later by surprise (for example once the service is fixed); the withdrawal is logged.

## 2026-11-21 (image `2026.11.21-0617`)

### Added
- Images are also published to the GitHub Container Registry as `ghcr.io/shlomid83/authelia-admin`, with
  the same tags as on Docker Hub.

## 2026-11-21 (image `2026.11.21-0610`)

### Changed
- Saving a user, or setting a user's password, returns to the Users list (with a message naming the
  user). A rejected password keeps you on the user's page to try again.
- The dashboard's Authelia and configuration status refresh every 15 seconds while the page is open
  (paused in a background tab), and the Authelia card follows a restart live (down, then up).
- Messages are now toasts that float over the page (top right; at the bottom on phones) instead of
  pushing it down. Success messages leave after about 6 seconds (hovering pauses that); error messages stay
  and have a × to dismiss them. The restart status is a toast too: it leaves 10 seconds after Authelia is
  back up, and stays with a × if the restart had a problem. Notices about something that still needs
  fixing (for example untrusted passkeys) stay in the page.

## 2026-11-20 (image `2026.11.20-1327`)

### Fixed
- Messages containing code labels (such as `SECRET_KEY` on the Security page) were broken into columns;
  they now read as one paragraph.

## 2026-11-20 (image `2026.11.20-1319`)

### Security
- **Signed passkeys**: each entry in `admin_passkeys.json` is signed with a key derived from `SECRET_KEY`.
  A passkey added or changed directly in the file (for example by someone with write access to the
  Authelia folder) can't be used to sign in; it shows as "not trusted" on the Security page, where a
  signed-in admin can trust or remove it. Requires a fixed `SECRET_KEY`; the Security page warns when it
  isn't set. Password sign-in stays available while no trusted passkey exists, even in passkey-only mode.

### Upgrade note
- Passkeys registered before this version are unsigned, so they show as "not trusted" after updating.
  Sign in with your password (and TOTP), check each passkey's name and date on the Security page, and
  click **Trust**.

## 2026-11-20 (image `2026.11.20-1307`)

### Added
- **Dashboard** as the home page (the logo and the new first sidebar item lead there): whether Authelia
  is up and the configuration passes validation, when the configuration last changed and whether that was
  through this app, lockouts, failed sign-ins and users without 2FA, user counts, the latest backups, and
  the most recent sign-ins and admin actions. The Users list moved to `/users`.
- A warning on the dashboard and the Activity page when the admin action log can't be written, instead of
  failing silently.

### Changed
- The Activity page shows sign-ins and admin actions from the last 30 days (set `ACTIVITY_DAYS` to change
  it) instead of the latest 200 entries; at most 2,000 rows per list.

## 2026-11-20 (image `2026.11.20-1247`)

### Fixed
- Sign-in and lockout times on the Activity and Users pages were 2 hours ahead (by the offset of
  Authelia's time zone) when Authelia's container has `TZ` set: the time-zone offset Authelia stores with
  each time is now taken into account.

## 2026-11-20 (image `2026.11.20-1234`)

### Added
- **Code editor for `configuration.yml`** (CodeMirror): YAML highlighting, search (Ctrl+F), folding, and
  switches for line numbers, line wrapping and indent guides, remembered per browser.
- **Problems marked on the line itself**: YAML syntax errors while you type, and Authelia's
  `validate-config` errors and warnings mapped to the line they refer to after Validate or Save. A
  problems counter opens the full list.
- **Autocomplete and hover docs from Authelia's own configuration schema**, copied from the same Authelia
  release that is built into the image: option names, allowed values, defaults and descriptions, plus live
  warnings for unknown options and invalid values. Ctrl+Space shows suggestions.
- **Ctrl+S** runs Validate & save.
- **Unsaved edits are kept in the browser**, so they survive an expired session or a closed tab; the
  editor offers to restore them.
- **"Modified" marker** and a "Leave site?" prompt while edits are unsaved.
- **Protection against changes made elsewhere**: if `configuration.yml` changed on disk (for example over
  SSH) after the page was opened, Save stops, shows the difference, and lets you load the current file or
  overwrite it (with a backup).
- **Activity page**: recent sign-ins from Authelia's database (time, user, result, step, IP), counts for
  the last 24 hours, and who is locked out now (users and IPs) with an **Unban** button.
- **Users page** shows each user's 2FA methods (TOTP, number of passkeys), last sign-in, and a "locked
  out" tag.
- **Notice while editing** when `configuration.yml` is changed elsewhere, checked on opening, every 20
  seconds and when you return to the tab, with "Show difference" and "Load the current file".
- **Hide secrets on screen**: values such as `jwt_secret`, `encryption_key`, `secret`, client secrets and
  private keys are blurred in the editor and shown while the cursor is in them; a switch turns this off.
- **Open a configuration backup in the editor**: loads that version as unsaved changes, so it can be
  reviewed, adjusted and saved with the usual validation ("Restore now" still writes it back at once).
- **Admin action log** (`admin_audit.log` in the Authelia folder, shown on the Activity page): admin
  sign-ins and failed attempts, user changes (with what changed), passwords set, 2FA resets, configuration
  saves (lines changed, backup taken, overwrites), backup restores and deletions, restarts and unbans, with
  time, IP and sign-in method. Capped at about 1 MB plus one older file.
- **Live restart status**: after Restart, the page reports when the host picked up the request and, with
  the new optional `AUTHELIA_URL` variable, when Authelia is back up, or that it didn't come back.

### Changed
- An expired session or out-of-date page now shows a clear message instead of "Bad Request: Bad CSRF
  token".
- 2FA reset messages are short: the Authelia CLI's help text is removed, "nothing registered" no longer
  counts as a failure, and an Authelia database without tables gets a plain explanation.
- The output of Authelia's validation no longer includes the CLI's usage text.
- Dependabot also watches the editor's npm packages; patch and minor updates are merged and published
  automatically.

### Fixed
- Two backups of the same file taken within the same second no longer overwrite each other (the second
  gets a `-2` suffix).
- Two changes saved at the same moment (for example from two tabs) no longer undo each other; changes are
  now applied one at a time.
- A file that can't be read or written (for example a backups folder the container's user can't write)
  no longer causes "Internal Server Error": nothing is changed, the page explains which file and how to fix
  the permissions, and configuration edits are kept for restore.

## 2026-11-19

### Added
- Major Dependabot updates are labelled `major-update`, and the repository owner is mentioned so GitHub
  sends a notification.

## 2026-11-18

### Added
- Weekly CVE check (Monday 02:30 Israel time): scans the published image with Docker Scout and rebuilds
  and publishes it when fixable vulnerabilities are found.
- Dependabot for Python packages and GitHub Actions; patch and minor updates are merged automatically
  after a test build, and Python updates are published as a new image.
- Every image build gets its own permanent date-and-time tag in addition to `latest`.

### Changed
- GitHub Actions and Python dependencies updated to their latest versions (gunicorn 27, tzdata 2026.6,
  cbor2 6.3).

## 2026-11-12

### Added
- Shield logo in the README and the web UI.

## 2026-11-11

First public version.

### Added
- Web UI to manage Authelia's file user backend: add, edit, disable and delete users, set passwords
  (argon2id, compatible with Authelia), and reset a user's 2FA (TOTP and WebAuthn).
- `configuration.yml` editor with a YAML check and `authelia validate-config` before saving, and a diff of
  the changes.
- Automatic backups before every change, grouped by file, with view, diff and restore.
- Admin login with password, optional TOTP second step and passkeys, login lockout and CSRF protection.
- Optional Restart Authelia button, using a flag file and a host systemd unit (no Docker socket needed),
  or the Docker socket.
- Light and dark modern dashboard, `TZ` support for backup names, and a health check.
- Multi-arch image (amd64 and arm64) on Docker Hub, built on demand, on a distroless Chainguard base; the
  Docker Hub description is synced from the README.
