#!/bin/bash
#
# Dropjak — web-triggered update agent
#
# Runs as root from dropjak-update-agent.timer (about every 5 seconds). The
# portal (a non-root process in the container) can only write a small request
# file into the shared state volume; this agent reads that file and executes
# a FIXED, reviewed command line. It never evaluates content from the request
# as shell code, and it only accepts the two actions below.
#
# Request (written by the portal, one key=value per line):
#   action=check|update
#   requested_by=<admin name>
#   created_at=<unix time>
#
# Status (read by the portal; one key=value per line, written atomically):
#   agent, state, stage, update_available, current_version, remote_version,
#   current_commit, remote_commit, branch, checkout, checked_at,
#   started_at, finished_at, requested_by, update_by, result, message,
#   check_error, log_tail_b64
#
# Environment (installed by `hv update-agent` / `hv rebuild`):
#   HV_CHECKOUT        the git checkout (Compose deployment)
#   HV_STATE_DIR       the dropjak-state volume mountpoint on the host
#   HV_UPDATE_LOG_DIR  root-only directory for the update logs
#   HV_UPDATE_CHECK_INTERVAL  seconds between automatic checks (default 900)
#
set -uo pipefail

CHECKOUT=${HV_CHECKOUT:-}
STATE_DIR=${HV_STATE_DIR:-}
LOG_DIR=${HV_UPDATE_LOG_DIR:-/root/dropjak-updates}
CHECK_INTERVAL=${HV_UPDATE_CHECK_INTERVAL:-900}
LOCK_FILE=${HV_UPDATE_AGENT_LOCK:-/run/dropjak-update-agent.lock}
REQUEST_DIR="$STATE_DIR/update-request.d"
STATUS_DIR="$STATE_DIR/update-status.d"
REQUEST="$REQUEST_DIR/request.ini"
STATUS="$STATUS_DIR/status.ini"

STATE=""
STAGE=""
UPDATE_AVAILABLE="0"
CURRENT_VERSION=""
REMOTE_VERSION=""
CURRENT_COMMIT=""
REMOTE_COMMIT=""
BRANCH=""
CHECKED_AT=""
STARTED_AT=""
FINISHED_AT=""
REQUESTED_BY=""
UPDATE_BY=""
RESULT=""
MESSAGE=""
CHECK_ERROR=""
LOG_FILE=""

now() { date +%s; }

fail_setup() {
    printf '[dropjak-update-agent] ERROR: %s\n' "$*" >&2
    exit 1
}

clean_value() {
    # One line, bounded, no control characters that would break the status.
    printf '%s' "$1" | tr '\n\r\t' '   ' | tr -cd '[:print:]' | cut -c1-500
}

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

[ -n "$CHECKOUT" ] && [ -d "$CHECKOUT" ] || fail_setup "HV_CHECKOUT is missing or not a directory: $CHECKOUT"
[ -n "$STATE_DIR" ] && [ -d "$STATE_DIR" ] || fail_setup "HV_STATE_DIR is missing or not a directory: $STATE_DIR"
[ -x "$CHECKOUT/update.sh" ] || fail_setup "update.sh is missing: $CHECKOUT/update.sh"
[ -x "$CHECKOUT/start.sh" ] || fail_setup "start.sh is missing: $CHECKOUT/start.sh"

# The timer unit normally prevents overlap, but a manual run must not race the
# timer. The lock lives outside the writable state volume.
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE" || exit 0
    flock -n 9 || exit 0
fi

install -d -m 0700 "$LOG_DIR" 2>/dev/null || fail_setup "cannot create the log directory: $LOG_DIR"
# Root-owned status directory: the portal can read the file but cannot plant
# symlinks in the directory the agent writes to. Requests use a separate
# portal-writable directory (created by the server). The parent state volume
# is portal-owned, so re-check every run that the directory is still a real
# root-owned directory and not a symlink or a replacement.
if [ ! -d "$STATUS_DIR" ]; then
    mkdir -m 0755 -- "$STATUS_DIR" 2>/dev/null || true
fi

status_dir_ok() {
    [ -d "$STATUS_DIR" ] && [ ! -L "$STATUS_DIR" ] || return 1
    if [ "${HV_UPDATE_AGENT_ALLOW_NONROOT_STATE:-0}" != "1" ]; then
        if [ "$(stat -c '%u' "$STATUS_DIR" 2>/dev/null || echo x)" != "0" ]; then
            # The portal entrypoint used to chown the whole state volume; the
            # status directory must be root-owned. Reclaim it if it is a real
            # directory (a symlink is rejected above).
            chown root:root "$STATUS_DIR" 2>/dev/null || return 1
            chmod 0755 "$STATUS_DIR" 2>/dev/null || true
        fi
    fi
    return 0
}
if ! status_dir_ok; then
    fail_setup "the status directory must be a real root-owned directory: $STATUS_DIR"
fi
chmod 0755 "$STATUS_DIR" 2>/dev/null || true

restore_status() {
    CHECKED_AT="$(sed -n 's/^checked_at=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    UPDATE_AVAILABLE="$(sed -n 's/^update_available=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    CURRENT_VERSION="$(sed -n 's/^current_version=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    REMOTE_VERSION="$(sed -n 's/^remote_version=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    CURRENT_COMMIT="$(sed -n 's/^current_commit=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    REMOTE_COMMIT="$(sed -n 's/^remote_commit=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    BRANCH="$(sed -n 's/^branch=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    REQUESTED_BY="$(sed -n 's/^requested_by=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    UPDATE_BY="$(sed -n 's/^update_by=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    RESULT="$(sed -n 's/^result=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    MESSAGE="$(sed -n 's/^message=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    CHECK_ERROR="$(sed -n 's/^check_error=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    STARTED_AT="$(sed -n 's/^started_at=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    FINISHED_AT="$(sed -n 's/^finished_at=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
    if [ -z "$UPDATE_AVAILABLE" ]; then UPDATE_AVAILABLE="0"; fi
}
restore_status

newest_update_log() {
    ls -t "$LOG_DIR"/update-*.log 2>/dev/null | head -n 1 || true
}

log_tail_b64() {
    [ -n "$LOG_FILE" ] && [ -s "$LOG_FILE" ] || return 0
    if tail -c 12000 -- "$LOG_FILE" 2>/dev/null | base64 -w0 2>/dev/null; then
        return 0
    fi
    tail -c 12000 -- "$LOG_FILE" 2>/dev/null | base64 2>/dev/null | tr -d '\n'
}

write_status() {
    local tmp
    status_dir_ok || return 1
    tmp="$(mktemp "$STATUS.tmp.XXXXXX" 2>/dev/null)" || return 1
    {
        printf 'agent=1\n'
        printf 'style=compose\n'
        printf 'state=%s\n' "$(clean_value "$STATE")"
        printf 'stage=%s\n' "$(clean_value "$STAGE")"
        printf 'update_available=%s\n' "$([ "$UPDATE_AVAILABLE" = "1" ] && echo 1 || echo 0)"
        printf 'current_version=%s\n' "$(clean_value "$CURRENT_VERSION")"
        printf 'remote_version=%s\n' "$(clean_value "$REMOTE_VERSION")"
        printf 'current_commit=%s\n' "$(clean_value "$CURRENT_COMMIT")"
        printf 'remote_commit=%s\n' "$(clean_value "$REMOTE_COMMIT")"
        printf 'branch=%s\n' "$(clean_value "$BRANCH")"
        printf 'checkout=%s\n' "$(clean_value "$CHECKOUT")"
        printf 'checked_at=%s\n' "$(is_uint "$CHECKED_AT" && echo "$CHECKED_AT" || true)"
        printf 'started_at=%s\n' "$(is_uint "$STARTED_AT" && echo "$STARTED_AT" || true)"
        printf 'finished_at=%s\n' "$(is_uint "$FINISHED_AT" && echo "$FINISHED_AT" || true)"
        printf 'requested_by=%s\n' "$(clean_value "$REQUESTED_BY")"
        printf 'update_by=%s\n' "$(clean_value "$UPDATE_BY")"
        printf 'result=%s\n' "$(clean_value "$RESULT")"
        printf 'message=%s\n' "$(clean_value "$MESSAGE")"
        printf 'check_error=%s\n' "$(clean_value "$CHECK_ERROR")"
        printf 'log_tail_b64=%s\n' "$(log_tail_b64)"
    } >"$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 0644 "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$STATUS" || { rm -f -- "$tmp"; return 1; }
}

git_run() {
    GIT_TERMINAL_PROMPT=0 git -C "$CHECKOUT" "$@"
}

do_check() {
    STATE="checking"
    STAGE="check"
    MESSAGE=""
    CHECK_ERROR=""
    LOG_FILE="$(newest_update_log)"
    write_status

    local fetch_ok=1
    if command -v timeout >/dev/null 2>&1; then
        env GIT_TERMINAL_PROMPT=0 timeout 30 \
            git -C "$CHECKOUT" fetch --quiet origin main \
            >/dev/null 2>&1 || fetch_ok=0
    else
        git_run fetch --quiet origin main >/dev/null 2>&1 || fetch_ok=0
    fi
    if [ "$fetch_ok" -ne 1 ]; then
        STATE="check_failed"
        STAGE="check"
        UPDATE_AVAILABLE="0"
        CHECK_ERROR="git fetch failed"
        CHECKED_AT="$(now)"
        write_status
        return 1
    fi

    BRANCH="$(git_run rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
    CURRENT_COMMIT="$(git_run rev-parse HEAD 2>/dev/null || true)"
    REMOTE_COMMIT="$(git_run rev-parse origin/main 2>/dev/null || true)"
    CURRENT_VERSION="$(head -n 1 "$CHECKOUT/VERSION" 2>/dev/null | tr -cd 'A-Za-z0-9.+-' || true)"
    REMOTE_VERSION="$(git_run show origin/main:VERSION 2>/dev/null \
        | head -n 1 | tr -cd 'A-Za-z0-9.+-' || true)"
    CHECKED_AT="$(now)"
    if [ "$BRANCH" != "main" ] || [ -z "$REMOTE_COMMIT" ]; then
        STATE="unsupported"
        STAGE="check"
        UPDATE_AVAILABLE="0"
        write_status
        return 0
    fi
    if [ "$CURRENT_COMMIT" = "$REMOTE_COMMIT" ]; then
        STATE="up_to_date"
        UPDATE_AVAILABLE="0"
    elif git_run merge-base --is-ancestor HEAD origin/main >/dev/null 2>&1; then
        STATE="available"
        UPDATE_AVAILABLE="1"
    else
        STATE="diverged"
        UPDATE_AVAILABLE="0"
    fi
    write_status
    return 0
}

run_stage() {
    local stage="$1"
    shift
    STAGE="$stage"
    STATE="updating"
    write_status

    ( cd -- "$CHECKOUT" && "$@" ) >>"$LOG_FILE" 2>&1 &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        write_status
        sleep 2
    done
    wait "$pid"
    local rc=$?
    write_status
    return "$rc"
}

do_update() {
    # Refresh the availability data first. A failure here is not fatal: the
    # pull below may still work, and if it does not, its error is reported.
    do_check >/dev/null 2>&1 || true

    STATE="updating"
    STAGE="backup"
    RESULT=""
    MESSAGE=""
    CHECK_ERROR=""
    UPDATE_BY="$REQUESTED_BY"
    STARTED_AT="$(now)"
    FINISHED_AT=""
    LOG_FILE="$LOG_DIR/update-$(date +%Y%m%d-%H%M%S)-$$.log"
    : >"$LOG_FILE" 2>/dev/null || true
    chmod 0600 "$LOG_FILE" 2>/dev/null || true
    write_status

    local rc
    if run_stage backup "$CHECKOUT/update.sh" --yes; then rc=0; else rc=$?; fi
    if [ "$rc" -ne 0 ]; then
        STATE="failed"
        STAGE="backup"
        RESULT="pull_failed"
        FINISHED_AT="$(now)"
        MESSAGE="update.sh exited $rc"
        CHECKED_AT="$FINISHED_AT"
        write_status
        return 1
    fi

    CURRENT_COMMIT="$(git_run rev-parse HEAD 2>/dev/null || true)"
    REMOTE_COMMIT="$(git_run rev-parse origin/main 2>/dev/null || true)"
    CURRENT_VERSION="$(head -n 1 "$CHECKOUT/VERSION" 2>/dev/null | tr -cd 'A-Za-z0-9.+-' || true)"
    REMOTE_VERSION="$(git_run show origin/main:VERSION 2>/dev/null \
        | head -n 1 | tr -cd 'A-Za-z0-9.+-' || true)"

    if run_stage build "$CHECKOUT/start.sh" --build --rollback-on-fail --yes; then
        rc=0
    else
        rc=$?
    fi
    FINISHED_AT="$(now)"
    CHECKED_AT="$FINISHED_AT"
    case "$rc" in
        0)
            STATE="done"
            STAGE="done"
            RESULT="updated"
            MESSAGE=""
            ;;
        2)
            STATE="rolled_back"
            STAGE="build"
            RESULT="rolled_back"
            MESSAGE="start.sh exited 2; the previous image is running"
            ;;
        *)
            STATE="failed"
            STAGE="build"
            RESULT="rebuild_failed"
            MESSAGE="start.sh exited $rc"
            ;;
    esac
    if [ "$CURRENT_COMMIT" != "$REMOTE_COMMIT" ]; then
        UPDATE_AVAILABLE="1"
    else
        UPDATE_AVAILABLE="0"
    fi
    # Refresh the unit/environment when the pulled version changed its agent
    # wrapper. It is idempotent and never restarts the running service.
    if [ -x "$CHECKOUT/deploy/hv" ]; then
        "$CHECKOUT/deploy/hv" update-agent >>"$LOG_FILE" 2>&1 || true
    fi
    write_status
    return 0
}

# A fresh agent run means the previous oneshot is gone (the timer cannot run
# two at once, and the lock excludes manual runs). If the status still says
# "updating", the previous run crashed or was killed. Report it instead of
# leaving a permanent spinner in the UI, and keep the newest update log.
previous_state="$(sed -n 's/^state=//p' "$STATUS" 2>/dev/null | head -n 1 || true)"
if [ "$previous_state" = "updating" ] && [ ! -e "$REQUEST" ]; then
    STATE="failed"
    STAGE="build"
    RESULT="interrupted"
    MESSAGE="the previous update agent run did not finish"
    FINISHED_AT="$(now)"
    CHECKED_AT="$FINISHED_AT"
    LOG_FILE="$(newest_update_log)"
    write_status
fi

# ---------------------------------------------------------------- request

ACTION=""
REQUEST_AGE_OK=0
# The request directory is portal-writable, so accept only a small regular
# file; a symlink is not followed.
if [ -f "$REQUEST" ] && [ ! -L "$REQUEST" ] \
        && [ "$(stat -c '%s' "$REQUEST" 2>/dev/null || echo 0)" -le 4096 ]; then
    ACTION="$(sed -n 's/^action=//p' "$REQUEST" | head -n 1 || true)"
    REQUESTED_BY="$(sed -n 's/^requested_by=//p' "$REQUEST" | head -n 1 || true)"
    CREATED_AT="$(sed -n 's/^created_at=//p' "$REQUEST" | head -n 1 || true)"
    if [[ "$REQUESTED_BY" =~ ^[A-Za-z0-9._@-]{1,64}$ ]]; then
        :
    else
        REQUESTED_BY="unknown"
    fi
    if is_uint "$CREATED_AT" && [ "$(( $(now) - CREATED_AT ))" -le 600 ]; then
        REQUEST_AGE_OK=1
    fi
    # The request is consumed exactly once, whatever the outcome.
    rm -f -- "$REQUEST"
fi

if [ -n "$ACTION" ]; then
    if [ "$REQUEST_AGE_OK" -ne 1 ]; then
        STATE="failed"
        STAGE="check"
        RESULT="stale_request"
        MESSAGE="the update request expired"
        FINISHED_AT="$(now)"
        write_status
        exit 0
    fi
    case "$ACTION" in
        check)
            do_check
            exit $?
            ;;
        update)
            do_update
            exit $?
            ;;
        *)
            STATE="failed"
            STAGE="check"
            RESULT="bad_request"
            MESSAGE="unknown update action"
            FINISHED_AT="$(now)"
            write_status
            exit 0
            ;;
    esac
fi

# ---------------------------------------------------------------- periodic

if ! is_uint "$CHECKED_AT" || [ "$(( $(now) - CHECKED_AT ))" -ge "$CHECK_INTERVAL" ]; then
    do_check
    exit $?
fi

exit 0
