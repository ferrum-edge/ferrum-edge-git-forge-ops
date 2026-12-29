# shellcheck shell=bash
#
# Shared agent-CLI binary resolution for .agents/skills/*/scripts/dispatch-agent.sh.
#
# Every dispatch launcher must run the operator's OWN CLI install, never a copy
# bundled inside Conductor.app. Conductor's `agent-binaries/` and `bin/.internal/`
# trees lag behind the standalone releases (as of 2026-08-12: claude 2.1.220 vs
# 2.1.228, codex 0.146.0 vs 0.147.0, opencode 1.17.19 vs 1.18.16), and a
# Conductor-injected PATH can silently shadow the newer binary.
#
# Resolution order, per CLI:
#   1. the skill's explicit env override (CODEX_BIN, CLAUDE_BIN, ...)
#   2. the well-known standalone install paths for that CLI
#   3. PATH, canonicalized to an absolute path against the caller's directory
# Any candidate whose path lives under com.conductor.app is refused at every
# step, so a stale bundle produces a hard error instead of a silent downgrade.

absolute_git_path() {
  local worktree_root=$1 selector=$2 path

  path=$(git -C "$worktree_root" rev-parse "$selector") || return 2
  case "$path" in
    /*) printf '%s\n' "$path" ;;
    *) (CDPATH='' cd -- "$worktree_root/$path" && pwd -P) ;;
  esac
}

agent_bin_is_conductor_owned() {
  case "$1" in
    *com.conductor.app*) return 0 ;;
    *) return 1 ;;
  esac
}

# require_linked_worktree <absolute-worktree-root>
# Refuse the repository's primary checkout and the controller's own checkout.
# Write-enabled workers receive a dedicated linked worktree so they cannot race
# with the operator over one index, branch, or working tree.
require_linked_worktree() {
  local worktree_root=$1
  local git_dir common_dir controller_root

  worktree_root=$(cd "$worktree_root" && pwd -P) || return 2

  git_dir=$(absolute_git_path "$worktree_root" --git-dir) || return 2
  common_dir=$(absolute_git_path "$worktree_root" --git-common-dir) || return 2
  if [[ "$git_dir" == "$common_dir" ]]; then
    printf 'Refusing the primary checkout: dispatch requires a dedicated linked git worktree: %s\n' \
      "$worktree_root" >&2
    return 2
  fi

  if controller_root=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null); then
    controller_root=$(cd "$controller_root" && pwd -P)
    if [[ "$controller_root" == "$worktree_root" ]]; then
      printf 'Refusing the controller checkout: launch the dispatcher from a different worktree: %s\n' \
        "$worktree_root" >&2
      return 2
    fi
  fi
}

dispatch_lock_path=''
dispatch_lock_backend=''
dispatch_lock_holder=''
dispatch_lock_ready_dir=''
dispatch_lock_release_file=''
cursor_control_workspace=''
dispatch_child=''
opencode_probe_output=''

release_worktree_dispatch_lock() {
  if [[ -n "$dispatch_child" ]] && kill -0 "$dispatch_child" 2>/dev/null; then
    kill -TERM -- "-$dispatch_child" 2>/dev/null || true
    wait "$dispatch_child" 2>/dev/null || true
  fi
  dispatch_child=''
  remove_opencode_probe_output
  if [[ -n "$cursor_control_workspace" ]]; then
    case "$cursor_control_workspace" in
      "${TMPDIR:-/tmp}"/gitforgeops-cursor-control.*)
        rm -rf -- "$cursor_control_workspace"
        ;;
      *)
        printf 'Refusing to remove unexpected Cursor control workspace: %s\n' \
          "$cursor_control_workspace" >&2
        ;;
    esac
    cursor_control_workspace=''
  fi

  case "$dispatch_lock_backend" in
    lockf)
      if [[ -n "$dispatch_lock_holder" ]] && kill -0 "$dispatch_lock_holder" 2>/dev/null; then
        printf 'release\n' > "$dispatch_lock_release_file"
        wait "$dispatch_lock_holder" 2>/dev/null || true
      fi
      ;;
    flock)
      flock -u 9 2>/dev/null || true
      exec 9>&-
      ;;
  esac
  if [[ -n "$dispatch_lock_ready_dir" ]]; then
    rm -f -- "$dispatch_lock_ready_dir/ready"
    rm -f -- "$dispatch_lock_ready_dir/release"
    rmdir -- "$dispatch_lock_ready_dir" 2>/dev/null || true
  fi
  dispatch_lock_path=''
  dispatch_lock_backend=''
  dispatch_lock_holder=''
  dispatch_lock_ready_dir=''
  dispatch_lock_release_file=''
}

arm_dispatch_cleanup() {
  trap release_worktree_dispatch_lock EXIT
  trap 'forward_dispatch_signal HUP 129' HUP
  trap 'forward_dispatch_signal INT 130' INT
  trap 'forward_dispatch_signal TERM 143' TERM
}

forward_dispatch_signal() {
  local signal=$1 status=$2

  if [[ -n "$dispatch_child" ]] && kill -0 "$dispatch_child" 2>/dev/null; then
    kill -s "$signal" -- "-$dispatch_child" 2>/dev/null || true
    wait "$dispatch_child" 2>/dev/null || true
  fi
  dispatch_child=''
  exit "$status"
}

# run_dispatch_child <prompt-file> <command> [args...]
# Keep the launcher as the stable controller PID, forward cancellation to the
# CLI process group, preserve its exit status, and prevent the Linux flock
# descriptor from leaking into the worker or any daemon it starts.
run_dispatch_child() {
  local prompt_file=$1 status
  shift

  # Job control gives the worker a fresh process group and restores the default
  # SIGINT disposition that non-interactive Bash otherwise assigns to an async
  # child. The controller can then cancel the CLI and all of its descendants.
  set -m
  "$@" < "$prompt_file" 9>&- &
  dispatch_child=$!
  set +m
  if wait "$dispatch_child"; then
    status=0
  else
    status=$?
  fi
  dispatch_child=''
  return "$status"
}

prepare_cursor_control_workspace() {
  cursor_control_workspace=$(mktemp -d \
    "${TMPDIR:-/tmp}/gitforgeops-cursor-control.XXXXXX") || return 2
  chmod 0700 "$cursor_control_workspace" || return 2
  if [[ -L "$cursor_control_workspace" || ! -d "$cursor_control_workspace" ]]; then
    printf 'Cursor control workspace is not a real directory: %s\n' \
      "$cursor_control_workspace" >&2
    return 2
  fi
}

# acquire_worktree_dispatch_lock <absolute-worktree-root>
# Hold a process-scoped, worktree-specific lock until the launcher exits. This
# prevents two workers from being dispatched into the same linked worktree.
acquire_worktree_dispatch_lock() {
  local worktree_root=$1
  local git_dir owner_pid='' ready_file='' owner_file=''

  worktree_root=$(cd "$worktree_root" && pwd -P) || return 2

  git_dir=$(absolute_git_path "$worktree_root" --git-dir) || return 2
  dispatch_lock_path="$git_dir/gitforgeops-agent-dispatch.lock"

  if command -v flock >/dev/null 2>&1; then
    exec 9>> "$dispatch_lock_path"
    if ! flock -n 9; then
      IFS= read -r owner_pid < "$dispatch_lock_path" || true
      printf 'Refusing concurrent dispatch into worktree %s (lock: %s, owner pid: %s)\n' \
        "$worktree_root" "$dispatch_lock_path" "${owner_pid:-unknown}" >&2
      exec 9>&-
      dispatch_lock_path=''
      return 2
    fi
    printf '%s\n' "$$" > "$dispatch_lock_path"
    dispatch_lock_backend='flock'
  elif command -v lockf >/dev/null 2>&1; then
    dispatch_lock_ready_dir=$(mktemp -d \
      "$git_dir/gitforgeops-agent-dispatch.ready.XXXXXX") || return 2
    chmod 0700 "$dispatch_lock_ready_dir" || return 2
    ready_file="$dispatch_lock_ready_dir/ready"
    dispatch_lock_release_file="$dispatch_lock_ready_dir/release"
    owner_file="$dispatch_lock_path.owner"
    # The embedded script is intentionally single-quoted; its positional
    # parameters are expanded by the lock-holder shell, not this launcher.
    # shellcheck disable=SC2016
    lockf -k -t 0 "$dispatch_lock_path" sh -c '
      parent_pid=$1
      owner_path=$2
      ready_path=$3
      release_path=$4
      cleanup_owner() { rm -f -- "$owner_path"; }
      trap cleanup_owner EXIT
      trap "exit 129" HUP
      trap "exit 130" INT
      trap "exit 143" TERM
      printf "%s\n" "$parent_pid" > "$owner_path"
      printf "ready\n" > "$ready_path"
      while [ ! -f "$release_path" ] && kill -0 "$parent_pid" 2>/dev/null; do
        parent_state=$(ps -o stat= -p "$parent_pid" 2>/dev/null) || {
          sleep 0.1
          continue
        }
        case "$parent_state" in *Z*) break ;; esac
        sleep 0.1
      done
    ' sh "$$" "$owner_file" "$ready_file" "$dispatch_lock_release_file" \
      </dev/null >/dev/null 2>&1 &
    dispatch_lock_holder=$!
    dispatch_lock_backend='lockf'
    local ready_deadline=$((SECONDS + 30))
    while [[ ! -f "$ready_file" ]] && kill -0 "$dispatch_lock_holder" 2>/dev/null; do
      if ((SECONDS >= ready_deadline)); then
        break
      fi
      sleep 0.01
    done
    if [[ ! -f "$ready_file" ]]; then
      if [[ -f "$owner_file" ]]; then
        IFS= read -r owner_pid < "$owner_file" || true
      fi
      printf 'Refusing concurrent dispatch into worktree %s (lock: %s, owner pid: %s)\n' \
        "$worktree_root" "$dispatch_lock_path" "${owner_pid:-unknown}" >&2
      release_worktree_dispatch_lock
      return 2
    fi
  else
    printf 'Dispatch locking requires flock or lockf; neither command is available.\n' >&2
    dispatch_lock_path=''
    return 2
  fi
  arm_dispatch_cleanup
}

# Keep candidate worktrees and inherited provider variables from replacing the
# explicitly selected CLI provider. Authentication still comes from each CLI's
# normal credential store or the one provider key its launcher documents.
isolate_codex_provider() {
  unset CODEX_HOME
  unset OPENAI_API_KEY
  unset OPENAI_BASE_URL
  unset OPENAI_API_BASE
  unset OPENAI_ORG_ID
  unset OPENAI_PROJECT_ID
  unset CODEX_API_KEY
}

isolate_opencode_provider() {
  unset OPENCODE_CONFIG
  unset OPENCODE_CONFIG_DIR
  unset OPENCODE_CONFIG_CONTENT
  unset OPENCODE_API_KEY
  unset OPENCODE_AUTH_CONTENT
  export OPENCODE_DISABLE_PROJECT_CONFIG=1
  # No skills from the worktree's .claude or .agents directories either.
  export OPENCODE_DISABLE_EXTERNAL_SKILLS=1
}

# require_opencode_run_pure <opencode-bin>
# The opencode launchers dispatch with `opencode run --pure`, which skips
# external plugins; together with isolate_opencode_provider it is their config
# and plugin isolation. opencode added the flag in v1.3.4 and removed it in
# 2.x, which also moved `run` onto a shared background service the launcher's
# environment cannot reach. There is no equivalent there, so refuse before
# spawning opencode unless `run --help` declares --pure as an option. A probe
# that fails or outlives its deadline counts as unsupported.
require_opencode_run_pure() {
  local opencode_bin=$1 run_help='' version=''
  if run_opencode_probe "$opencode_bin" run --help \
    && run_help=$(< "$opencode_probe_output") \
    && opencode_help_declares_pure "$run_help"; then
    remove_opencode_probe_output
    return 0
  fi
  if run_opencode_probe "$opencode_bin" --version; then
    version=$(< "$opencode_probe_output") || version=''
  fi
  remove_opencode_probe_output
  version=${version%%$'\n'*}
  version=${version#opencode }
  printf 'opencode %s at %s does not support "opencode run --pure", which this launcher requires for config/plugin isolation.\n' \
    "${version:-(unknown version)}" "$opencode_bin" >&2
  printf 'Install an opencode release that supports it (v1.3.4 or later in the 1.x line; 2.x removed the flag) and point OPENCODE_BIN at it.\n' >&2
  return 2
}

# Only an option declaration counts: a help line whose leading option list
# (after indentation, with optional aliases) names --pure and is followed by
# the description column or the end of the line. A description or migration
# note that merely mentions --pure does not.
opencode_help_declares_pure() {
  local line alias='-{1,2}[[:alnum:]][[:alnum:]-]*'
  local declaration="^[[:space:]]*(${alias},[[:space:]]*)*--pure(,[[:space:]]*${alias})*([[:space:]]{2,}|"$'\t'"|[[:space:]]*\$)"
  while IFS= read -r line; do
    [[ "$line" =~ $declaration ]] && return 0
  done <<<"$1"
  return 1
}

# Deadline for each opencode capability probe, in tenths of a second.
OPENCODE_PROBE_TIMEOUT_TENTHS=100

# run_opencode_probe <command> [args...]
# Runs a short probe the way run_dispatch_child runs a worker (own process
# group, no stdin, no lock descriptor), but from / so that it never starts in a
# checkout, capturing its output in opencode_probe_output. A probe still running
# at the deadline is killed with its whole process group and reported as status
# 124.
run_opencode_probe() {
  local probe ticks=0 status
  remove_opencode_probe_output
  opencode_probe_output=$(mktemp "${TMPDIR:-/tmp}/gitforgeops-opencode-probe.XXXXXX") || return 2
  set -m
  (cd / && exec "$@") > "$opencode_probe_output" 2>&1 < /dev/null 9>&- &
  probe=$!
  set +m
  dispatch_child=$probe
  while kill -0 "$probe" 2>/dev/null; do
    if ((ticks >= OPENCODE_PROBE_TIMEOUT_TENTHS)); then
      kill -KILL -- "-$probe" 2>/dev/null || true
      wait "$probe" 2>/dev/null || true
      dispatch_child=''
      printf 'opencode probe "%s" did not finish within %s seconds; killed it.\n' \
        "$*" "$((OPENCODE_PROBE_TIMEOUT_TENTHS / 10))" >&2
      return 124
    fi
    sleep 0.1
    ticks=$((ticks + 1))
  done
  if wait "$probe"; then
    status=0
  else
    status=$?
  fi
  dispatch_child=''
  return "$status"
}

remove_opencode_probe_output() {
  case "$opencode_probe_output" in
    "${TMPDIR:-/tmp}"/gitforgeops-opencode-probe.*)
      rm -f -- "$opencode_probe_output"
      ;;
  esac
  opencode_probe_output=''
}

isolate_claude_provider() {
  local variable
  while IFS= read -r variable; do
    case "$variable" in
      ANTHROPIC_*|CLAUDE_*) unset "$variable" ;;
    esac
  done < <(compgen -v)
  unset MAX_THINKING_TOKENS
}

isolate_cursor_provider() {
  local variable
  while IFS= read -r variable; do
    case "$variable" in
      CURSOR_API_KEY) ;;
      CURSOR_*) unset "$variable" ;;
    esac
  done < <(compgen -v)
}

# Muse reads META_API_KEY or its stored account login; an inherited model
# override must not compete with the launcher's pinned model.
isolate_muse_provider() {
  unset MUSE_MODEL
}

# Prints the absolute physical path of an executable candidate. A relative
# result (a relative PATH entry such as `.` or `bin`) is resolved against the
# CURRENT directory, because dispatchers save the result and then `cd` into the
# worker worktree: an unresolved relative name would launch whatever same-named
# file that worktree contains instead. A bare name with no slash (alias,
# builtin or function) is not a file path and fails.
agent_bin_absolute() {
  local candidate=$1 dir
  case "$candidate" in
    /*) printf '%s\n' "$candidate" ;;
    */*)
      # Physical traversal (`-P`) so `link/../bin` resolves through the
      # symlink the way the PATH lookup did, and no inherited CDPATH: it both
      # redirects relative lookups and echoes the result into stdout.
      dir=$(CDPATH='' cd -P -- "$(dirname -- "$candidate")" 2>/dev/null && pwd -P) || return 1
      printf '%s/%s\n' "$dir" "$(basename -- "$candidate")"
      ;;
    *) return 1 ;;
  esac
}

# resolve_agent_bin <command-name> <env-var-name> [candidate-abs-path...]
# Prints the resolved absolute path on stdout; diagnostics go to stderr.
resolve_agent_bin() {
  local cmd=$1 env_var=$2
  shift 2

  local override=${!env_var:-}
  if [[ -n "$override" ]]; then
    if [[ "$override" != /* || ! -x "$override" ]]; then
      printf '%s is set but is not an executable absolute path: %s\n' \
        "$env_var" "$override" >&2
      return 127
    fi
    if agent_bin_is_conductor_owned "$override"; then
      printf '%s points at a Conductor-bundled binary: %s\n' "$env_var" "$override" >&2
      printf 'Conductor bundles lag behind; point %s at your own %s install.\n' \
        "$env_var" "$cmd" >&2
      return 127
    fi
    printf '%s\n' "$override"
    return 0
  fi

  local candidate
  for candidate in "$@"; do
    if [[ "$candidate" == /* && -x "$candidate" ]] && ! agent_bin_is_conductor_owned "$candidate"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  if command -v "$cmd" >/dev/null 2>&1; then
    candidate=$(command -v "$cmd")
    if ! candidate=$(agent_bin_absolute "$candidate") || [[ ! -x "$candidate" ]]; then
      printf '%s on PATH does not resolve to an executable absolute path.\n' "$cmd" >&2
      printf 'Install %s standalone or set %s to your own install.\n' "$cmd" "$env_var" >&2
      return 127
    fi
    if agent_bin_is_conductor_owned "$candidate"; then
      printf '%s on PATH resolves to a Conductor-bundled binary: %s\n' \
        "$cmd" "$candidate" >&2
      printf 'Install %s standalone or set %s to your own install.\n' "$cmd" "$env_var" >&2
      return 127
    fi
    printf '%s\n' "$candidate"
    return 0
  fi

  printf '%s CLI not found.\n' "$cmd" >&2
  printf 'Install it standalone or set %s to an absolute path.\n' "$env_var" >&2
  return 127
}
