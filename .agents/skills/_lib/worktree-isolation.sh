# shellcheck shell=bash
#
# Keeps an agent CLI from loading its configuration out of the worktree it is
# started in. Sourced by .agents/skills/*/scripts/dispatch-agent.sh together
# with resolve-agent-bin.sh.
#
# A worktree often holds a branch the operator has not reviewed yet, and agent
# CLIs load plugins, hooks, MCP servers, settings and skills from their working
# directory. Two layers keep the branch from choosing those:
#   1. each launcher keeps project-level configuration off through the CLI's
#      own flags, environment variables or workspace trust;
#   2. require_unchanged_agent_config refuses to start when the worktree holds
#      such a file that the default branch does not hold in the same form.
# Antigravity is the exception: its flag covers only skills and slash commands,
# so layer 2 alone keeps out its hooks, MCP servers and plugins, and
# --allow-agent-config-changes lets the worktree's versions load.

# Worktree-root entries that at least one dispatched CLI can load. An entry
# covers the file itself and everything below it. Matching ignores case,
# because the CLIs find these files on case-insensitive file systems too.
AGENT_CONFIG_PATHSPECS=(
  ':(top,icase).agent'
  ':(top,icase).agents'
  ':(top,icase).claude'
  ':(top,icase).codex'
  ':(top,icase).gemini'
  ':(top,icase).muse'
  ':(top,icase).opencode'
  ':(top,icase).mcp.json'
  ':(top,icase)opencode.json'
  ':(top,icase)opencode.jsonc'
  ':(top,icase)GEMINI.md'
  ':(top,icase)AGENTS.override.md'
  ':(top,icase)CLAUDE.local.md'
  # Left out: plain-text rules, nested worktrees, and lock files an earlier
  # session left. The briefs tell every worker to read the rules, so refusing to
  # start would protect nothing. The root AGENTS.md and CLAUDE.md are not listed
  # above for the same reason.
  ':(top,icase,exclude,glob).claude/rules/**/*.md'
  ':(top,icase,exclude).claude/worktrees'
  ':(top,icase,exclude,glob).claude/*.lock'
)

# print_disk_entry <worktree-root> <path>
# Prints "<mode> <object>" for a file as it is on disk, the way ls-files --stage
# prints a tracked one. Prints nothing for a directory or a special file.
print_disk_entry() {
  local worktree_root=$1 path=$2 mode='100644'
  if [[ -L "$worktree_root/$path" ]]; then
    printf '120000 '
    readlink -n -- "$worktree_root/$path" | git -C "$worktree_root" hash-object --stdin
  elif [[ -f "$worktree_root/$path" ]]; then
    if [[ -x "$worktree_root/$path" ]]; then mode='100755'; fi
    printf '%s ' "$mode"
    git -C "$worktree_root" hash-object --no-filters -- "$path"
  fi
}

# list_changed_agent_config <worktree-root> <base-commit> <scratch-dir>
# Writes the NUL-separated paths to <scratch-dir>/paths. It compares the files
# on disk, because those are what a CLI loads, and uses its own index, so
# ignored files and index flags such as assume-unchanged hide nothing. It hashes
# the raw bytes, because `git diff` first applies line-ending settings and the
# attributes of the branch.
list_changed_agent_config() {
  local worktree_root=$1 base=$2 scratch=$3 entry='' path=''
  (
    # An inherited setting, literal mode above all, would change what the
    # pathspecs match.
    unset GIT_LITERAL_PATHSPECS GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_ICASE_PATHSPECS
    export GIT_INDEX_FILE="$scratch/index"
    git -C "$worktree_root" -c core.fsmonitor=false read-tree "$base" \
      && git -C "$worktree_root" -c core.fsmonitor=false ls-files -z --stage \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" > "$scratch/tracked" \
      && git -C "$worktree_root" -c core.fsmonitor=false ls-files -z --others \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" > "$scratch/paths" \
      || exit 1
    while IFS= read -r -d '' entry; do
      path=${entry#*$'\t'}
      # A deleted file cannot be loaded.
      [[ -e "$worktree_root/$path" || -L "$worktree_root/$path" ]] || continue
      [[ "$(print_disk_entry "$worktree_root" "$path") 0" == "${entry%%$'\t'*}" ]] \
        || printf '%s\0' "$path" >> "$scratch/paths" \
        || exit 1
    done < "$scratch/tracked"
  )
}

# require_unchanged_agent_config <worktree-root> <allow-changes: true|false>
# Returns 2 when the worktree adds or changes a loadable file compared with the
# point where it left the default branch, or when that cannot be determined.
# `true` (the launchers' --allow-agent-config-changes) reports and continues.
# Call it with the worktree dispatch lock held, so no other launched worker
# changes the files between the comparison and the start.
require_unchanged_agent_config() {
  local worktree_root=$1 allow_changes=$2
  local base_ref='' base='' scratch='' path='' compared='true'
  local changed=()

  base_ref=$(git -C "$worktree_root" symbolic-ref --quiet refs/remotes/origin/HEAD) \
    || base_ref='refs/remotes/origin/main'
  if base=$(git -C "$worktree_root" merge-base HEAD "$base_ref" 2>/dev/null); then
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/gitforgeops-agent-config.XXXXXX") || return 2
    # Git resolves the index path from the worktree, not from here.
    scratch=$(CDPATH='' cd -- "$scratch" && pwd -P) || return 2
    if list_changed_agent_config "$worktree_root" "$base" "$scratch"; then
      while IFS= read -r -d '' path; do
        # Finder metadata; anything but a regular file of that name still counts.
        if [[ "$path" == */.DS_Store && -f "$worktree_root/$path" && ! -L "$worktree_root/$path" ]]; then
          continue
        fi
        changed+=("$path")
      done < "$scratch/paths"
    else
      compared='false'
    fi
    rm -rf -- "$scratch"
  else
    compared='false'
  fi

  if [[ "$compared" == 'false' ]]; then
    printf 'Cannot compare agent configuration in %s with %s.\n' \
      "$worktree_root" "$base_ref" >&2
    if [[ "$allow_changes" == 'true' ]]; then
      printf 'Continuing because --allow-agent-config-changes was given.\n' >&2
      return 0
    fi
    printf 'Refusing to start. Run "git fetch origin" in a full clone and try again.\n' >&2
    return 2
  fi

  ((${#changed[@]})) || return 0

  printf 'This worktree adds or changes files an agent CLI can load at startup (compared with %s at %s):\n' \
    "$base_ref" "$base" >&2
  printf '  %q\n' "${changed[@]}" >&2
  if [[ "$allow_changes" == 'true' ]]; then
    printf 'Continuing because --allow-agent-config-changes was given.\n' >&2
    return 0
  fi
  printf 'Refusing to start. If they came from the default branch, run "git fetch origin" and try again.\n' >&2
  printf 'Pass --allow-agent-config-changes only for a branch you wrote yourself or have fully reviewed.\n' >&2
  return 2
}
