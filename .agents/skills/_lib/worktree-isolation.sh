# shellcheck shell=bash
#
# Keeps an agent CLI from loading its configuration out of the worktree it is
# started in. Sourced by .agents/skills/*/scripts/dispatch-agent.sh together
# with resolve-agent-bin.sh.
#
# A worktree often holds a branch the operator has not reviewed yet, and agent
# CLIs load plugins, hooks, MCP servers, settings and skills from their working
# directory. Two independent layers keep the branch from choosing those:
#   1. each launcher turns project-level configuration off with the CLI's own
#      flags or environment variables;
#   2. require_unchanged_agent_config refuses to start when the worktree holds
#      such a file that the default branch does not hold in the same form.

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
  # Not configuration for any launched CLI: plain-text rules the briefs tell
  # workers to read, nested worktrees, and lock files an earlier session left.
  ':(top,icase,exclude,glob).claude/rules/**/*.md'
  ':(top,icase,exclude).claude/worktrees'
  ':(top,icase,exclude,glob).claude/*.lock'
)

# list_changed_agent_config <worktree-root> <base-commit> <scratch-dir>
# Writes the NUL-separated paths to <scratch-dir>/paths. It compares the files
# on disk, because those are what a CLI loads, and uses its own index, so
# ignored files and index flags such as assume-unchanged hide nothing.
list_changed_agent_config() {
  local worktree_root=$1 base=$2 scratch=$3
  (
    export GIT_INDEX_FILE="$scratch/index"
    git -C "$worktree_root" -c core.fsmonitor=false read-tree "$base" \
      && git -C "$worktree_root" -c core.fsmonitor=false diff --name-only -z \
        --no-ext-diff --no-textconv --no-renames --no-relative --diff-filter=d \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" > "$scratch/paths" \
      && git -C "$worktree_root" -c core.fsmonitor=false ls-files -z --others \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" >> "$scratch/paths"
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
    if list_changed_agent_config "$worktree_root" "$base" "$scratch"; then
      while IFS= read -r -d '' path; do
        # Finder metadata; a directory or link of that name still counts.
        if [[ "$path" == */.DS_Store && ! -L "$worktree_root/$path" ]]; then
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
