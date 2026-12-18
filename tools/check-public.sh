#!/usr/bin/env bash
# Scans the tree of this public repository for private references (see public-denylist.txt) and for key files.
#   check-public.sh [repo-dir]                  scan the tracked files
#   check-public.sh --staged [repo-dir]         scan the staged index
#   check-public.sh --commit <sha> [repo-dir]   scan the tree and file names of one commit
#   check-public.sh --message <file>            scan a commit message
# Also blocks file names *.pfx, *.p12, *.key and *.snk, except build/LicenseKeyLib.public.snk.
# Reads tools/public-denylist.local.txt too, when present (untracked, private terms).
# Exit 0 when clean, 1 when something matched, 2 on usage errors.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PATTERNS="$(mktemp)"; trap 'rm -f "$PATTERNS"' EXIT
for list in "$HERE/public-denylist.txt" "$HERE/public-denylist.local.txt"; do
  [ -f "$list" ] && { grep -v -E '^[[:space:]]*(#|$)' "$list" | tr -d '\r'; echo; }
done | grep -v '^$' > "$PATTERNS"

if [ "${1:-}" = "--message" ]; then
  [ -f "${2:-}" ] || { echo "usage: $0 --message <file>" >&2; exit 2; }
  grep -v '^#' "$2" | grep -n -i -E -f "$PATTERNS"; rc=${PIPESTATUS[1]}
  if [ $rc -eq 0 ]; then
    echo "check-public: the commit message contains private references (above)." >&2
    exit 1
  fi
  [ $rc -eq 1 ] || { echo "check-public: grep failed (exit $rc)." >&2; exit 2; }
  exit 0
fi

MODE=tree; COMMIT=
if [ "${1:-}" = "--staged" ]; then MODE=staged; shift
elif [ "${1:-}" = "--commit" ]; then
  [ -n "${2:-}" ] || { echo "usage: $0 --commit <sha> [repo]" >&2; exit 2; }
  MODE=commit; COMMIT="$2"; shift 2
fi
REPO="${1:-$HERE/..}"
cd "$REPO" || exit 2

# The denylists name the patterns, so they are not scanned themselves.
SKIP=(-- . ':(exclude)tools/public-denylist.txt' ':(exclude)tools/public-denylist.local.txt')
KEYFILES='\.(pfx|p12|key|snk)$'
ALLOWED='build/LicenseKeyLib.public.snk'

# Exit 2 when a scan fails for any reason other than "no matches" (git grep and grep exit 1 then).
fail() { echo "check-public: $1 failed (exit $2)." >&2; exit 2; }
if [ "$MODE" = staged ]; then
  hits="$(git grep --cached -n -I -i -E -f "$PATTERNS" "${SKIP[@]}")"; rc=$?
  [ $rc -le 1 ] || fail "git grep" $rc
  files="$(git diff --cached --name-only --diff-filter=ACR)" || fail "git diff" $?
elif [ "$MODE" = commit ]; then
  git rev-parse --verify --quiet "$COMMIT^{commit}" >/dev/null || { echo "check-public: unknown commit '$COMMIT'." >&2; exit 2; }
  hits="$(git grep -n -I -i -E -f "$PATTERNS" "$COMMIT" "${SKIP[@]}")"; rc=$?
  [ $rc -le 1 ] || fail "git grep" $rc
  files="$(git ls-tree -r --name-only "$COMMIT")" || fail "git ls-tree" $?
else
  hits="$(git grep -n -I -i -E -f "$PATTERNS" "${SKIP[@]}")"; rc=$?
  [ $rc -le 1 ] || fail "git grep" $rc
  files="$(git ls-files)" || fail "git ls-files" $?
fi
files="$(printf '%s\n' "$files" | grep -v -x -e 'tools/public-denylist.txt' -e 'tools/public-denylist.local.txt')"
names="$(printf '%s\n' "$files" | grep -i -E -f "$PATTERNS")"; rc=$?; [ $rc -le 1 ] || fail "grep" $rc
keys="$(printf '%s\n' "$files" | grep -i -E "$KEYFILES" | grep -v -x -F "$ALLOWED")"
status=0
if [ -n "$hits" ]; then echo "$hits"; status=1; fi
if [ -n "$names" ]; then echo "file names:"; echo "$names"; status=1; fi
if [ -n "$keys" ]; then echo "key files (only $ALLOWED may be committed):"; echo "$keys"; status=1; fi
[ $status -ne 0 ] && echo "check-public: private references found in the public tree (above)." >&2
exit $status
