#!/usr/bin/env bash
# Points this repository's git hooks at tools/hooks. Run once after every fresh clone.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
TOP="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$TOP" config core.hooksPath tools/hooks
echo "hooks installed for $TOP"
