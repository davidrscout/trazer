#!/usr/bin/env sh
set -eu

DEST="${HOME}/.claude/skills/trazer"
mkdir -p "$(dirname "$DEST")"

if [ -d "$DEST" ]; then
  echo "Updating existing installation at $DEST..."
  rm -rf "$DEST"
fi

cp -R "$(pwd)" "$DEST"
rm -rf "$DEST/.git" "$DEST/resources/scripts/__pycache__"

echo "Trazer installed to $DEST"
echo "Restart your AI agent (Claude Code / OpenCode) to load the skill."
