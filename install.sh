#!/usr/bin/env sh
set -eu

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEST="$HOME/.config/opencode/skills/trazer"

mkdir -p "$(dirname "$DEST")"
rm -rf "$DEST"
mkdir -p "$DEST"
cp -R "$SRC_DIR"/. "$DEST"/
rm -rf "$DEST/.git" "$DEST/__pycache__" "$DEST/resources/scripts/__pycache__"
find "$DEST" \( -name "*.db" -o -name "*.db-wal" -o -name "*.db-shm" -o -name "*.pyc" \) -delete 2>/dev/null || true

if [ -f "$SRC_DIR/resources/opencode/trazer.md" ]; then
    mkdir -p "$HOME/.config/opencode/commands"
    cp "$SRC_DIR/resources/opencode/trazer.md" "$HOME/.config/opencode/commands/trazer.md"
    echo "OpenCode command /trazer installed to $HOME/.config/opencode/commands/trazer.md"
fi

echo "Trazer installed to OpenCode: $DEST"
echo "Restart OpenCode to load the updated skill."
