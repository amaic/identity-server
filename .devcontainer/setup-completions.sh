#!/usr/bin/env bash
# Installs bash tab completion for dotnet, docker and npm.
# Files are lazy-loaded by bash-completion from the user completion directory.
set -u

dir="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
mkdir -p "$dir"

generate() {
  local name="$1"
  shift
  if ! command -v "$name" >/dev/null 2>&1; then
    echo "setup-completions: '$name' not found, skipping" >&2
    return 0
  fi
  local tmp
  tmp="$(mktemp)"
  if "$@" >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    mv "$tmp" "$dir/$name"
    echo "setup-completions: installed $name"
  else
    rm -f "$tmp"
    echo "setup-completions: failed to generate completion for '$name'" >&2
  fi
}

generate dotnet dotnet completions script bash
generate docker docker completion bash
generate npm npm completion

# Make sure bash-completion itself is available in interactive shells.
if ! grep -q "bash_completion" "$HOME/.bashrc" 2>/dev/null; then
  cat >>"$HOME/.bashrc" <<'EOF'

if ! shopt -oq posix && [ -f /usr/share/bash-completion/bash_completion ]; then
  . /usr/share/bash-completion/bash_completion
fi
EOF
fi
