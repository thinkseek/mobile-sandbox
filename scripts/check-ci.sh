#!/usr/bin/env bash
# Single-source local CI and GitHub Actions entrypoint for thinkseek/mobile-sandbox.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$repo_root"

node_major=$(node -p 'Number(process.versions.node.split(".")[0])')
if [ "$node_major" -lt 22 ]; then
  echo "error: Node.js >= 22 required (found $(node -v))" >&2
  exit 1
fi

echo "==> [1/4] Checking shell & helper script syntax (bash -n / py_compile / perl -c)"
shopt -s nullglob
sh_files=(scripts/*.sh scripts/vm/*.sh)
py_files=(scripts/vm/*.py)
pl_files=(scripts/vm/*.pl)
shopt -u nullglob
for f in "${sh_files[@]}"; do
  bash -n "$f"
done
if [ "${#py_files[@]}" -gt 0 ] && command -v python3 >/dev/null 2>&1; then
  python3 -B -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(p).read_text(encoding="utf-8"), p) for p in sys.argv[1:]]' "${py_files[@]}"
fi
if [ "${#pl_files[@]}" -gt 0 ] && command -v perl >/dev/null 2>&1; then
  for f in "${pl_files[@]}"; do
    perl -c "$f" >/dev/null
  done
fi

echo "==> [2/4] Running unit tests (npm test)"
npm test

echo "==> [3/4] Checking feature-map registry (npm run check:registry)"
npm run check:registry

echo "==> [4/4] Checking Cairn kernel sync & lint (optional if cairnc present)"
if [ -n "${CAIRNC_BIN:-}" ] || command -v cairnc >/dev/null 2>&1; then
  cairnc_bin="${CAIRNC_BIN:-cairnc}"
  npm run cairn:verify
  "$cairnc_bin" lint spec/sandbox_kernel.ca --json
else
  echo "info: cairnc not found in PATH; skipping optional cairn:verify and cairnc lint"
fi

echo "==> check-ci: PASS"
