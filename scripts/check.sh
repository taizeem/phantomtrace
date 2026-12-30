#!/usr/bin/env bash
# Run every quality check. Stops at the first failure.
set -euo pipefail
cd "$(dirname "$0")/.."

uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest -q -rs
(cd dashboard && npm test && npm run build)
echo "All checks passed."