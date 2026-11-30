#!/usr/bin/env bash
# The repo's checks. Exit 0 only when the branch is fit to review.
#
# The gate runs this script from the main checkout with the job's worktree as
# the working directory. Keep it fast, deterministic and non-interactive: no
# watch modes, no prompts, nothing that rewrites files.
set -euo pipefail

[ -d .venv ] || python -m venv .venv
python=.venv/Scripts/python
[ -x "$python" ] || python=.venv/bin/python

"$python" -m pip install --quiet --disable-pip-version-check -e ".[dev]"
"$python" -m ruff check .
"$python" -m ruff format --check .
"$python" -m pytest -q
