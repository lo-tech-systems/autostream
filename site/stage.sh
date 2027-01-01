#!/bin/bash
# Builds the documentation site from docs/.
#   site/stage.sh          build, then serve on http://127.0.0.1:8000
#                          (the users part reloads as you edit; rerun for engineering)
#   site/stage.sh build    build into site/build/site
# Locally it uses a virtual environment (DOCS_VENV, default
# ~/.venvs/autostream-docs), made from requirements.txt if missing. In CI the
# workflow installs requirements.txt itself and sets CI.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${CI:-}" ]; then
  py=python3
else
  venv="${DOCS_VENV:-$HOME/.venvs/autostream-docs}"
  [ -x "$venv/bin/mkdocs" ] || { python3 -m venv "$venv"; "$venv/bin/pip" install -q -r "$here/requirements.txt"; }
  py="$venv/bin/python"
fi
cd "$here"
export PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}"
"$py" stage.py
"$py" -m mkdocs build -q --strict -f mkdocs-engineering.yml
# The users part carries the built engineering part as static files.
cp -a build/site-engineering build/src-users/engineering
if [ "${1:-serve}" = build ]; then
  "$py" -m mkdocs build -q --strict -f mkdocs.yml
else
  "$py" -m mkdocs serve -a 127.0.0.1:8000 -f mkdocs.yml
fi
