"""Gathers the guides in docs/ into build/ for the two parts of the site.

The users part is served at the root and the engineering part under
engineering/. Each takes only its own guides (sections.py decides which);
hooks.py rewrites the links between them.
"""
import shutil
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
from sections import is_engineering  # noqa: E402

docs = here.parent / "docs"
build = here / "build"
shutil.rmtree(build, ignore_errors=True)

ignore = shutil.ignore_patterns("working")
users, eng = build / "src-users", build / "src-engineering"
shutil.copytree(docs, users, ignore=ignore)
shutil.copytree(docs, eng, ignore=ignore)

# The engineering part has its own home page; README.md is GitHub's index of
# the folder and the site has a menu instead.
(eng / "index.md").unlink(missing_ok=True)
shutil.copy(here / "content" / "engineering" / "index.md", eng / "index.md")
(users / "README.md").unlink(missing_ok=True)
(eng / "README.md").unlink(missing_ok=True)

shutil.rmtree(users / "architecture", ignore_errors=True)
for md in users.rglob("*.md"):
    if is_engineering(md.relative_to(users).as_posix()):
        md.unlink()
for md in eng.rglob("*.md"):
    rel = md.relative_to(eng).as_posix()
    if not is_engineering(rel) and rel != "index.md":
        md.unlink()

print(f"staged {docs}")
