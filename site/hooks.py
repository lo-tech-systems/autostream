"""Rewrites links that cross between the users site and the engineering site.

The users site is served at the root and the engineering site at engineering/.
A link from one to a guide that lives on the other is rewritten to that guide's
address there, relative to the page it is on.
"""
import posixpath
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sections import is_engineering, page_url  # noqa: E402

# Cross-site links are marked with a scheme so the build does not look for
# them among its own pages, then unmarked in the finished HTML.
XSITE = "xsite:"

LINK = re.compile(r"\]\(([^)\s#]+\.md)(#[^)\s]*)?\)")


def on_page_markdown(markdown, page, config, files):
    role = config["extra"]["site_role"]
    here = posixpath.dirname(page.file.src_uri)
    depth = page.file.src_uri.count("/")

    def fix(m):
        target, anchor = m.group(1), m.group(2) or ""
        if "://" in target:
            return m.group(0)
        src = posixpath.normpath(posixpath.join(here, target))
        is_eng = is_engineering(src)
        if role == "users" and is_eng:
            return "](" + XSITE + "../" * depth + "engineering/" + page_url(src) + anchor + ")"
        if role == "engineering" and not is_eng and src not in ("index.md",):
            return "](" + XSITE + "../" * (depth + 1) + page_url(src) + anchor + ")"
        return m.group(0)

    return _reindent_lists(LINK.sub(fix, markdown))


def on_page_content(html, page, config, files):
    return html.replace('href="' + XSITE, 'href="')


# GitHub continues a list item at the item's own text column ("1. " is three
# characters); Python-Markdown needs four spaces. Re-indent continuation lines
# under top-level list items so numbered steps keep counting on the site.
MARKER = re.compile(r"^(\d+\.|[-*+]) +")


def _reindent_lists(markdown):
    out, width, fence = [], 0, False
    for line in markdown.split("\n"):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if indent == 0 and stripped.startswith("```"):
            fence = not fence
            width = 0
        if fence:
            out.append(line)
            continue
        m = MARKER.match(line)
        if m:
            width = len(m.group(0))
        elif stripped and indent == 0:
            width = 0
        elif width and width < 4 and stripped and indent >= width:
            line = " " * (4 + indent - width) + stripped
        out.append(line)
    return "\n".join(out)
