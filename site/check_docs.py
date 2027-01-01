"""Checks docs/ the way GitHub and the site will show them.

    python3 site/check_docs.py [DOCS_DIR] [WORD_LIST]

DOCS_DIR defaults to the repository's docs/. WORD_LIST defaults to
site/doc-checks.local.json, a private file that is never committed
(.gitignore): {"names": [...], "allowed_ips": [...]}. names are words no page
may contain (host names, user names, local paths), matched in lower case;
allowed_ips are the example addresses the guides may show.

Every relative link and image must exist, every #anchor must match a heading
(GitHub style), and no page may carry an em-dash, "iOS", a listed name, a
private IP address outside the allowed list, or a reference to the working
notes. A placeholder such as <country> outside code marks is hidden by the
site as an unknown HTML tag, so it must be written &lt;country&gt;. A list
item straight after a separate paragraph of the item before it needs a blank
line above it, or the site runs the two together. Exit status 1 on any
problem, 2 if the word list is missing.
"""
import html
import json
import re
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
docs = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here.parent / "docs"
words = Path(sys.argv[2]) if len(sys.argv) > 2 else here / "doc-checks.local.json"
if not words.is_file():
    print(f"no word list at {words}: the check cannot run without it")
    sys.exit(2)
config = json.loads(words.read_text(encoding="utf-8"))
NAMES = tuple(n.lower() for n in config.get("names", []))
ALLOWED_IPS = set(config.get("allowed_ips", []))
IP = re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?:/\d+)?")


def slug(text):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text).replace("`", "")
    text = html.unescape(re.sub(r"<[^>]+>", "", text)).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


anchors = {}


def anchors_of(path):
    if path not in anchors:
        seen, out, fence = {}, set(), False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("```"):
                fence = not fence
            m = None if fence else re.match(r"#{1,6} (.+?)\s*#*\s*$", line)
            if m:
                s = slug(m.group(1))
                n = seen.get(s, 0)
                out.add(s if n == 0 else f"{s}-{n}")
                seen[s] = n + 1
            for a in re.findall(r'<a (?:id|name)="([^"]+)"', line):
                out.add(a)
        anchors[path] = out
    return anchors[path]


# The HTML the guides use on purpose; any other tag outside code is a placeholder.
TAGS = {"a", "img", "br", "details", "summary", "sup", "sub", "kbd", "picture",
        "source", "table", "thead", "tbody", "tr", "td", "th", "p", "div", "span"}
TAG = re.compile(r"</?([A-Za-z][\w.-]*)[^>]*>")
MARKER = re.compile(r"^(\d+\.|[-*+]) +")


def run_on_items(lines):
    """Line numbers of list items that the site would join to the item before."""
    fence, item, blank, prev = False, False, False, ""
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fence = not fence
        if fence:
            prev = line
            continue
        if MARKER.match(line):
            if item and blank and prev.startswith(" ") and prev.strip() and not MARKER.match(prev.lstrip()):
                yield n
            item, blank = True, False
        elif not line.strip():
            blank = blank or item
        elif not line.startswith(" "):
            item = False
        prev = line


LINK = re.compile(r"\]\(([^)\s]+)\)|<img[^>]*\ssrc=\"([^\"]+)\"")
problems = 0
for page in sorted(docs.rglob("*.md")):
    rel = page.relative_to(docs).as_posix()
    if rel.startswith("working/"):
        continue
    text = page.read_text(encoding="utf-8")
    body = re.sub(r"```.*?```", "", text, flags=re.S)
    fence = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            fence = not fence
        if not fence and not line.startswith("    "):
            for tag in TAG.finditer(re.sub(r"`[^`]*`", "", line)):
                if tag.group(1).lower() not in TAGS:
                    print(f"{rel}:{n}: {tag.group(0)} is hidden on the site; write &lt;...&gt;"); problems += 1
        low = line.lower()
        if "\u2014" in line:
            print(f"{rel}:{n}: em-dash"); problems += 1
        if re.search(r"\biOS\b", line):
            print(f"{rel}:{n}: iOS"); problems += 1
        if "docs/working" in low or any(x in low for x in NAMES) or any(ip not in ALLOWED_IPS for ip in IP.findall(line)):
            print(f"{rel}:{n}: host, IP or internal reference"); problems += 1
    for n in run_on_items(text.splitlines()):
        print(f"{rel}:{n}: list item needs a blank line above it"); problems += 1
    for m in LINK.finditer(body):
        target = m.group(1) or m.group(2)
        if re.match(r"[a-z]+:", target) or target.startswith("<"):
            continue
        path, _, anchor = target.partition("#")
        dest = (page.parent / path).resolve() if path else page
        if not dest.exists():
            print(f"{rel}: missing {target}"); problems += 1
            continue
        if anchor and dest.suffix == ".md" and anchor not in anchors_of(dest):
            print(f"{rel}: no anchor {target}"); problems += 1
print(f"{problems} problems")
sys.exit(1 if problems else 0)
