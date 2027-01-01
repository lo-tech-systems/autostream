# The documentation site

The guides in `docs/` are written to read on GitHub as they are. This folder
builds the same files into the site at https://autostream.lo-tech.co.uk/, in
the lo-tech.co.uk look. The pages are not changed; the look is added at build
time.

- `mkdocs.yml` builds the users part, served at the root.
  `mkdocs-engineering.yml` builds the engineering part, served under
  `engineering/`.
- `sections.py` says which guides belong to the engineering part.
- `stage.py` copies `docs/` into `build/` and gives each part its own guides.
- `hooks.py` rewrites links between the two parts, and re-indents list
  continuations the way GitHub reads them.
- `github_slug.py` makes heading anchors match GitHub's, so one link works in
  both places.
- `theme/` holds the lo-tech styles, footer, logo, icon and the Fira Sans fonts
  (SIL Open Font License, see `theme/assets/fonts/OFL.txt`).
- `content/engineering/index.md` is the engineering part's home page.
- `requirements.txt` pins the tools, so the published build matches a local one.

## Preview and build

    site/stage.sh          # build and serve on http://127.0.0.1:8000
    site/stage.sh build    # build into site/build/site

The `.github/workflows/docs.yml` workflow builds the site and publishes it with
GitHub Pages on a push to `main` that changes `docs/` or `site/`.

## Checking the guides

    python3 site/check_docs.py

It checks every link, image and anchor, and the house wording rules. It also
reads a private word list, `site/doc-checks.local.json`, which `.gitignore`
keeps out of the repository; without it the check stops. Run it before every
push.
