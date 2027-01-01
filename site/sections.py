"""Which guides belong to the engineering site. Everything else is for users."""

ENGINEERING = {
    "APPLIANCE-MODEL.md", "CLIENT-PROTOCOL.md", "APPLIANCE-FEDERATION.md",
    "STATUS-API.md", "AUTOSTREAM-MONITOR.md", "AUTOSTREAM-MONITOR-API.md",
    "LOG-LEVEL-API.md", "API-ERROR-CONTRACT.md", "SETTINGS-APPLY.md",
    "ADDING-AUDIO-BACKEND.md", "ADDING-TRACK-ID-PROVIDER.md",
    "dial/ARCHITECTURE.md", "dial/DIAL_PROTOCOL.md", "WIFI-WATCHER.md",
}


def is_engineering(src: str) -> bool:
    """True for a guide that belongs to the engineering site."""
    return (src in ENGINEERING or src == "dial/MODULES.md"
            or src.startswith(("architecture/", "reference/")))


def page_url(src: str) -> str:
    """The site address of a Markdown file, relative to its site's root."""
    if src in ("index.md", "README.md"):
        return "index.html"
    if src.endswith("/README.md") or src.endswith("/index.md"):
        return src.rsplit("/", 1)[0] + "/index.html"
    return src[:-3] + ".html"
