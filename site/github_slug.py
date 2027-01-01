"""Heading anchors made the way GitHub makes them, so a link written for
GitHub's view of the guides also works on the site."""
import re


def slugify(value, separator="-"):
    value = value.strip().lower()
    value = re.sub(r"[^\w\- ]", "", value)
    return value.replace(" ", "-")
