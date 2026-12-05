"""dial_display_memo.py -- the one-slot memo the renderers share.

A frame is often drawn again with the same inputs (a pulse step, a page of a
list, a press flash), and the expensive part (a blurred ground, a strip of
rows, the two ends of a pulse) depends on a few of them. A LastValue holds
the last value made for one key. Every memo registers itself, so one call
clears them all for a test that wants a clean slate.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

_ALL: "list[LastValue]" = []


class LastValue:
    """The last value put under a key, and what it was made from. The key is
    compared by equality; the *anchor* (a base image, which is large and has
    no cheap equality) by identity, and held so its identity cannot be
    reused while the entry lives."""

    __slots__ = ("_anchor", "_key", "_value")

    def __init__(self) -> None:
        self.clear()
        _ALL.append(self)

    def get(self, key, anchor=None):
        """The value put for this *key* and *anchor*, or None."""
        if self._value is not None and self._anchor is anchor and self._key == key:
            return self._value
        return None

    def put(self, key, value, anchor=None):
        """Remember *value* for *key* and *anchor*, replacing the last; returns it."""
        self._anchor, self._key, self._value = anchor, key, value
        return value

    def clear(self) -> None:
        self._anchor = self._key = self._value = None


def clear_all() -> None:
    """Empty every memo (a test hook, with the other render caches)."""
    for memo in _ALL:
        memo.clear()
