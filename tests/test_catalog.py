"""tests/test_catalog.py -- Apple catalog duration lookup, fake HTTP."""
from __future__ import annotations

import json
import sys
from pathlib import Path

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from track_id import catalog  # noqa: E402


def clear_cache():
    catalog._cache.clear()
    catalog._album_cache.clear()


def fetch_ok(url, timeout):
    assert "id=687198309" in url
    return json.dumps({"resultCount": 1, "results": [
        {"trackId": 687198309, "trackTimeMillis": 213000}]}).encode()


def test_lookup_duration_and_cache():
    clear_cache()
    calls = []
    def fetch(url, timeout):
        calls.append(url)
        return fetch_ok(url, timeout)
    assert catalog.lookup_duration_seconds("687198309", fetch=fetch) == 213.0
    assert catalog.lookup_duration_seconds("687198309", fetch=fetch) == 213.0
    assert len(calls) == 1  # cached


def test_lookup_failures_degrade_to_none():
    clear_cache()
    def boom(url, timeout):
        raise OSError("down")
    assert catalog.lookup_duration_seconds("123", fetch=boom) is None
    assert catalog.lookup_duration_seconds("", fetch=fetch_ok) is None
    assert catalog.lookup_duration_seconds("abc", fetch=fetch_ok) is None


def test_implausible_duration_rejected():
    clear_cache()
    def short(url, timeout):
        return json.dumps({"results": [{"trackTimeMillis": 5000}]}).encode()
    assert catalog.lookup_duration_seconds("999", fetch=short) is None


def test_failed_lookup_not_cached():
    clear_cache()
    def boom(url, timeout):
        raise OSError("down")
    assert catalog.lookup_duration_seconds("687198309", fetch=boom) is None
    # A transient failure must not poison the track for the process
    # lifetime: the next identification retries the lookup.
    assert catalog.lookup_duration_seconds(
        "687198309", fetch=fetch_ok) == 213.0


def test_shazam_key_lookup_empty_falls_back_to_search():
    # Live 2026-12-10: Shazam track.key 5231871 (Schism) is not an
    # iTunes trackId; /lookup?id=5231871 returns zero results, so
    # duration was null and no predicted-end probe ever armed.
    clear_cache()
    calls = []
    def fetch(url, timeout):
        calls.append(url)
        if "/lookup" in url:
            return json.dumps({"resultCount": 0, "results": []}).encode()
        assert "/search" in url
        return json.dumps({"resultCount": 3, "results": [
            {"trackId": 445151359, "trackName": "Schism",
             "artistName": "The Metal Heroes",
             "collectionName": "The Ultimate Tribute To Tool",
             "trackTimeMillis": 206785},
            {"trackId": 1474185654, "trackName": "Schism",
             "artistName": "TOOL", "collectionName": "Lateralus",
             "trackTimeMillis": 407861},
        ]}).encode()
    assert catalog.lookup_duration_seconds(
        "5231871", title="Schism", artist="TOOL", album="Lateralus",
        fetch=fetch) == 407.861
    # Cached under the Shazam key: no second round trip.
    assert catalog.lookup_duration_seconds(
        "5231871", title="Schism", artist="TOOL", album="Lateralus",
        fetch=fetch) == 407.861
    assert len(calls) == 2


def test_parenthetical_variant_on_recognised_album():
    # Live 2026-12-10: Beck "Dreams" (Colors), Shazam key 269068892;
    # catalog row is "Dreams (Colors Mix)" 296996ms on Colors, so the
    # exact title match found nothing and duration stayed null.
    clear_cache()
    def fetch(url, timeout):
        if "/lookup" in url:
            return json.dumps({"resultCount": 0, "results": []}).encode()
        return json.dumps({"resultCount": 3, "results": [
            {"trackName": "Dreams (Live)", "artistName": "Beck",
             "collectionName": "Live Album", "trackTimeMillis": 310000},
            {"trackName": "Dreams (Colors Mix)", "artistName": "Beck",
             "collectionName": "Colors", "trackTimeMillis": 296996},
            {"trackName": "Dear Life", "artistName": "Beck",
             "collectionName": "Colors", "trackTimeMillis": 224237},
        ]}).encode()
    assert catalog.lookup_duration_seconds(
        "269068892", title="Dreams", artist="Beck", album="Colors",
        fetch=fetch) == 296.996
    # Without the recognised album the variant must not be trusted.
    clear_cache()
    assert catalog.lookup_duration_seconds(
        "269068892", title="Dreams", artist="Beck", album="",
        fetch=fetch) is None


def test_album_tracklist_search_then_lookup_and_cache():
    clear_cache()
    calls = []
    def fetch(url, timeout):
        calls.append(url)
        if "/search" in url:
            assert "entity=song" in url
            return json.dumps({"results": [
                {"artistName": "Someone Else", "collectionName": "Studio",
                 "collectionId": 111},
                {"artistName": "Artist", "collectionName": "Studio",
                 "collectionId": 222},
            ]}).encode()
        assert "id=222" in url and "entity=song" in url
        return json.dumps({"results": [
            {"wrapperType": "collection", "collectionName": "Studio"},
            {"wrapperType": "track", "trackName": "One",
             "artistName": "Artist", "collectionName": "Studio",
             "trackTimeMillis": 180000,
             "artworkUrl100": "https://x/studio.jpg"},
            {"wrapperType": "track", "trackName": "Two",
             "artistName": "Artist", "collectionName": "Studio",
             "trackTimeMillis": 200000,
             "artworkUrl100": "https://x/studio.jpg"},
        ]}).encode()
    tracks = catalog.lookup_album_tracklist("Artist", "Studio", fetch=fetch)
    assert [t["title"] for t in tracks] == ["One", "Two"]
    assert tracks[0]["duration_s"] == 180.0
    assert tracks[0]["artwork_url"] == "https://x/studio.jpg"
    assert catalog.lookup_album_tracklist(
        "Artist", "Studio", fetch=fetch) is tracks
    assert len(calls) == 2  # cached
    def boom(url, timeout):
        raise OSError("down")
    assert catalog.lookup_album_tracklist("Artist", "Nope", fetch=boom) is None
