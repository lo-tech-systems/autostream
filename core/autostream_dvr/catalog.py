"""Apple catalog duration and album track-list lookup for DVR.

Shazam (Apple) recognition gives a track key, but that key is not an
iTunes trackId, so lookup-by-id alone usually finds nothing. The public
iTunes Search API needs no key: try lookup by id, then search by
artist/title and take trackTimeMillis from the exact title+artist
match (preferring the recognised album). Used only to predict a
track's end for boundary scheduling; any failure returns None and DVR
degrades to gap detection alone. Successes cache per track key for the
process lifetime (durations do not change).
"""
from __future__ import annotations

import json
import logging
import threading
import urllib.parse
import urllib.request
from typing import Callable, Optional

LOG = logging.getLogger(__name__)

LOOKUP_URL = "https://itunes.apple.com/lookup"
SEARCH_URL = "https://itunes.apple.com/search"
# Sanity range for a song duration; outside it the value is not trusted
# as a boundary predictor (interludes, DJ mixes, bad catalog rows).
MIN_DURATION_SECONDS = 30.0
MAX_DURATION_SECONDS = 1800.0

_cache: dict[str, Optional[float]] = {}
_album_cache: dict[str, Optional[list]] = {}
_lock = threading.Lock()


def _default_fetch(url: str, timeout: float) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "autostream"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _duration_of(row) -> Optional[float]:
    millis = row.get("trackTimeMillis") if isinstance(row, dict) else None
    if isinstance(millis, (int, float)) and not isinstance(millis, bool):
        seconds = float(millis) / 1000.0
        if MIN_DURATION_SECONDS <= seconds <= MAX_DURATION_SECONDS:
            return seconds
    return None


def _norm(text) -> str:
    return "".join(ch for ch in str(text or "").lower() if ch.isalnum())


def _fetch_results(url: str, fetch, timeout: float) -> list:
    payload = json.loads(fetch(url, timeout).decode("utf-8", "replace"))
    results = payload.get("results", [])
    return results if isinstance(results, list) else []


def lookup_duration_seconds(
    track_id: str,
    *,
    title: str = "",
    artist: str = "",
    album: str = "",
    fetch: Callable[[str, float], bytes] = _default_fetch,
    timeout: float = 5.0,
) -> Optional[float]:
    """Catalog duration for a recognised track, or None."""
    tid = str(track_id or "").strip()
    cache_key = tid if tid.isdigit() else _norm(artist) + "|" + _norm(title)
    if cache_key == "|":
        return None
    with _lock:
        if cache_key in _cache:
            return _cache[cache_key]
    duration: Optional[float] = None
    try:
        if tid.isdigit():
            url = LOOKUP_URL + "?" + urllib.parse.urlencode({"id": tid})
            for row in _fetch_results(url, fetch, timeout):
                duration = _duration_of(row)
                if duration is not None:
                    break
        if duration is None and title and artist:
            url = SEARCH_URL + "?" + urllib.parse.urlencode({
                "term": f"{artist} {title}", "entity": "song",
                "limit": 10})
            rows = _fetch_results(url, fetch, timeout)
            matches = [
                row for row in rows
                if isinstance(row, dict)
                and _norm(row.get("trackName")) == _norm(title)
                and _norm(row.get("artistName")) == _norm(artist)
                and _duration_of(row) is not None]
            # Same song on several albums: the recognised album wins,
            # otherwise the first exact title+artist match.
            matches.sort(key=lambda row: _norm(row.get("collectionName"))
                         != _norm(album))
            if not matches and album:
                # Shazam title vs catalog title can differ by a
                # "Dreams" on Colors, catalog row "Dreams (Colors
                # Mix)", 296.996s; exact match found nothing and
                # duration stayed null). Accept a prefix variant only
                # when artist and recognised album both match exactly,
                # so a live/remix row on another album cannot win.
                matches = [
                    row for row in rows
                    if isinstance(row, dict)
                    and _norm(row.get("artistName")) == _norm(artist)
                    and _norm(row.get("collectionName")) == _norm(album)
                    and _duration_of(row) is not None
                    and (_norm(row.get("trackName")).startswith(_norm(title))
                         or _norm(title).startswith(
                             _norm(row.get("trackName"))))
                    and _norm(row.get("trackName")) != _norm(title)]
            if matches:
                duration = _duration_of(matches[0])
    except Exception:
        LOG.debug("catalog lookup failed for track %s", tid, exc_info=True)
        duration = None
    if duration is not None:
        # Only successes cache: a transient failure must not poison
        # the track for the process lifetime.
        with _lock:
            _cache[cache_key] = duration
    return duration


def lookup_album_tracklist(
    artist: str,
    album: str,
    *,
    fetch: Callable[[str, float], bytes] = _default_fetch,
    timeout: float = 5.0,
) -> Optional[list]:
    """Whole-album track list for album-consistency voting, or None.

    Same iTunes Search precedent as the duration lookup: song search
    for artist + album (album-entity search does not surface the
    exact album reliably, while song rows carry the collectionId), exact
    artist + collection match only so a same-titled album by someone
    else cannot win, then lookup the collection's songs. Returns
    [{title, artist, album, duration_s, artwork_url}].
    Successes cache per artist+album for the process lifetime (album
    track lists do not change); failures return None and are not
    cached, so voting simply does not happen for that album."""
    if not artist or not album:
        return None
    cache_key = _norm(artist) + "|" + _norm(album)
    with _lock:
        if cache_key in _album_cache:
            return _album_cache[cache_key]
    tracklist: Optional[list] = None
    try:
        url = SEARCH_URL + "?" + urllib.parse.urlencode({
            "term": f"{artist} {album}", "entity": "song", "limit": 25})
        collection_id = None
        for row in _fetch_results(url, fetch, timeout):
            if isinstance(row, dict) \
                    and _norm(row.get("artistName")) == _norm(artist) \
                    and _norm(row.get("collectionName")) == _norm(album) \
                    and isinstance(row.get("collectionId"), int):
                collection_id = row["collectionId"]
                break
        if collection_id is not None:
            url = LOOKUP_URL + "?" + urllib.parse.urlencode({
                "id": collection_id, "entity": "song", "limit": 200})
            tracks = []
            for row in _fetch_results(url, fetch, timeout):
                if not isinstance(row, dict) \
                        or row.get("wrapperType") != "track" \
                        or not row.get("trackName"):
                    continue
                tracks.append({
                    "title": str(row.get("trackName") or ""),
                    "artist": str(row.get("artistName") or ""),
                    "album": str(row.get("collectionName") or album),
                    "duration_s": _duration_of(row),
                    "artwork_url": str(row.get("artworkUrl100") or ""),
                })
            if tracks:
                tracklist = tracks
    except Exception:
        LOG.debug("catalog album lookup failed for %r / %r",
                  artist, album, exc_info=True)
        tracklist = None
    if tracklist is not None:
        with _lock:
            _album_cache[cache_key] = tracklist
    return tracklist


def clear_cache() -> None:
    with _lock:
        _cache.clear()
        _album_cache.clear()
