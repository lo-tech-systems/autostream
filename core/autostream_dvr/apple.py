"""Apple view: receiver commands in, Now Playing metadata/progress out.

Pure decisions over the DVR status block and recorded tracks; the
controller, output policy, session and metadata publisher supply live
state and perform side effects.
"""
from __future__ import annotations

from typing import Optional

from .model import Track

RECEIVER_COMMANDS = {
    "paus": "pause",
    "play": "play",
    "nitm": "next",
    "pitm": "previous",
}


def receiver_transport_for_tracks(verb, value, tracks, current_index):
    """Map a receiver verb to (transport command, position or None)."""
    if verb in RECEIVER_COMMANDS:
        return RECEIVER_COMMANDS[verb], None
    if verb != "spos" or current_index is None:
        return None
    if not 0 <= current_index < len(tracks):
        return None
    try:
        within = float(value)
    except (TypeError, ValueError):
        return None
    return "seek", max(0.0, tracks[current_index].playback_start + within)


def receiver_transport(verb: str, value, dvr_block: dict):
    """receiver_transport_for_tracks over a monitor DVR status block."""
    if verb in RECEIVER_COMMANDS:
        return RECEIVER_COMMANDS[verb], None
    if verb != "spos":
        return None
    segments = dvr_block.get("segments") or []
    index = dvr_block.get("segment_index")
    if not isinstance(index, int) or isinstance(index, bool) \
            or not 0 <= index < len(segments):
        return None
    segment = segments[index]
    if not isinstance(segment, dict):
        return None
    try:
        track = Track(
            start=float(segment.get("start_seconds", 0.0)),
            refined_start=(float(segment["refined_start_seconds"])
                           if "refined_start_seconds" in segment else None))
    except (TypeError, ValueError):
        return None
    return receiver_transport_for_tracks(verb, value, [track], 0)


def track_progress(track: Track | None, position: float,
                   fallback_length: float):
    """(position within track, track length) for Apple progress."""
    if track is None:
        return None
    if track.duration is None:
        return max(0.0, position - track.start), float(fallback_length)
    if track.offset is not None and track.sample_start is not None:
        within = track.offset + (position - track.sample_start)
    else:
        within = position - track.playback_start
    return min(max(0.0, within), track.duration), track.duration


def _positive(value) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or value <= 0:
        return None
    return float(value)


def _number(value) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def dvr_progress(dvr_block: dict, fallback_length: float):
    """Return (position, length) for the current track, or None."""
    if not isinstance(dvr_block, dict) or not dvr_block.get("enabled"):
        return None
    segments = dvr_block.get("segments") \
        if isinstance(dvr_block.get("segments"), list) else []
    index = dvr_block.get("segment_index")
    if not isinstance(index, int) or isinstance(index, bool) \
            or not 0 <= index < len(segments) \
            or not isinstance(segments[index], dict):
        return None
    segment = segments[index]
    position = _positive(dvr_block.get("position_seconds")) or 0.0
    track = Track(
        start=_positive(segment.get("start_seconds")) or 0.0,
        refined_start=_number(segment.get("refined_start_seconds")),
        duration=_positive(segment.get("duration_seconds")),
        offset=_number(segment.get("offset_seconds")),
        sample_start=_number(segment.get("sample_start_seconds")))
    return track_progress(track, position, fallback_length)


def publish_delayed_nowplaying(monitor, namer, dvr_block, metadata_type, placeholder_artwork) -> None:
    """Publish the track at the playback position as Now Playing."""
    if monitor is None or namer is None:
        return
    got = namer.playback_segment(dvr_block)
    epoch = dvr_block.get("epoch") if isinstance(dvr_block, dict) else None
    if got is None:
        if getattr(monitor, "_dvr_delayed_np_key", None) is None:
            return
        monitor._dvr_delayed_np_key = None
        cur = monitor._current_nowplaying
        if cur is not None:
            monitor._nowplaying_publisher.publish_refresh(
                metadata_type(title=cur.title, artist=cur.artist,
                                   album=cur.album, artwork=cur.artwork))
        return
    _index, start, name = got
    if name is not None and name.identified:
        key = (epoch, round(start, 1), name.title, name.artist,
               name.artwork_url)
    else:
        key = (epoch, round(start, 1), None)
    if getattr(monitor, "_dvr_delayed_np_key", None) == key:
        return
    monitor._dvr_delayed_np_key = key
    if name is not None and name.identified:
        artwork = None
        if name.artwork_url:
            artwork = monitor._artwork_cache.get(name.artwork_url)
        meta = metadata_type(
            title=name.title or "Vinyl",
            artist=name.artist or "autostream",
            album=name.album or "Unknown Album",
            artwork=artwork,
        )
    else:
        default = monitor._default_nowplaying_metadata()
        meta = metadata_type(
            title=default.title + " \u2013 Identifying Track\u2026",
            artist=default.artist,
            album=default.album,
            artwork=placeholder_artwork(),
        )
    monitor._nowplaying_publisher.publish_refresh(meta)
