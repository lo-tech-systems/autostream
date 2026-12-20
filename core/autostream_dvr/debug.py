"""Debug save/restore of the track-name cache.

Named playlist save/restore and current-state save/restore are separate
operations at the monitor; this module only serialises the supervisor's
name cache so a restore brings names back with the audio. Disk writes
happen only on an explicit debug intent, never from here.
"""
from __future__ import annotations

import dataclasses
import json

from track_id.models import TrackArtwork, TrackIdentificationResult

from .model import TrackName as SegmentName


class DebugState:
    def debug_export(self) -> str:
        with self._lock:
            return json.dumps({str(key): dataclasses.asdict(name)
                               for key, name in self._names.items()})

    def debug_import(self, text: str) -> bool:
        try:
            raw = json.loads(text or "{}")
            names = {}
            for key, value in raw.items():
                result = value.get("result")
                if result is not None:
                    artwork = result.get("artwork")
                    result = TrackIdentificationResult(
                        **{**result,
                           "artwork": TrackArtwork(**artwork) if artwork else None})
                names[float(key)] = SegmentName(
                    **{**value, "result": result, "next_retry_at": 0.0})
        except Exception:
            return False
        with self._lock:
            self._clear_locked()
            self._epoch = None
            self._names = names
        return True

