"""Debug save/restore of the manifest's naming metadata.

Named playlist save/restore and current-state save/restore are separate
operations at the monitor; this module only serialises the manifest's
names so a restore brings them back with the audio. Disk writes happen
only on an explicit debug intent, never from here.
"""
from __future__ import annotations

import dataclasses
import json
from typing import Callable

from track_id.models import TrackArtwork, TrackIdentificationResult

from .manifest import RecordedManifest
from .model import TrackName


class DebugState:
    """Serialises one manifest's names; *reset* clears the naming and
    album state that a restore must not leave behind. It runs with
    the manifest lock held, before the restored names land."""

    def __init__(self, manifest: RecordedManifest,
                 reset: Callable[[], None]) -> None:
        self._manifest = manifest
        self._reset = reset

    def export(self) -> str:
        with self._manifest.lock:
            return json.dumps({str(key): dataclasses.asdict(name)
                               for key, name in
                               self._manifest.names.items()})

    def import_(self, text: str) -> bool:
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
                names[float(key)] = TrackName(
                    **{**value, "result": result, "next_retry_at": 0.0})
        except Exception:
            return False
        with self._manifest.lock:
            self._reset()
            self._manifest.names = names
        return True
