"""Album-consistency voting from recorded-track evidence.

Each recognised album's whole track list is fetched and a track adopts
the album that also contains the most other recorded tracks (title +
length), so a live/compilation outlier on an otherwise studio side can
be corrected. Voting always scores against the album Shazam actually
recognised, so a reassignment cannot flip-flop on the next poll.
"""
from __future__ import annotations

import dataclasses
import logging

from track_id.catalog import normalize_text
from track_id.models import TrackArtwork

from .model import TrackName

LOG = logging.getLogger(__name__)

# A catalog length counts as matching the recorded programme within
# this tolerance: fade tails trimmed by the track detector and vinyl
# speed variance make exact equality the wrong test, while live
# versions usually differ by more.
ALBUM_DURATION_TOLERANCE_SECONDS = 10.0
ALBUM_DURATION_TOLERANCE_FRACTION = 0.03


class AlbumVoter:
    """Album-consistency votes over a RecordedManifest.

    Owns the fetched track lists and vote signature; the manifest
    owns the names being voted on. Methods take the manifest
    explicitly and guard shared state with its lock.
    """

    def __init__(self) -> None:
        self._tracklists: dict = {}
        self._inflight: set = set()
        self._vote_signature = None

    def reset(self) -> None:
        """Buffer reset: track lists survive (catalog facts, already
        cached in catalog too); failed lookups do not, so a new
        buffer may retry them once. Caller holds the manifest lock."""
        self._tracklists = {
            k: v for k, v in self._tracklists.items() if v}
        self._inflight.clear()
        self._vote_signature = None

    @staticmethod
    def _album_key(artist, album):
        return (normalize_text(artist), normalize_text(album))

    def pending_lookups(self, manifest) -> list:
        """(artist, album) track lists voting still needs: every
        identified segment's recognised album. Marks them in flight;
        the runner fetches off-thread and reports via
        record_tracklist()."""
        with manifest.lock:
            wanted = {}
            for name in manifest.names.values():
                if name.identified and name.recognized_album:
                    wanted[self._album_key(name.artist,
                                           name.recognized_album)] = (
                        name.artist, name.recognized_album)
            out = []
            for key, pair in wanted.items():
                if key not in self._tracklists \
                        and key not in self._inflight:
                    self._inflight.add(key)
                    out.append(pair)
            return out

    def release_lookup(self, manifest, artist, album) -> None:
        with manifest.lock:
            self._inflight.discard(self._album_key(artist, album))

    def record_tracklist(self, manifest, artist, album, tracklist) -> None:
        """Store a fetched track list (None = lookup failed; voting
        degrades to no vote for that album this buffer) and vote."""
        with manifest.lock:
            key = self._album_key(artist, album)
            self._inflight.discard(key)
            self._tracklists[key] = tracklist or None
            self._vote_signature = None
            self.apply_votes(manifest)

    def _evidence_duration(self, manifest, key, name: TrackName):
        """Best recorded-length evidence for a segment: closed
        programme span when the whole track was recorded, else the
        recognised catalog duration. A partial (mid-track start)
        programme is only a tail, so it evidences nothing."""
        prog = manifest.programme.get(key)
        if prog is not None and prog[2]:  # closed
            start, end, _closed = prog
            refined = name.refined_start_seconds
            if refined is None or refined >= start - 1.0:
                base = refined if refined is not None else start
                if end > base:
                    return end - base
            return None
        return name.duration_s

    @classmethod
    def _title_matches(cls, catalog_title, segment_title) -> bool:
        if normalize_text(catalog_title) == normalize_text(segment_title):
            return True
        # Parenthetical variant on the same album (Beck "Dreams" vs
        # catalog "Dreams (Colors Mix)"), as in the duration lookup.
        cat = str(catalog_title or "").lower()
        seg = str(segment_title or "").lower()
        return cat.startswith(seg + " (") or seg.startswith(cat + " (")

    def _album_track_match(self, tracklist, name: TrackName, evidence):
        """(track, duration_diff) if the album contains this segment's
        track by title + artist + length, else None."""
        best = None
        for track in tracklist or []:
            if normalize_text(track.get("artist")) \
                    != normalize_text(name.artist):
                continue
            if not self._title_matches(track.get("title"), name.title):
                continue
            duration = track.get("duration_s")
            if duration is None:
                continue
            if evidence is not None:
                diff = abs(float(duration) - evidence)
                tolerance = max(
                    ALBUM_DURATION_TOLERANCE_SECONDS,
                    ALBUM_DURATION_TOLERANCE_FRACTION * evidence)
                if diff > tolerance:
                    continue
            else:
                if name.offset_s is not None \
                        and float(duration) <= name.offset_s:
                    continue
                diff = ALBUM_DURATION_TOLERANCE_SECONDS
            if best is None or diff < best[1]:
                best = (track, diff)
        return best

    def apply_votes(self, manifest) -> None:
        """Vote with the manifest lock held by the caller."""
        identified = [(key, name) for key, name in manifest.names.items()
                      if name.identified and name.title and name.artist
                      and key in manifest.programme]
        if len(identified) < 2:
            return
        evidence = {key: self._evidence_duration(manifest, key, name)
                    for key, name in identified}
        signature = (
            tuple(sorted(
                (key, name.title, name.artist, name.recognized_album,
                 round(evidence[key], 1) if evidence[key] else None)
                for key, name in identified)),
            tuple(sorted(k for k, v in self._tracklists.items()
                         if v)),
        )
        if signature == self._vote_signature:
            return
        self._vote_signature = signature

        # Candidate pool: recognised albums of recorded segments
        # only. No explicit lock-in: an album's influence is just
        # the mass of recorded tracks matching it, so a new track
        # is pulled toward the album many recorded tracks already
        # match, and that pull vanishes with those segments.
        # Compilations cannot win on size: score counts only other
        # recorded tracks.
        candidates = {}
        for _key, name in identified:
            if name.recognized_album:
                candidates[self._album_key(
                    name.artist, name.recognized_album)] = (
                        name.artist, name.recognized_album)
        candidates = {
            key: pair for key, pair in candidates.items()
            if self._tracklists.get(key)}

        for key, name in identified:
            recognised_key = self._album_key(
                name.artist, name.recognized_album) \
                if name.recognized_album else None
            if recognised_key is not None and (
                    recognised_key not in self._tracklists
                    or not self._tracklists[recognised_key]):
                continue  # baseline unknown/failed: no vote
            scores = {}
            for cand_key, (artist, album) in candidates.items():
                if normalize_text(artist) != normalize_text(name.artist):
                    continue
                tracklist = self._tracklists[cand_key]
                own = self._album_track_match(
                    tracklist, name, evidence[key])
                if own is None:
                    continue
                score = sum(
                    1 for other_key, other in identified
                    if other_key != key
                    and self._album_track_match(
                        tracklist, other, evidence[other_key]))
                scores[cand_key] = (score, own[0], own[1], album)
            if not scores:
                continue
            recognised_score = scores.get(recognised_key, (0,))[0] \
                if recognised_key else 0
            winner_key, (score, track, _diff, album) = max(
                scores.items(),
                key=lambda item: (item[1][0],
                                  item[0] == recognised_key,
                                  -item[1][2]))
            if winner_key != recognised_key \
                    and score <= recognised_score:
                continue  # must beat the recognised album strictly
            if normalize_text(album) == normalize_text(name.album):
                continue
            # Retroactive reassignment: album/artwork/duration from
            # the winning album's track row; title/artist unchanged.
            # Predicted end recomputes from the refined start; a
            # heard gap already placed still wins in enrich()'s gap
            # diagnostic, and closed boundaries never move here.
            duration = float(track["duration_s"])
            artwork = TrackArtwork(url=track["artwork_url"]) \
                if track.get("artwork_url") else name.result.artwork
            name.result = dataclasses.replace(
                name.result, album=album, artwork=artwork,
                duration_s=duration)
            name.duration_s = duration
            base = name.refined_start_seconds
            if base is None:
                base = manifest.programme[key][0]
            name.predicted_end_seconds = base + duration
            LOG.info("dvr naming: album vote segment %.1fs %r: %r -> "
                     "%r (score %d vs recognised %d)",
                     key, name.title, name.recognized_album, album,
                     score, recognised_score)

