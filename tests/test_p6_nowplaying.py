"""P6 — Now-playing and metadata pipeline tests.

What runs here (offline, no audio hardware, no OwnTone):
  - PersistentNowPlayingCache: hint file parsing for valid, missing, malformed,
    non-dict, empty, and non-object-root content.  Input-name lookup, default
    fallback, explicit artwork_path (read+normalised into an ArtworkImage at
    load time), and cache invalidation when mtime changes.
  - NowPlayingMetadata: default values and field normalisation.
  - OwntoneMetadataPipePublisher disabled path: env var unset → _enabled=False
    → publish_start/publish_end/close are all no-ops.
  - _tag_hex(): hex encoding of 4-char and short ASCII tags.
  - _write_item(): XML item generation with and without payload.
  - _emit_start_bundle() / _emit_end_bundle(): bundle structure checks.

Environment-dependent (Linux only):
  - Named FIFO creation (os.mkfifo), open/write, retry on ENXIO.
  - Full pipeline end-to-end: audio start → FIFO write → OwnTone metadata.
    Requires OwnTone running and reading the FIFO.
  CI mechanism: linux-owntone integration job.

Covered by existing tests (not duplicated here):
  - AudioMonitor integration (test_audio_monitor_coordination.py) stubs out
    PersistentNowPlayingCache and OwntoneMetadataPipePublisher entirely.
"""
from __future__ import annotations

import io
import json
import os
import queue
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "core"))

from autostream_artwork import ArtworkImage
from autostream_nowplaying import (
    FALLBACK_LENGTH_SECONDS,
    MAX_PICTURE_BYTES,
    NowPlayingMetadata,
    Progress,
    session_progress,
    OwntoneMetadataPipePublisher,
    PersistentNowPlayingCache,
    get_shared_metadata_publisher,
    release_shared_metadata_publisher,
    _publisher_registry,
    _load_placeholder_artwork,
    _resolve_placeholder_artwork_path,
)
from autostream_audio_monitor import _default_nowplaying_title

try:
    from PIL import Image
except ImportError:  # pragma: no cover -- exercised only when Pillow is absent
    Image = None

requires_pillow = pytest.mark.skipif(Image is None, reason="Pillow not installed")


def _art(payload: bytes = b"ARTBYTES", mime: str = "image/jpeg", ident: str = "0" * 16) -> ArtworkImage:
    """A ready-made ArtworkImage for tests that don't care about real image
    bytes -- only that *some* ArtworkImage travels through the publisher.
    Distinct calls with the same payload produce equal (not necessarily
    identical) ArtworkImage instances, since ArtworkImage is a frozen
    dataclass."""
    return ArtworkImage(data=payload, mime=mime, ident=ident)


def _write_png(path: Path, size=(64, 64), color=(10, 200, 90)) -> None:
    """A small, real, valid PNG file on disk -- for hint-loading tests that
    exercise PersistentNowPlayingCache's own read+normalise step."""
    Image.new("RGB", size, color).save(path, "PNG")


# ---------------------------------------------------------------------------
# NowPlayingMetadata — defaults and field normalisation
# ---------------------------------------------------------------------------

class TestNowPlayingMetadataDefaults:
    def test_default_title(self):
        m = NowPlayingMetadata()
        assert m.title == "Line"

    def test_default_artist(self):
        assert NowPlayingMetadata().artist == "autostream"

    def test_default_album(self):
        assert NowPlayingMetadata().album == "Unknown Album"

    def test_default_artwork_is_none(self):
        assert NowPlayingMetadata().artwork is None

    def test_custom_values_stored(self):
        image = _art()
        m = NowPlayingMetadata(title="T", artist="A", album="L", artwork=image)
        assert m.title == "T"
        assert m.artist == "A"
        assert m.album == "L"
        assert m.artwork is image


# ---------------------------------------------------------------------------
# PersistentNowPlayingCache — hint file parsing
# ---------------------------------------------------------------------------

def _write_hints(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


class TestHintFileParsing:
    """PersistentNowPlayingCache reads and caches hint files."""

    def test_returns_none_when_file_missing(self, tmp_path):
        cache = PersistentNowPlayingCache(str(tmp_path / "nonexistent.json"))
        assert cache.get_manual_hint("USB AUDIO") is None

    def test_returns_none_for_malformed_json(self, tmp_path):
        p = tmp_path / "hints.json"
        p.write_text("{ not valid json }", encoding="utf-8")
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("any") is None

    def test_returns_none_when_root_is_not_dict(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, [{"title": "oops"}])
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("any") is None

    def test_returns_none_when_root_is_string(self, tmp_path):
        p = tmp_path / "hints.json"
        p.write_text('"just a string"', encoding="utf-8")
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("any") is None

    def test_returns_none_when_entry_is_not_dict(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"my-input": "should be a dict not a string"})
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("my-input") is None

    def test_returns_none_when_entry_is_null(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"my-input": None})
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("my-input") is None

    def test_returns_none_when_no_match_and_no_default(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"other-input": {"title": "x", "artist": "y", "album": "z"}})
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("USB AUDIO") is None

    def test_returns_metadata_for_matching_input(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {
            "USB AUDIO  CODEC: Audio": {"title": "Turntable", "artist": "Vinyl", "album": "LP"}
        })
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("USB AUDIO  CODEC: Audio")
        assert meta is not None
        assert meta.title == "Turntable"
        assert meta.artist == "Vinyl"
        assert meta.album == "LP"

    def test_falls_back_to_default_entry(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {
            "default": {"title": "DefaultTitle", "artist": "DefaultArtist", "album": "DefaultAlbum"}
        })
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("USB AUDIO  CODEC: Audio")
        assert meta is not None
        assert meta.title == "DefaultTitle"

    def test_specific_entry_takes_priority_over_default(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {
            "default": {"title": "DefaultTitle", "artist": "A", "album": "B"},
            "USB AUDIO  CODEC: Audio": {"title": "SpecificTitle", "artist": "A", "album": "B"},
        })
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("USB AUDIO  CODEC: Audio")
        assert meta.title == "SpecificTitle"

    @requires_pillow
    def test_artwork_read_and_normalised_when_path_present(self, tmp_path):
        art_path = tmp_path / "badge.png"
        _write_png(art_path)
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {
            "title": "T", "artist": "A", "album": "B",
            "artwork_path": str(art_path),
        }})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert isinstance(meta.artwork, ArtworkImage)
        # normalise_artwork() always outputs JPEG (bar the placeholder).
        assert meta.artwork.mime == "image/jpeg"

    def test_artwork_is_none_when_hint_has_no_artwork_path(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "T", "artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert meta.artwork is None

    def test_artwork_is_none_when_hint_artwork_file_missing(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {
            "title": "T", "artist": "A", "album": "B",
            "artwork_path": str(tmp_path / "does-not-exist.png"),
        }})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert meta.artwork is None

    @requires_pillow
    def test_hint_artwork_is_cached_across_calls(self, tmp_path):
        """The hint image is read+normalised once per hints-file reload, not
        on every get_manual_hint() call -- see _resolve_hint_artwork()."""
        art_path = tmp_path / "badge.png"
        _write_png(art_path)
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {
            "title": "T", "artist": "A", "album": "B",
            "artwork_path": str(art_path),
        }})
        cache = PersistentNowPlayingCache(str(p))
        first = cache.get_manual_hint("default")
        with patch("autostream_nowplaying.normalise_artwork") as m:
            second = cache.get_manual_hint("default")
        m.assert_not_called()
        assert second.artwork is first.artwork

    def test_missing_title_field_uses_default(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert meta.title == "Autostream Input"

    def test_missing_artist_field_uses_default(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "T", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert meta.artist == "Vinyl"

    def test_missing_album_field_uses_default(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "T", "artist": "A"}})
        cache = PersistentNowPlayingCache(str(p))
        meta = cache.get_manual_hint("default")
        assert meta.album == "Unknown Album"

    def test_empty_file_does_not_crash(self, tmp_path):
        p = tmp_path / "hints.json"
        p.write_text("", encoding="utf-8")
        cache = PersistentNowPlayingCache(str(p))
        assert cache.get_manual_hint("any") is None

    def test_cache_reloads_on_mtime_change(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "Old", "artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        cache.get_manual_hint("default")  # prime the cache

        # Update file content and bump mtime explicitly
        time.sleep(0.05)   # ensure mtime changes
        _write_hints(p, {"default": {"title": "New", "artist": "A", "album": "B"}})
        # Touch to ensure mtime is strictly greater
        new_time = os.path.getmtime(str(p)) + 1
        os.utime(str(p), (new_time, new_time))

        meta = cache.get_manual_hint("default")
        assert meta.title == "New"

    def test_cache_uses_cached_value_when_mtime_unchanged(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "Original", "artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))

        meta1 = cache.get_manual_hint("default")
        # Overwrite without changing mtime — cache should still return old data
        p.write_bytes(json.dumps({"default": {"title": "Changed"}}).encode())
        os.utime(str(p), (meta1.__class__ and cache._hints_mtime, cache._hints_mtime))

        meta2 = cache.get_manual_hint("default")
        assert meta2.title == "Original"   # still using cached value

    def test_does_not_raise_on_permission_error(self, tmp_path):
        p = tmp_path / "hints.json"
        _write_hints(p, {"default": {"title": "T", "artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        with patch.object(Path, "stat", side_effect=PermissionError("denied")):
            # Must not raise; returns None on exception
            result = cache.get_manual_hint("default")
        assert result is None


# ---------------------------------------------------------------------------
# PersistentNowPlayingCache — env var path resolution
# ---------------------------------------------------------------------------

class TestHintFileCachePathResolution:
    def test_uses_explicit_path_arg(self, tmp_path):
        p = tmp_path / "my_hints.json"
        _write_hints(p, {"default": {"title": "X", "artist": "A", "album": "B"}})
        cache = PersistentNowPlayingCache(str(p))
        assert cache.hints_path == p

    def test_env_var_overrides_default(self, tmp_path):
        p = tmp_path / "env_hints.json"
        with patch.dict(os.environ, {"AUTOSTREAM_NOWPLAYING_HINTS_PATH": str(p)}):
            cache = PersistentNowPlayingCache()
        assert cache.hints_path == p

    def test_explicit_arg_overrides_env_var(self, tmp_path):
        arg_path = tmp_path / "arg.json"
        env_path = tmp_path / "env.json"
        with patch.dict(os.environ, {"AUTOSTREAM_NOWPLAYING_HINTS_PATH": str(env_path)}):
            cache = PersistentNowPlayingCache(str(arg_path))
        assert cache.hints_path == arg_path


# ---------------------------------------------------------------------------
# OwntoneMetadataPipePublisher — disabled path
# ---------------------------------------------------------------------------

class TestOwntonePublisherDisabled:
    """When AUTOSTREAM_ENABLE_PIPE_METADATA is not set, publisher is disabled."""

    def _make_disabled(self, tmp_path):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AUTOSTREAM_ENABLE_PIPE_METADATA", None)
            pub = OwntoneMetadataPipePublisher(str(tmp_path / "audio.fifo"))
        return pub

    def test_disabled_when_env_not_set(self, tmp_path):
        pub = self._make_disabled(tmp_path)
        assert not pub._enabled

    def test_disabled_when_env_is_empty(self, tmp_path):
        with patch.dict(os.environ, {"AUTOSTREAM_ENABLE_PIPE_METADATA": ""}):
            pub = OwntoneMetadataPipePublisher(str(tmp_path / "audio.fifo"))
        assert not pub._enabled

    def test_enabled_when_env_is_1(self, tmp_path):
        with patch.dict(os.environ, {"AUTOSTREAM_ENABLE_PIPE_METADATA": "1"}), \
             patch("threading.Thread"):
            pub = OwntoneMetadataPipePublisher(str(tmp_path / "audio.fifo"))
        assert pub._enabled

    def test_enabled_when_env_is_true(self, tmp_path):
        with patch.dict(os.environ, {"AUTOSTREAM_ENABLE_PIPE_METADATA": "true"}), \
             patch("threading.Thread"):
            pub = OwntoneMetadataPipePublisher(str(tmp_path / "audio.fifo"))
        assert pub._enabled

    def test_publish_start_noop_when_disabled(self, tmp_path):
        pub = self._make_disabled(tmp_path)
        pub.publish_start(NowPlayingMetadata())  # must not raise

    def test_publish_end_noop_when_disabled(self, tmp_path):
        pub = self._make_disabled(tmp_path)
        pub.publish_end()   # must not raise

    def test_close_noop_when_disabled(self, tmp_path):
        pub = self._make_disabled(tmp_path)
        pub.close()   # must not raise


# ---------------------------------------------------------------------------
# _tag_hex() — ASCII tag → 8-digit hex
# ---------------------------------------------------------------------------

class TestTagHex:
    def _hex(self, tag: str) -> str:
        return OwntoneMetadataPipePublisher._tag_hex(tag)

    def test_four_char_tag(self):
        result = self._hex("core")
        assert len(result) == 8
        assert result == f"{int.from_bytes(b'core', 'big'):08x}"

    def test_ssnc_tag(self):
        result = self._hex("ssnc")
        assert result == f"{int.from_bytes(b'ssnc', 'big'):08x}"

    def test_short_tag_padded_with_spaces(self):
        # "pb" → b'pb  ' (padded to 4 bytes)
        result = self._hex("pb")
        expected = f"{int.from_bytes(b'pb  ', 'big'):08x}"
        assert result == expected

    def test_empty_tag_is_all_spaces(self):
        result = self._hex("")
        expected = f"{int.from_bytes(b'    ', 'big'):08x}"
        assert result == expected

    def test_known_pbeg_tag(self):
        result = self._hex("pbeg")
        assert result == f"{int.from_bytes(b'pbeg', 'big'):08x}"

    def test_known_pend_tag(self):
        result = self._hex("pend")
        assert result == f"{int.from_bytes(b'pend', 'big'):08x}"


# ---------------------------------------------------------------------------
# _write_item() — XML structure
# ---------------------------------------------------------------------------

class TestWriteItem:
    """_write_item() produces valid Shairport-style XML items."""

    def _make_publisher(self, tmp_path):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AUTOSTREAM_ENABLE_PIPE_METADATA", None)
        pub = OwntoneMetadataPipePublisher.__new__(OwntoneMetadataPipePublisher)
        pub._enabled = False
        pub.audio_fifo_path = str(tmp_path / "audio.fifo")
        pub.metadata_fifo_path = str(tmp_path / "audio.fifo.metadata")
        return pub

    def _write_to_bytes(self, pub, type_tag, code_tag, payload=b""):
        buf = io.BytesIO()

        class _FakeOut:
            def write(self, data):
                # Honour the file-like contract: report bytes accepted, so
                # _write_all() doesn't mistake us for a stalled non-blocking
                # pipe (None now means EAGAIN there).
                return buf.write(data if isinstance(data, bytes) else data.encode("ascii"))

        pub._write_item(_FakeOut(), type_tag, code_tag, payload)
        return buf.getvalue().decode("ascii")

    def test_empty_item_has_length_zero(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        xml = self._write_to_bytes(pub, "ssnc", "pbeg")
        assert "<length>0</length>" in xml
        assert "<data" not in xml

    def test_payload_item_has_base64_data(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        payload = b"Hello world"
        xml = self._write_to_bytes(pub, "core", "minm", payload)
        b64 = base64.b64encode(payload).decode("ascii")
        assert b64 in xml
        assert "<data encoding=\"base64\">" in xml

    def test_payload_item_has_correct_length(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        payload = b"abc"
        xml = self._write_to_bytes(pub, "core", "asar", payload)
        assert f"<length>{len(payload)}</length>" in xml

    def test_item_contains_type_and_code(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        xml = self._write_to_bytes(pub, "ssnc", "pend")
        assert "<type>" in xml
        assert "<code>" in xml

    def test_item_ends_with_newline(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        xml = self._write_to_bytes(pub, "ssnc", "pbeg")
        assert xml.endswith("\n")

    def test_write_all_retries_after_nonblocking_none(self, tmp_path):
        """A raw non-blocking FileIO returns None when the pipe is full and
        zero bytes could be written. _write_all() must treat that as EAGAIN
        and retry -- not as completion (which silently truncated any cover
        too large for the free pipe capacity: the item arrived at owntone
        cut mid-base64 and the whole picture was discarded)."""
        import base64
        import socket

        pub = self._make_publisher(tmp_path)
        buf = io.BytesIO()

        # Accept a small chunk, stall twice (None), then accept the rest.
        behaviour = iter([8, None, None, len])
        # select() needs a real selectable object (on Windows, sockets only);
        # a connected socket is always writable, so the poll returns at once.
        sock_a, sock_b = socket.socketpair()

        class _StallingOut:
            def write(self, data):
                step = next(behaviour, len)
                n = len(data) if step is len else step
                if n is None:
                    return None
                buf.write(data[:n])
                return n

            def fileno(self):
                return sock_a.fileno()

        payload = b"x" * 4096
        try:
            pub._write_item(_StallingOut(), "ssnc", "PICT", payload)
        finally:
            sock_a.close()
            sock_b.close()

        xml = buf.getvalue().decode("ascii")
        b64 = base64.b64encode(payload).decode("ascii")
        assert b64 in xml
        assert xml.endswith("</data></item>\n")


# ---------------------------------------------------------------------------
# _emit_start_bundle() / _emit_end_bundle()
# ---------------------------------------------------------------------------

class TestEmitBundles:
    def _make_publisher(self, tmp_path):
        pub = OwntoneMetadataPipePublisher.__new__(OwntoneMetadataPipePublisher)
        pub._enabled = False
        pub.audio_fifo_path = str(tmp_path / "fifo")
        pub.metadata_fifo_path = str(tmp_path / "fifo.metadata")
        pub._held_artwork = None
        pub._held_lock = threading.Lock()
        return pub

    def _capture(self, pub, meta=None):
        """meta.artwork, if any, is resolved via _resolve_start_artwork()
        first -- mirroring publish_start(), which resolves the effective
        ArtworkImage BEFORE the bundle is emitted (see A4: bytes are bound
        at enqueue time, not inside the emitter)."""
        buf = io.BytesIO()

        class _Out:
            def write(self, data):
                return buf.write(data if isinstance(data, bytes) else data.encode())

        out = _Out()
        if meta is not None:
            meta = replace(meta, artwork=pub._resolve_start_artwork(meta.artwork))
            pub._emit_start_bundle(out, meta)
        else:
            pub._emit_end_bundle(out)
        return buf.getvalue().decode("ascii")

    def test_start_bundle_begins_with_pbeg(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        xml = self._capture(pub, meta)
        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        assert pbeg_hex in xml

    def test_start_bundle_ends_with_mden(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        xml = self._capture(pub, meta)
        mden_hex = OwntoneMetadataPipePublisher._tag_hex("mden")
        assert mden_hex in xml

    def test_start_bundle_includes_title(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="TurntableTitle", artist="A", album="B")
        xml = self._capture(pub, meta)
        assert base64.b64encode(b"TurntableTitle").decode("ascii") in xml

    def test_start_bundle_includes_artist(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="VinylArtist", album="B")
        xml = self._capture(pub, meta)
        assert base64.b64encode(b"VinylArtist").decode("ascii") in xml

    def test_start_bundle_includes_album(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="MyAlbum")
        xml = self._capture(pub, meta)
        assert base64.b64encode(b"MyAlbum").decode("ascii") in xml

    def test_start_bundle_falls_back_to_placeholder_when_artwork_is_none(self, tmp_path):
        """Session start with no artwork of its own must still carry a PICT:
        the publisher falls back to the bundled placeholder (item 2) rather
        than omitting the picture, so a receiver can raise Now Playing
        immediately (track ID disabled / startup window)."""
        import base64
        pub = self._make_publisher(tmp_path)
        placeholder = _art(b"PLACEHOLDERBYTES", mime="image/png")
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=None)
        with patch(
            "autostream_nowplaying._load_placeholder_artwork",
            return_value=placeholder,
        ):
            xml = self._capture(pub, meta)
        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml
        assert base64.b64encode(b"PLACEHOLDERBYTES").decode("ascii") in xml
        assert pub._held_artwork is placeholder

    def test_start_bundle_no_artwork_when_no_placeholder_available(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=None)
        with patch("autostream_nowplaying._load_placeholder_artwork", return_value=None):
            xml = self._capture(pub, meta)
        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex not in xml

    def test_start_bundle_includes_artwork_when_provided(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        image = _art(b"FAKEIMAGEDATA")
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=image)
        xml = self._capture(pub, meta)
        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml
        assert base64.b64encode(b"FAKEIMAGEDATA").decode("ascii") in xml
        assert pub._held_artwork is image

    def test_end_bundle_contains_pend(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        xml = self._capture(pub, meta=None)
        pend_hex = OwntoneMetadataPipePublisher._tag_hex("pend")
        assert pend_hex in xml

    def test_end_bundle_does_not_contain_pbeg(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        xml = self._capture(pub, meta=None)
        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        assert pbeg_hex not in xml


# ---------------------------------------------------------------------------
# Shared publisher per fifo_path
# ---------------------------------------------------------------------------

class TestSharedMetadataPublisher:
    """get_shared_metadata_publisher()/release_shared_metadata_publisher():
    one queue+thread per physical FIFO path, refcounted so a config reload's
    stop()/re-create cycle only tears down the thread once the last
    referencing monitor has released it."""

    def teardown_method(self, method):
        # Defensive: a failed assertion mid-test could leave an entry
        # dangling and bleed into the next test's path (paths are
        # tmp_path-scoped so collisions are unlikely, but keep it clean).
        _publisher_registry.clear()

    def test_same_path_returns_same_instance(self, tmp_path):
        path = str(tmp_path / "shared.fifo")
        pub1 = get_shared_metadata_publisher(path)
        pub2 = get_shared_metadata_publisher(path)
        try:
            assert pub1 is pub2
        finally:
            release_shared_metadata_publisher(path)
            release_shared_metadata_publisher(path)

    def test_different_paths_return_different_instances(self, tmp_path):
        path_a = str(tmp_path / "a.fifo")
        path_b = str(tmp_path / "b.fifo")
        pub_a = get_shared_metadata_publisher(path_a)
        pub_b = get_shared_metadata_publisher(path_b)
        try:
            assert pub_a is not pub_b
        finally:
            release_shared_metadata_publisher(path_a)
            release_shared_metadata_publisher(path_b)

    def test_release_does_not_close_while_other_monitor_still_referencing(self, tmp_path):
        """Two AudioMonitors on the same path (the exact bug scenario): the
        first monitor's stop() must not tear down the publisher the second
        monitor is still using."""
        path = str(tmp_path / "shared.fifo")
        pub = get_shared_metadata_publisher(path)   # monitor 1 acquires
        get_shared_metadata_publisher(path)          # monitor 2 acquires (refcount=2)
        with patch.object(pub, "close") as close_mock:
            release_shared_metadata_publisher(path)  # monitor 1 releases
            close_mock.assert_not_called()
            release_shared_metadata_publisher(path)  # monitor 2 releases (refcount=0)
            close_mock.assert_called_once()

    def test_release_unknown_path_is_a_noop(self, tmp_path):
        # Must not raise even if never acquired (e.g. double-release).
        release_shared_metadata_publisher(str(tmp_path / "never-acquired.fifo"))

    def test_acquire_after_full_release_creates_fresh_instance(self, tmp_path):
        path = str(tmp_path / "shared.fifo")
        pub1 = get_shared_metadata_publisher(path)
        release_shared_metadata_publisher(path)
        pub2 = get_shared_metadata_publisher(path)
        try:
            assert pub1 is not pub2
        finally:
            release_shared_metadata_publisher(path)

    def test_two_monitors_serialize_bundles_through_one_queue(self, tmp_path):
        """The core correctness property fix 1a exists for: two 'monitors'
        sharing a path publish through the same queue, so a start from one
        and an end from the other cannot interleave -- they're just two
        items processed one at a time by the single writer thread."""
        path = str(tmp_path / "shared.fifo")
        with patch.dict(os.environ, {"AUTOSTREAM_ENABLE_PIPE_METADATA": "1"}), \
             patch("threading.Thread"):
            pub_for_input1 = get_shared_metadata_publisher(path)
            pub_for_input2 = get_shared_metadata_publisher(path)
        try:
            assert pub_for_input1 is pub_for_input2
            assert pub_for_input1._queue is pub_for_input2._queue
        finally:
            release_shared_metadata_publisher(path)
            release_shared_metadata_publisher(path)


# ---------------------------------------------------------------------------
# Session-begin vs metadata-refresh bundle framing
# ---------------------------------------------------------------------------

class TestBundleFraming:
    """publish_start() must emit pbeg exactly once per session; a mid-session
    metadata refresh (publish_refresh()) must emit mdst..mden WITHOUT a
    second pbeg, and publish_end() must emit pend exactly once."""

    def _make_publisher(self, tmp_path):
        pub = OwntoneMetadataPipePublisher.__new__(OwntoneMetadataPipePublisher)
        pub._enabled = False
        pub.audio_fifo_path = str(tmp_path / "fifo")
        pub.metadata_fifo_path = str(tmp_path / "fifo.metadata")
        pub._session_open = False
        pub._held_artwork = None
        pub._held_lock = threading.Lock()
        return pub

    def _capture_bundle(self, write_fn) -> str:
        buf = io.BytesIO()

        class _Out:
            def write(self, data):
                return buf.write(data if isinstance(data, bytes) else data.encode())

        write_fn(_Out())
        return buf.getvalue().decode("ascii")

    def _run_dispatch(self, pub, kind, meta):
        """Reproduce publish_start()/publish_refresh()'s enqueue-time
        resolution PLUS _run()'s per-item dispatch (the "start"/"refresh"/
        "end" branch), directly against a captured buffer, without a real
        fifo/thread/queue -- mirrors how TestEmitBundles exercises the
        bundle emitters in isolation. Since A4, resolution happens once at
        enqueue time (see publish_start()/publish_refresh()), not inside
        _run()'s dispatch, so it is reproduced here rather than in
        _dispatch_one()."""
        if kind == "start" and meta is not None:
            meta = replace(meta, artwork=pub._resolve_start_artwork(meta.artwork))
        elif kind == "refresh" and meta is not None:
            meta = replace(meta, artwork=pub._resolve_refresh_artwork(meta.artwork))
        return self._capture_bundle(
            lambda out: self._dispatch_one(pub, out, kind, meta)
        )

    @staticmethod
    def _dispatch_one(pub, out, kind, meta):
        if kind == "start" and meta is not None:
            pub._emit_start_bundle(out, meta)
            pub._session_open = True
        elif kind == "refresh" and meta is not None:
            if pub._session_open:
                pub._emit_metadata_refresh_bundle(out, meta)
            else:
                if meta.artwork is None:
                    meta = replace(meta, artwork=_load_placeholder_artwork())
                    pub._held_artwork = meta.artwork
                pub._emit_start_bundle(out, meta)
                pub._session_open = True
        elif kind == "end":
            if pub._session_open:
                pub._emit_end_bundle(out)
            pub._session_open = False
            pub._held_artwork = None

    def test_session_begin_emits_pbeg_once(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        xml = self._run_dispatch(pub, "start", meta)
        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        assert xml.count(pbeg_hex) == 1
        assert pub._session_open is True

    def test_refresh_after_start_does_not_emit_second_pbeg(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta1 = NowPlayingMetadata(title="T1", artist="A", album="B")
        meta2 = NowPlayingMetadata(title="T2", artist="A", album="B")
        xml_start = self._run_dispatch(pub, "start", meta1)
        xml_refresh = self._run_dispatch(pub, "refresh", meta2)

        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        mdst_hex = OwntoneMetadataPipePublisher._tag_hex("mdst")
        mden_hex = OwntoneMetadataPipePublisher._tag_hex("mden")

        assert pbeg_hex in xml_start
        assert pbeg_hex not in xml_refresh  # the bug this fix closes
        assert mdst_hex in xml_refresh
        assert mden_hex in xml_refresh

    def test_refresh_still_carries_new_metadata(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        pub._session_open = True  # already mid-session
        meta = NowPlayingMetadata(title="RefreshedTitle", artist="A", album="B")
        xml_refresh = self._run_dispatch(pub, "refresh", meta)
        assert base64.b64encode(b"RefreshedTitle").decode("ascii") in xml_refresh

    def test_refresh_with_no_open_session_falls_back_to_session_begin(self, tmp_path):
        """Defensive fallback: a refresh with no open session (should not
        happen in normal operation) still emits valid pbeg/mdst/mden framing
        rather than a dangling mdst."""
        pub = self._make_publisher(tmp_path)
        assert pub._session_open is False
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        xml = self._run_dispatch(pub, "refresh", meta)
        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        assert pbeg_hex in xml
        assert pub._session_open is True

    def test_end_after_start_emits_pend_once(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        self._run_dispatch(pub, "start", meta)
        xml_end = self._run_dispatch(pub, "end", None)
        pend_hex = OwntoneMetadataPipePublisher._tag_hex("pend")
        assert xml_end.count(pend_hex) == 1
        assert pub._session_open is False

    def test_end_with_no_open_session_emits_nothing(self, tmp_path):
        """publish_end() with no open session (e.g. a duplicate/late end)
        must not emit a dangling pend."""
        pub = self._make_publisher(tmp_path)
        xml_end = self._run_dispatch(pub, "end", None)
        assert xml_end == ""

    def test_full_session_lifecycle_pbeg_once_mdst_mden_pairs_pend_once(self, tmp_path):
        """One begin, two refreshes, one end: exactly one pbeg, exactly one
        pend, and one mdst/mden pair per bundle."""
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B")
        whole = (
            self._run_dispatch(pub, "start", meta)
            + self._run_dispatch(pub, "refresh", meta)
            + self._run_dispatch(pub, "refresh", meta)
            + self._run_dispatch(pub, "end", None)
        )
        pbeg_hex = OwntoneMetadataPipePublisher._tag_hex("pbeg")
        pend_hex = OwntoneMetadataPipePublisher._tag_hex("pend")
        mdst_hex = OwntoneMetadataPipePublisher._tag_hex("mdst")
        mden_hex = OwntoneMetadataPipePublisher._tag_hex("mden")
        assert whole.count(pbeg_hex) == 1
        assert whole.count(pend_hex) == 1
        assert whole.count(mdst_hex) == 3  # begin + 2 refreshes
        assert whole.count(mden_hex) == 3


# ---------------------------------------------------------------------------
# Artwork fallback + HOLD-UNTIL-NEW across a session lifecycle
# ---------------------------------------------------------------------------

class TestArtworkFallbackAndHold:
    """Every start/refresh bundle must carry a PICT: placeholder at first,
    real artwork once identified, the previous artwork retained across
    artless refreshes, and placeholder again only on a fresh session."""

    def _make_publisher(self, tmp_path):
        pub = OwntoneMetadataPipePublisher.__new__(OwntoneMetadataPipePublisher)
        pub._enabled = False
        pub.audio_fifo_path = str(tmp_path / "fifo")
        pub.metadata_fifo_path = str(tmp_path / "fifo.metadata")
        pub._session_open = False
        pub._held_artwork = None
        pub._held_lock = threading.Lock()
        return pub

    def _capture(self, write_fn) -> str:
        buf = io.BytesIO()

        class _Out:
            def write(self, data):
                return buf.write(data if isinstance(data, bytes) else data.encode())

        write_fn(_Out())
        return buf.getvalue().decode("ascii")

    @staticmethod
    def _dispatch_one(pub, out, kind, meta):
        # Mirrors _run()'s per-item dispatch, including the held-artwork
        # reset on session end -- see OwntoneMetadataPipePublisher._run().
        if kind == "start" and meta is not None:
            pub._emit_start_bundle(out, meta)
            pub._session_open = True
        elif kind == "refresh" and meta is not None:
            if pub._session_open:
                pub._emit_metadata_refresh_bundle(out, meta)
            else:
                if meta.artwork is None:
                    meta = replace(meta, artwork=_load_placeholder_artwork())
                    pub._held_artwork = meta.artwork
                pub._emit_start_bundle(out, meta)
                pub._session_open = True
        elif kind == "end":
            if pub._session_open:
                pub._emit_end_bundle(out)
            pub._session_open = False
            pub._held_artwork = None

    def _run_dispatch(self, pub, kind, meta) -> str:
        """Reproduce publish_start()/publish_refresh()'s enqueue-time
        artwork resolution, then _run()'s dispatch -- see the equivalent
        note on TestBundleFraming._run_dispatch()."""
        if kind == "start" and meta is not None:
            meta = replace(meta, artwork=pub._resolve_start_artwork(meta.artwork))
        elif kind == "refresh" and meta is not None:
            meta = replace(meta, artwork=pub._resolve_refresh_artwork(meta.artwork))
        return self._capture(lambda out: self._dispatch_one(pub, out, kind, meta))

    def test_placeholder_used_at_session_start_with_no_artwork(self, tmp_path):
        pub = self._make_publisher(tmp_path)
        placeholder = _art(b"PLACEHOLDERBYTES", mime="image/png")
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=None)
        with patch("autostream_nowplaying._load_placeholder_artwork", return_value=placeholder):
            xml = self._run_dispatch(pub, "start", meta)
        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml
        import base64
        assert base64.b64encode(b"PLACEHOLDERBYTES").decode("ascii") in xml
        assert pub._held_artwork is placeholder

    def test_real_artwork_passes_through_and_updates_held_artwork(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        image = _art(b"REALARTBYTES")
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=image)
        xml = self._run_dispatch(pub, "start", meta)
        assert base64.b64encode(b"REALARTBYTES").decode("ascii") in xml
        assert pub._held_artwork is image

    def test_artless_refresh_reemits_held_artwork(self, tmp_path):
        """A track-ID refresh that brings no artwork of its own must
        re-emit the artwork already held for this session, not omit PICT."""
        import base64
        pub = self._make_publisher(tmp_path)
        image = _art(b"HELDARTBYTES")
        start_meta = NowPlayingMetadata(title="T1", artist="A", album="B", artwork=image)
        self._run_dispatch(pub, "start", start_meta)

        refresh_meta = NowPlayingMetadata(title="T2", artist="A", album="B", artwork=None)
        xml_refresh = self._run_dispatch(pub, "refresh", refresh_meta)

        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml_refresh
        assert base64.b64encode(b"HELDARTBYTES").decode("ascii") in xml_refresh
        assert pub._held_artwork is image

    def test_refresh_with_new_artwork_updates_held_artwork(self, tmp_path):
        import base64
        pub = self._make_publisher(tmp_path)
        image1 = _art(b"FIRSTART")
        image2 = _art(b"SECONDART")

        self._run_dispatch(pub, "start", NowPlayingMetadata(
            title="T1", artist="A", album="B", artwork=image1))
        xml_refresh = self._run_dispatch(pub, "refresh", NowPlayingMetadata(
            title="T2", artist="A", album="B", artwork=image2))

        assert base64.b64encode(b"SECONDART").decode("ascii") in xml_refresh
        assert base64.b64encode(b"FIRSTART").decode("ascii") not in xml_refresh
        assert pub._held_artwork is image2

    def test_held_state_resets_on_session_end_next_start_uses_placeholder(self, tmp_path):
        """Held artwork must not leak across sessions: after publish_end(),
        a fresh session with no artwork of its own falls back to the
        placeholder again, not the previous session's held artwork."""
        import base64
        pub = self._make_publisher(tmp_path)
        old_image = _art(b"OLDSESSIONART")
        placeholder = _art(b"FRESHPLACEHOLDER", mime="image/png")

        self._run_dispatch(pub, "start", NowPlayingMetadata(
            title="T1", artist="A", album="B", artwork=old_image))
        self._run_dispatch(pub, "end", None)
        assert pub._held_artwork is None

        with patch("autostream_nowplaying._load_placeholder_artwork", return_value=placeholder):
            xml_new_start = self._run_dispatch(pub, "start", NowPlayingMetadata(
                title="T2", artist="A", album="B", artwork=None))

        assert base64.b64encode(b"FRESHPLACEHOLDER").decode("ascii") in xml_new_start
        assert base64.b64encode(b"OLDSESSIONART").decode("ascii") not in xml_new_start
        assert pub._held_artwork is placeholder

    def test_missing_placeholder_continues_without_artwork_no_exception(self, tmp_path):
        """If the bundled placeholder is unavailable at runtime, the writer
        must log and continue publishing metadata without a picture -- never
        raise."""
        pub = self._make_publisher(tmp_path)
        meta = NowPlayingMetadata(title="T", artist="A", album="B", artwork=None)
        with patch("autostream_nowplaying._load_placeholder_artwork", return_value=None):
            xml = self._run_dispatch(pub, "start", meta)  # must not raise
        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex not in xml
        assert pub._held_artwork is None

    def test_explicit_placeholder_refresh_does_not_hold_previous_track_cover(self, tmp_path):
        """A track-change refresh whose caller has decided this track has no
        artwork of its own passes the placeholder ArtworkImage explicitly
        (the old empty-string tri-state is gone -- see
        NowPlayingMetadata.artwork). That must NOT keep re-emitting the
        previous (different) track's cover -- that would misattribute
        someone else's artwork to this track."""
        import base64
        pub = self._make_publisher(tmp_path)
        old_image = _art(b"OLDTRACKART")
        placeholder = _art(b"PLACEHOLDERBYTES", mime="image/png")

        self._run_dispatch(pub, "start", NowPlayingMetadata(
            title="T1", artist="A", album="B", artwork=old_image))

        xml_refresh = self._run_dispatch(pub, "refresh", NowPlayingMetadata(
            title="T2", artist="A", album="B", artwork=placeholder))

        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml_refresh
        assert base64.b64encode(b"PLACEHOLDERBYTES").decode("ascii") in xml_refresh
        assert base64.b64encode(b"OLDTRACKART").decode("ascii") not in xml_refresh
        assert pub._held_artwork is placeholder

    def test_pending_reidentification_still_holds_previous_track_cover(self, tmp_path):
        """Contrast with the above: a refresh with artwork=None (no decision
        yet, e.g. title/artist-only update while ID is still pending) DOES
        keep re-emitting the previously held artwork -- see
        _resolve_refresh_artwork()."""
        import base64
        pub = self._make_publisher(tmp_path)
        image = _art(b"CURRENTTRACKART")

        self._run_dispatch(pub, "start", NowPlayingMetadata(
            title="T1", artist="A", album="B", artwork=image))
        xml_refresh = self._run_dispatch(pub, "refresh", NowPlayingMetadata(
            title="T1", artist="A", album="B", artwork=None))

        pict_hex = OwntoneMetadataPipePublisher._tag_hex("PICT")
        assert pict_hex in xml_refresh
        assert base64.b64encode(b"CURRENTTRACKART").decode("ascii") in xml_refresh
        assert pub._held_artwork is image

    @requires_pillow
    def test_placeholder_artwork_is_loaded_once_not_reread_per_publish(self, tmp_path):
        """_load_placeholder_artwork() is process-cached (functools.lru_cache)
        -- repeated artless bundles reuse the same ArtworkImage instance
        rather than re-reading the bundled file from disk."""
        pub = self._make_publisher(tmp_path)
        placeholder = tmp_path / "placeholder.png"
        _write_png(placeholder)
        _load_placeholder_artwork.cache_clear()
        try:
            with patch(
                "autostream_nowplaying._resolve_placeholder_artwork_path",
                return_value=str(placeholder),
            ):
                self._run_dispatch(pub, "start", NowPlayingMetadata(
                    title="T1", artist="A", album="B", artwork=None))
                first_held = pub._held_artwork
                assert first_held is not None

                # Mutate the file on disk; the cached ArtworkImage must NOT
                # change, proving the second publish reused the cache
                # instead of re-reading and re-normalising.
                _write_png(placeholder, color=(250, 10, 10))
                self._run_dispatch(pub, "refresh", NowPlayingMetadata(
                    title="T1", artist="A", album="B", artwork=None))
        finally:
            _load_placeholder_artwork.cache_clear()

        assert pub._held_artwork is first_held

    def test_resolve_placeholder_artwork_path_missing_file_returns_none(self):
        """_resolve_placeholder_artwork_path() itself must degrade to None
        (never raise) when the bundled file is absent, e.g. a mangled
        install tree missing images/."""
        _resolve_placeholder_artwork_path.cache_clear()
        try:
            with patch("autostream_nowplaying.PLACEHOLDER_ARTWORK_FILENAME", "does-not-exist.png"):
                result = _resolve_placeholder_artwork_path()
            assert result is None
        finally:
            _resolve_placeholder_artwork_path.cache_clear()

    def test_resolve_placeholder_artwork_path_resolves_bundled_file(self):
        """The real (unpatched) resolver finds the actual bundled placeholder
        shipped in the repo's images/ directory."""
        _resolve_placeholder_artwork_path.cache_clear()
        try:
            result = _resolve_placeholder_artwork_path()
        finally:
            _resolve_placeholder_artwork_path.cache_clear()
        assert result is not None
        assert Path(result).is_file()
        assert Path(result).name == "autostream-playback-logo-dark-512x512.png"

    def test_env_override_is_honoured(self, tmp_path):
        """AUTOSTREAM_PLACEHOLDER_ARTWORK_PATH overrides the bundled default
        (tests, or an operator with a different placeholder)."""
        custom = tmp_path / "custom_placeholder.png"
        custom.write_bytes(b"CUSTOM")
        _resolve_placeholder_artwork_path.cache_clear()
        try:
            with patch.dict(os.environ, {"AUTOSTREAM_PLACEHOLDER_ARTWORK_PATH": str(custom)}):
                result = _resolve_placeholder_artwork_path()
            assert result == str(custom)
        finally:
            _resolve_placeholder_artwork_path.cache_clear()


# ---------------------------------------------------------------------------
# Default now-playing title/artist strings (no raw ALSA device strings)
# ---------------------------------------------------------------------------

class TestDefaultNowPlayingStrings:
    """_default_nowplaying_title() is the input type's label instead of the
    raw ALSA device string. A Bluetooth source shows its chosen type, never
    "Bluetooth"."""

    def test_turntable_is_turntable(self):
        assert _default_nowplaying_title("turntable") == "Turntable"

    def test_cd_is_cd(self):
        assert _default_nowplaying_title("cd") == "CD"

    def test_line_is_line(self):
        assert _default_nowplaying_title("line") == "Line"

    def test_unknown_type_is_line(self):
        assert _default_nowplaying_title("tape") == "Line"

    def test_default_metadata_artist_is_autostream(self):
        # "autostream" is the constant artist; _default_nowplaying_title()
        # supplies the *title* (Turntable/CD/Line), the prominent line on
        # the receiver -- see TestNowPlayingMetadataDefaults.
        assert NowPlayingMetadata().artist == "autostream"


# ---------------------------------------------------------------------------
# The session's progress: one clock for the whole session, of known length
# ---------------------------------------------------------------------------

def _repeat(*, replay=None, recording=None, max_recording_seconds=4800):
    return {
        "max_recording_seconds": max_recording_seconds,
        "recording": recording or {"active": False, "seconds": 0, "origin_input": 1},
        "replay": replay or {"active": False, "position_seconds": 0, "duration_seconds": 0},
    }


class TestSessionProgress:
    def test_a_replay_runs_over_its_recording(self):
        block = _repeat(replay={"active": True, "position_seconds": 75.5, "duration_seconds": 1250.0})
        assert session_progress("replay", block, 9.0) == Progress(75.5, 1250.0)

    def test_a_recorded_live_input_runs_over_the_most_the_recording_holds(self):
        block = _repeat(recording={"active": True, "seconds": 300, "origin_input": 2})
        assert session_progress("input2", block, 9.0) == Progress(300.0, 4800.0)

    def test_a_live_input_past_the_buffer_runs_beyond_the_length(self):
        block = _repeat(recording={"active": True, "seconds": 5000, "origin_input": 1})
        assert session_progress("input1", block, 9.0) == Progress(5000.0, 4800.0)

    def test_dvr_named_segment_uses_catalog_duration(self):
        # Tool "Schism" live case: length is the catalog track length,
        # position is within the track, not recording-so-far.
        block = _repeat(recording={"active": True, "seconds": 65, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "position_seconds": 68.0, "segment_index": 0,
            "segments": [{"start_seconds": 3.0, "duration_seconds": 407.0}],
        }
        assert session_progress("input1", block, 9.0) == Progress(65.0, 407.0)

    def test_dvr_mid_track_start_uses_offset_anchor(self):
        # Stream started far into Schism: sample at recording t=35 with
        # offset 300, duration 407; at position 70 the track clock is
        # 300 + (70 - 35) = 335 (5:35 / 6:47), refined start negative.
        block = _repeat(recording={"active": True, "seconds": 70, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "position_seconds": 70.0, "segment_index": 0,
            "segments": [{"start_seconds": 25.0, "duration_seconds": 407.0,
                          "offset_seconds": 300.0,
                          "sample_start_seconds": 35.0,
                          "refined_start_seconds": -265.0}],
        }
        assert session_progress("input1", block, 9.0) == Progress(335.0, 407.0)

    def test_dvr_without_catalog_duration_falls_back(self):
        block = _repeat(recording={"active": True, "seconds": 65, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "position_seconds": 68.0, "segment_index": 0,
            "segments": [{"start_seconds": 3.0, "duration_seconds": None}],
        }
        assert session_progress("input1", block, 9.0) == Progress(65.0, 4800.0)

    def test_another_inputs_recording_is_not_this_sessions(self):
        block = _repeat(recording={"active": True, "seconds": 300, "origin_input": 2})
        assert session_progress("input1", block, 9.0) == Progress(9.0, FALLBACK_LENGTH_SECONDS)

    @pytest.mark.parametrize("source, block", [
        ("input1", None),
        ("input1", _repeat()),
        ("input1", _repeat(recording={"active": True, "seconds": 300, "origin_input": 1},
                           max_recording_seconds=0)),
        ("replay", _repeat(replay={"active": True, "position_seconds": 5, "duration_seconds": 0})),
    ])
    def test_otherwise_the_session_is_counted_against_the_fallback(self, source, block):
        assert session_progress(source, block, 42.0) == Progress(42.0, FALLBACK_LENGTH_SECONDS)


class TestProgressUpdates:
    """update_progress() sends the session's progress when the player's own
    count would be wrong: the session's first, a new length, a jump."""

    @staticmethod
    def _publisher(now):
        pub = OwntoneMetadataPipePublisher.__new__(OwntoneMetadataPipePublisher)
        pub._enabled = True
        pub._queue = queue.Queue()
        pub._held_artwork = None
        pub._held_lock = threading.Lock()
        pub._session_started_at = now
        pub._progress_sent = None
        return pub

    @staticmethod
    def _sent(pub):
        items = []
        while not pub._queue.empty():
            items.append(pub._queue.get_nowait())
        return [payload for kind, payload in items if kind == "progress"]

    @staticmethod
    def _update(pub, now, block, source="replay", rate=48000):
        with patch("autostream_nowplaying.time.monotonic", return_value=now):
            pub.update_progress(source, block, rate)

    @staticmethod
    def _replay(position, duration=1200.0):
        return _repeat(replay={"active": True, "position_seconds": position, "duration_seconds": duration})

    def test_the_first_is_sent_and_a_steady_one_is_not(self):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, self._replay(10.0))
        self._update(pub, 101.0, self._replay(11.0))
        self._update(pub, 160.0, self._replay(70.5))
        assert self._sent(pub) == [(Progress(10.0, 1200.0), 48000)]

    def test_a_frozen_playing_position_is_not_resent(self):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, self._replay(10.0))
        self._update(pub, 110.0, self._replay(10.0))
        self._update(pub, 120.0, self._replay(10.0))
        assert [p.position_s for p, _ in self._sent(pub)] == [10.0]

    def test_a_jump_is_sent(self):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, self._replay(1190.0))
        self._update(pub, 101.0, self._replay(0.5))
        assert [p for p, _ in self._sent(pub)] == [Progress(1190.0, 1200.0), Progress(0.5, 1200.0)]

    def test_a_new_length_is_sent(self):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, _repeat(), source="input1")
        self._update(pub, 101.0, _repeat(recording={"active": True, "seconds": 1, "origin_input": 1}),
                     source="input1")
        assert [p for p, _ in self._sent(pub)] == [
            Progress(0.0, FALLBACK_LENGTH_SECONDS), Progress(1.0, 4800.0)]

    def test_dvr_paused_position_is_not_resent_until_resume_or_jump(self):
        pub = self._publisher(100.0)
        block = _repeat(recording={"active": True, "seconds": 70, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "paused": True, "position_seconds": 68.0,
            "segment_index": 0,
            "segments": [{"start_seconds": 3.0, "duration_seconds": 407.0}],
        }
        self._update(pub, 100.0, block, source="input1")
        self._update(pub, 110.0, block, source="input1")
        self._update(pub, 120.0, block, source="input1")
        assert [p.position_s for p, _ in self._sent(pub)] == [65.0]

        block["dvr"]["paused"] = False
        block["dvr"]["position_seconds"] = 69.0
        self._update(pub, 121.0, block, source="input1")
        block["dvr"]["paused"] = True
        block["dvr"]["position_seconds"] = 3.0
        self._update(pub, 122.0, block, source="input1")
        assert [p.position_s for p, _ in self._sent(pub)] == [0.0]

    def test_dvr_pause_and_resume_send_no_progress(self):
        pub = self._publisher(100.0)
        block = _repeat(recording={"active": True, "seconds": 70, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "paused": False, "position_seconds": 68.0,
            "segment_index": 0,
            "segments": [{"start_seconds": 3.0, "duration_seconds": 407.0}],
        }
        self._update(pub, 100.0, block, source="input1")
        block["dvr"]["position_seconds"] = 128.0
        self._update(pub, 160.0, block, source="input1")
        block["dvr"]["paused"] = True
        self._update(pub, 160.0, block, source="input1")
        self._update(pub, 220.0, block, source="input1")
        block["dvr"]["paused"] = False
        block["dvr"]["position_seconds"] = 129.0
        self._update(pub, 221.0, block, source="input1")
        block["dvr"]["position_seconds"] = 189.0
        self._update(pub, 281.0, block, source="input1")
        assert [p.position_s for p, _ in self._sent(pub)] == [65.0]

    def test_dvr_paused_back_to_segment_start_sends_progress(self):
        pub = self._publisher(100.0)
        block = _repeat(recording={"active": True, "seconds": 414, "origin_input": 1})
        block["dvr"] = {
            "enabled": True, "paused": True, "position_seconds": 413.8,
            "segment_index": 2,
            "segments": [
                {"start_seconds": 0.0, "duration_seconds": 193.0},
                {"start_seconds": 192.8, "duration_seconds": 221.0},
                {"start_seconds": 413.8, "duration_seconds": 221.0},
            ],
        }
        self._update(pub, 100.0, block, source="input1")
        block["dvr"]["position_seconds"] = 192.8
        block["dvr"]["segment_index"] = 1
        self._update(pub, 101.0, block, source="input1")
        block["dvr"]["position_seconds"] = 194.3
        self._update(pub, 102.0, block, source="input1")
        block["dvr"]["position_seconds"] = 192.8
        self._update(pub, 103.0, block, source="input1")
        assert [p.position_s for p, _ in self._sent(pub)] == [0.0, 0.0, 1.5, 0.0]

    def test_a_new_session_and_a_resend_send_it_again(self):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, self._replay(10.0))
        pub.resend_progress()
        self._update(pub, 101.0, self._replay(11.0))
        with patch("autostream_nowplaying.time.monotonic", return_value=102.0):
            pub.publish_start(NowPlayingMetadata(artwork=_art()))
        self._update(pub, 102.0, self._replay(12.0))
        assert [p.position_s for p, _ in self._sent(pub)] == [10.0, 11.0, 12.0]

    @pytest.mark.parametrize("rate", [None, 0, -1, "48000", True])
    def test_nothing_is_sent_without_a_sample_rate(self, rate):
        pub = self._publisher(100.0)
        self._update(pub, 100.0, self._replay(10.0), rate=rate)
        assert self._sent(pub) == []

    def test_the_item_is_in_samples_from_one(self):
        import base64
        pub = self._publisher(100.0)
        buf = io.BytesIO()
        pub._emit_progress(buf, Progress(2.5, 60.0), 48000)
        xml = buf.getvalue().decode("ascii")
        assert OwntoneMetadataPipePublisher._tag_hex("prgr") in xml
        assert base64.b64encode(b"1/120001/2880001").decode("ascii") in xml


