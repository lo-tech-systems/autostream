"""tests/test_hiss_wav_tool.py

core/monitor/tools/hiss_wav.cpp, the offline hiss reduction tool: it builds
with g++ and the header alone, and with the corner pinned its output follows
the first-order low-pass response the reducer is meant to have. Skipped
without g++.
"""
from __future__ import annotations

import math
import shutil
import struct
import subprocess
import wave
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
TOOL_SRC = REPO_ROOT / "core" / "monitor" / "tools" / "hiss_wav.cpp"
MONITOR_DIR = REPO_ROOT / "core" / "monitor"

pytestmark = pytest.mark.skipif(shutil.which("g++") is None, reason="g++ not found in PATH")

RATES = (44100, 48000)
SEGMENT_S = 0.25


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    exe = tmp_path_factory.mktemp("hiss_wav") / "hiss_wav"
    build = subprocess.run(
        ["g++", "-std=c++17", "-O2", "-I", str(MONITOR_DIR), "-o", str(exe), str(TOOL_SRC)],
        capture_output=True, text=True, timeout=180,
    )
    assert build.returncode == 0, f"hiss_wav build failed:\n{build.stderr}"
    return exe


def _write_segments(path: Path, rate: int, freqs: list[float]) -> None:
    """A stereo 16-bit WAV of one steady sine per frequency, back to back."""
    frames = []
    for f in freqs:
        for i in range(int(rate * SEGMENT_S)):
            v = int(round(0.25 * 32767 * math.sin(2 * math.pi * f * i / rate)))
            frames.append(struct.pack("<hh", v, v))
    with wave.open(str(path), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(b"".join(frames))


def _read_float_wav(path: Path) -> tuple[int, list[float]]:
    """Left channel of a 32-bit float stereo WAV, which the wave module cannot read."""
    data = path.read_bytes()
    assert data[:4] == b"RIFF" and data[8:12] == b"WAVE"
    pos, rate = 12, 0
    while pos + 8 <= len(data):
        tag, size = data[pos:pos + 4], struct.unpack_from("<I", data, pos + 4)[0]
        body = pos + 8
        if tag == b"fmt ":
            fmt, ch, rate = struct.unpack_from("<HHI", data, body)
            assert (fmt, ch) == (3, 2)
        elif tag == b"data":
            n = size // 4
            vals = struct.unpack_from(f"<{n}f", data, body)
            return rate, list(vals[0::2])
        pos = body + size + (size & 1)
    raise AssertionError("no data chunk")


def _rms(x: list[float]) -> float:
    return math.sqrt(sum(v * v for v in x) / len(x))


def _bilinear_gain(f: float, fc: float, rate: int) -> float:
    return 1.0 / math.sqrt(1.0 + (math.tan(math.pi * f / rate) / math.tan(math.pi * fc / rate)) ** 2)


@pytest.mark.parametrize("rate", RATES)
@pytest.mark.parametrize("corner", [1000.0, 4000.0])
def test_a_pinned_corner_follows_the_first_order_response(tool, tmp_path, rate, corner):
    freqs = [corner / 16, corner, 2 * corner, 4 * corner]
    src, out = tmp_path / "in.wav", tmp_path / "out.wav"
    _write_segments(src, rate, freqs)
    run = subprocess.run(
        [str(tool), str(src), str(out), "--strength", "100", "--corner", str(corner)],
        capture_output=True, text=True, timeout=60,
    )
    assert run.returncode == 0, run.stderr
    out_rate, left = _read_float_wav(out)
    assert out_rate == rate
    seg = int(rate * SEGMENT_S)
    for k, f in enumerate(freqs):
        tail = left[k * seg + seg // 2:(k + 1) * seg]
        want = 0.25 * _bilinear_gain(f, corner, rate)
        got = _rms(tail) * math.sqrt(2)
        assert 20 * math.log10(got / want) == pytest.approx(0.0, abs=0.4), (rate, corner, f)


def test_the_difference_and_corner_files_are_written(tool, tmp_path):
    src, out = tmp_path / "in.wav", tmp_path / "out.wav"
    diff, csv = tmp_path / "diff.wav", tmp_path / "corner.csv"
    _write_segments(src, 48000, [8000.0])
    run = subprocess.run(
        [str(tool), str(src), str(out), "--strength", "100", "--diff", str(diff), "--csv", str(csv)],
        capture_output=True, text=True, timeout=60,
    )
    assert run.returncode == 0, run.stderr
    _, wet = _read_float_wav(out)
    _, gone = _read_float_wav(diff)
    assert len(wet) == len(gone) == int(48000 * SEGMENT_S)
    lines = csv.read_text().splitlines()
    assert lines[0] == "time_s,corner_hz"
    assert len(lines) > 1000


def test_a_mono_file_is_refused(tool, tmp_path):
    src = tmp_path / "mono.wav"
    with wave.open(str(src), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(48000)
        w.writeframes(b"\x00\x00" * 480)
    run = subprocess.run([str(tool), str(src), str(tmp_path / "o.wav")],
                         capture_output=True, text=True, timeout=30)
    assert run.returncode != 0
