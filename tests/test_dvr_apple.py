from autostream_dvr.apple import receiver_transport_for_tracks, track_progress
from autostream_dvr.model import LoopMode, Track


def test_receiver_transport_for_tracks():
    tracks = [Track(start=100.0, refined_start=98.0)]
    assert receiver_transport_for_tracks("nitm", None, tracks, 0) == ("next", None)
    assert receiver_transport_for_tracks("spos", "12.5", tracks, 0) == ("seek", 110.5)
    assert receiver_transport_for_tracks("spos", "bad", tracks, 0) is None


def test_track_progress():
    assert track_progress(Track(100.0, duration=407.0), 165.0, 5940.0) == (65.0, 407.0)
    partial = Track(100.0, duration=407.0, offset=300.0, sample_start=135.0)
    assert track_progress(partial, 165.0, 5940.0) == (330.0, 407.0)
    assert track_progress(Track(100.0), 165.0, 5940.0) == (65.0, 5940.0)


def test_loop_mode_cycle():
    assert LoopMode.ONCE.next() is LoopMode.SIDE
    assert LoopMode.SIDE.next() is LoopMode.TRACK
    assert LoopMode.TRACK.next() is LoopMode.ONCE
