import sys
sys.path.insert(0, "core")
from autostream_iphone_observer import IPhoneObserver


def test_transport_sequence_matches_dvr():
    phone = IPhoneObserver()
    phone.metadata("Sister", "The Black Keys", "El Camino", "art")
    steps = [
        (0, 205, False, {"paused": False, "track_position_s": 0, "title": "Sister", "artwork": "art"}),
        (10, 205, True, {"paused": True, "track_position_s": 10, "title": "Sister", "artwork": "art"}),
        (10, 205, False, {"paused": False, "track_position_s": 10, "title": "Sister", "artwork": "art"}),
        (0, 205, False, {"paused": False, "track_position_s": 0, "title": "Sister", "artwork": "art"}),
    ]
    at = 100.0
    for position, length, held, dvr in steps:
        phone.progress(position, length, held, at)
        assert phone.mismatches(dvr, at + (30 if held else 0)) == []
        at += 40
    phone.metadata("Nova Baby", "The Black Keys", "El Camino", "art")
    phone.progress(0, 213, False, at)
    assert phone.mismatches({"paused": False, "track_position_s": 0,
                             "title": "Nova Baby", "artwork": "art"}, at) == []


def test_unheld_pause_is_caught():
    phone = IPhoneObserver()
    phone.metadata("Sister", "The Black Keys", "El Camino", "art")
    phone.progress(0, 205, False, 0)
    assert phone.mismatches({"paused": True, "track_position_s": 0}, 205) == [
        "playing_state", "elapsed_anchor"]


def test_restore_while_held_needs_progress_after_resume():
    phone = IPhoneObserver()
    phone.metadata("Sister", "The Black Keys", "El Camino", "art")
    phone.progress(4, 205, False, 0)
    phone.hold(0)
    phone.progress(61, 205, True, 10)
    assert phone.view(10)["elapsed_s"] == 4
    assert phone.mismatches({"paused": True, "track_position_s": 61}, 10) == [
        "elapsed_anchor"]
    phone.resume(20)
    phone.progress(61, 205, False, 20)
    assert phone.mismatches({"paused": False, "track_position_s": 61}, 20) == []


def test_identifying_listing_stable_until_named():
    phone = IPhoneObserver()
    phone.metadata("Turntable \u2013 Identifying Track\u2026",
                   "autostream", "Unknown Album", "placeholder")
    phone.progress(0, 5940, False, 0)
    assert phone.mismatches(
        {"paused": False, "track_position_s": 20,
         "title": "Turntable \u2013 Identifying Track\u2026",
         "artwork": "placeholder"}, 20) == []
    phone.metadata("Family Man", "Colin Hay", "Gathering Mercury", "art")
    phone.progress(20, 265, False, 20)
    assert phone.metadata_publishes == 2
    assert phone.mismatches(
        {"paused": False, "track_position_s": 20,
         "title": "Family Man", "artwork": "art"}, 20) == []


def test_pause_resume_keeps_artwork_and_elapsed_anchor():
    phone = IPhoneObserver()
    phone.metadata("Sister", "The Black Keys", "El Camino", "art")
    phone.progress(10, 205, False, 100)
    phone.hold(100)
    # A long pause: elapsed stays at the hold, artwork untouched.
    assert phone.view(220)["elapsed_s"] == 10
    phone.resume(220)
    # Resume continues from the frozen elapsed, not from where the
    # track would have been had it kept playing through the pause.
    assert phone.view(220)["elapsed_s"] == 10
    assert phone.view(225)["elapsed_s"] == 15
    assert phone.metadata_publishes == 1
    assert phone.mismatches(
        {"paused": False, "track_position_s": 15,
         "title": "Sister", "artwork": "art"}, 225) == []
