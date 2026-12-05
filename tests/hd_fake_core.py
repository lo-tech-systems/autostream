"""A stand-in for DialCore that the HD server, hub and page tests drive: it
holds a snapshot, publishes new ones the way the core does (a sequence, a
condition to wait on, subscriber callbacks), records every action call and
answers each with a configured ActionResult, and records every appliance
intent and answers it with a configured PeerReply."""
from __future__ import annotations

import dataclasses
import sys
import threading
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from autostream_peer_client import PeerReply
from dial_core_state import ActionResult
from dial_warning_text import WARNING_DESCRIPTORS
from dial_warnings import WarningManager

# The core methods the HD actions call, each recorded and answered. Appliance
# intents go through submit_intent, below.
ACTION_METHODS = (
    "set_focus", "close_status", "volume_step", "volume_set", "mute_toggle", "dismiss_start_failure",
    "check_for_update", "start_update",
)


class FakeCore:
    def __init__(self, snapshot, *, warnings=None, results=None, reboot_result=True, shutdown_result=True):
        self._snapshot = snapshot
        self._cond = threading.Condition()
        self._subscribers: dict = {}
        self._next_handle = 1
        self.warnings = warnings if warnings is not None else WarningManager(WARNING_DESCRIPTORS)
        self.calls: list = []                 # (method, args, kwargs), in order
        self.results: dict = dict(results or {})   # method -> ActionResult
        self.default_result = ActionResult(True)
        # What submit_intent answers: a PeerReply, or a function of (name,
        # args) giving one; None accepts it as the focused appliance would, its
        # version one past the one it has reported.
        self.intent_reply = None
        self.reboot_result = reboot_result
        self.shutdown_result = shutdown_result
        # The Wi-Fi setup requests: whether each is taken, and what the watcher
        # answers the setup one (None: nothing, as when it never replies).
        self.wifi_setup_result = self.wifi_setup_cancel_result = True
        self.wifi_setup_outcome = "ok"
        self.watches: list = []               # (kind, appliance_id, watcher, on)
        self.on_call = None                   # called with (method, args, kwargs) after each is recorded
        self._first_warnings = {d.id for d in self.warnings.descriptors()}
        for method in ACTION_METHODS:
            setattr(self, method, self._action(method))

    # ---- what the core's readers use -------------------------------------

    def snapshot(self):
        return self._snapshot

    def wait_for_change(self, seen_seq, timeout):
        with self._cond:
            if not self._cond.wait_for(lambda: self._snapshot.seq > seen_seq, timeout):
                return None
            return self._snapshot

    def subscribe(self, callback) -> int:
        with self._cond:
            handle = self._next_handle
            self._next_handle += 1
            self._subscribers[handle] = callback
        return handle

    def unsubscribe(self, handle) -> None:
        with self._cond:
            self._subscribers.pop(handle, None)

    # ---- driving it ------------------------------------------------------

    def publish(self, snapshot=None, **changes):
        """Publish *snapshot* (or the held one with *changes*) under the
        next sequence and call the subscribers."""
        with self._cond:
            held = snapshot if snapshot is not None else self._snapshot
            self._snapshot = dataclasses.replace(held, seq=self._snapshot.seq + 1, **changes)
            callbacks = list(self._subscribers.values())
            self._cond.notify_all()
        for callback in callbacks:
            callback()
        return self._snapshot

    def set_result(self, method, result: ActionResult) -> None:
        self.results[method] = result

    def calls_to(self, method) -> list:
        """The (args, kwargs) of each call to *method*."""
        return [(a, k) for m, a, k in self.calls if m == method]

    def reset(self) -> None:
        """Forget what a test did: the calls, the canned answers, the call hook,
        any action method it replaced, the watches, every warning registered
        since the start and which warnings are active or dismissed."""
        self.calls.clear()
        self.results.clear()
        self.default_result = ActionResult(True)
        self.intent_reply = None
        self.reboot_result = self.shutdown_result = True
        self.wifi_setup_result = self.wifi_setup_cancel_result = True
        self.wifi_setup_outcome = "ok"
        self.on_call = None
        self.watches.clear()
        for method in ACTION_METHODS:
            setattr(self, method, self._action(method))
        for descriptor in self.warnings.descriptors():
            if descriptor.id not in self._first_warnings:
                self.warnings.unregister(descriptor.id)
            else:
                self.warnings.clear(descriptor.id)

    # ---- the core's request methods --------------------------------------

    def _record(self, method, args, kwargs) -> None:
        self.calls.append((method, args, kwargs))
        if self.on_call is not None:
            self.on_call(method, args, kwargs)

    def _action(self, method):
        def call(*args, **kwargs):
            self._record(method, args, kwargs)
            return self.results.get(method, self.default_result)
        call.__name__ = method
        return call

    def submit_intent(self, appliance_id, name, args, *, pin_entry=False) -> PeerReply:
        self._record("submit_intent", (appliance_id, name, args), {"pin_entry": pin_entry})
        reply = self.intent_reply
        if callable(reply):
            return reply(name, args)
        if reply is not None:
            return reply
        peer = self._snapshot.focused_peer
        return PeerReply(True, None, peer.version + 1 if peer else None, peer.boot if peer else None, {}, None)

    def intents(self) -> list:
        """The (appliance_id, name, args) of each intent sent."""
        return [a for m, a, _k in self.calls if m == "submit_intent"]

    def request_dial_reboot(self) -> bool:
        self._record("request_dial_reboot", (), {})
        return self.reboot_result

    def request_wifi_setup(self, on_outcome) -> bool:
        self._record("request_wifi_setup", (), {})
        outcome = self.wifi_setup_outcome
        if outcome is not None:
            on_outcome(outcome)
        return self.wifi_setup_result

    def request_wifi_setup_cancel(self) -> bool:
        self._record("request_wifi_setup_cancel", (), {})
        return self.wifi_setup_cancel_result

    def request_dial_shutdown(self) -> bool:
        self._record("request_dial_shutdown", (), {})
        return self.shutdown_result

    def watch_outputs(self, appliance_id, watcher, on, *, fetch=True) -> None:
        self.watches.append(("outputs", appliance_id, watcher, on))

    def watch_eq(self, appliance_id, watcher, on, *, fetch=True) -> None:
        self.watches.append(("eq", appliance_id, watcher, on))
