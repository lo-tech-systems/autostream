#!/usr/bin/python3
"""bluetooth_service.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Entry point / main loop / thread orchestration for the autostream_bluetooth
daemon. Runs on the system Python as the unprivileged ``autostream`` user
(groups ``bluetooth``, ``audio``).

Threads: one process. The thread that runs ``main()`` becomes the GLib loop
thread, which does all D-Bus work and runs the state machine and the 1 s
tick that drives the pairing window's limits and the adapter retry (a
``GLib.timeout_add_seconds`` timer on the loop, not a thread). The pump
runs its own ``bt-pump`` thread, and the control socket its ``bt-control``
accept thread and one short-lived thread per connection.
``bluetooth_loop.LoopBridge`` is the one point where a call crosses from
another thread onto the loop thread. Owns the GLib main loop, the tick
timer, the SIGTERM source and the process's lifetime. Entry points:
``main()``, which also calls ``stop()`` once the loop has ended; then, all
on the loop thread, BlueZ's signal callbacks, the attach machine's
callbacks, ``_on_tick``, ``_on_sigterm``, and ``_get_status``, which the
socket's connection threads reach through the bridge.

Follows wifi_watcher.py's module-layout conventions: this module composes
the pieces, owns startup wiring and the process's lifetime, and passes
BlueZ's signals to the state machine. ``bluetooth_state.py`` holds that
machine, which turns each input into machine events and runs the actions
the machines return, with the BlueZ ops it drives and the persistence.
Each other sibling has one job:
``bluetooth_window.py`` the pairing window machine, ``bluetooth_devices.py``
its device list, ``bluetooth_agent.py`` the pairing accept/refuse policy,
``bluetooth_attach.py`` when to attach an adapter,
``bluetooth_adapter_mode.py`` the adapter's discoverable/pairable writes,
``bluetooth_commands.py`` the BlueZ work queue and the multi-step BlueZ
ops, ``bluetooth_bluez.py`` the one place that talks to BlueZ,
``bluetooth_pump.py`` the loopback feeder, ``bluetooth_source.py`` which
transport it copies from, ``bluetooth_socket.py`` the control socket, and
``bluetooth_protocol.py`` its wire contract. Every sibling module is
deployed flat beside this one (matching wifi_*.py); none of them import
this module, and only this module imports ``bluetooth_state``, so the
dependency direction is strictly hub-to-spoke.

``import dbus`` / ``from gi.repository import GLib`` / ``import alsaaudio``
are all lazy — performed only inside ``main()`` / the sibling modules' own
lazy import points — so this module and ``bluetooth_state.py`` are
importable, and independently testable, on systems without the Bluetooth
stack (dev machines, the WSL test runner).
"""
from __future__ import annotations

import logging
import os
import signal
import sys
from typing import Callable, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import bluetooth_bluez as bluez_mod
import bluetooth_attach as attach_mod
import bluetooth_agent as agent_mod
import bluetooth_commands as cmd_mod
import bluetooth_loop as loop_mod
import bluetooth_protocol as proto_mod
import bluetooth_pump as pump_mod
import bluetooth_socket as socket_mod
import bluetooth_state as state_mod

logger = logging.getLogger(__name__)

# Timers (seconds). The pairing window's limits live in bluetooth_window,
# the adapter retry's in bluetooth_attach.
TICK_INTERVAL_SECONDS = 1.0


def _setup_logging() -> None:
    level_name = os.environ.get("AUTOSTREAM_BLUETOOTH_LOG_LEVEL", proto_mod.LOG_LEVEL_INFO).strip().lower()
    level = state_mod.LOG_LEVELS.get(level_name, logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    if root.handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%d-%b-%y %H:%M:%S"
    ))
    root.addHandler(handler)


# ---------------------------------------------------------------------------
# Wiring: bluez signals -> state machine -> pump; the daemon entry point.
# ---------------------------------------------------------------------------

class BluetoothService:
    """Wires BluezClient signals into the state machine and pump, runs the
    tick timer, and owns process lifetime. Constructed by ``main()``. The
    state machine lives in ``bluetooth_state`` so it stays testable without
    any bluez/GLib/alsaaudio object ever being constructed.
    """

    def __init__(
        self,
        *,
        state_path: str = state_mod.DEFAULT_STATE_PATH,
        socket_path: str = proto_mod.DEFAULT_SOCKET_PATH,
        call_timeout: float = bluez_mod.DEFAULT_CALL_TIMEOUT,
    ) -> None:
        self._state_path = state_path
        self._socket_path = socket_path
        self._call_timeout = call_timeout

        self._bluez: Optional["bluez_mod.BluezClient"] = None
        self._ops: Optional[state_mod.BluetoothOps] = None
        self._dbus = None  # bound once dbus is importable (start()); used for the agent
        self.state_machine: Optional[state_mod.BluetoothStateMachine] = None
        self.pump: Optional[pump_mod.LoopbackPump] = None
        self.control_server: Optional[socket_mod.BluetoothControlServer] = None

        # Adapter attach: the machine decides when to try; _begin_attach tries.
        self._attach = attach_mod.AttachMachine(
            start_attempt=self._begin_attach,
            on_attached=self._on_attached,
            on_detached=self._on_detached,
        )
        self._agent = None  # the pairing agent's D-Bus object, made once

        self._tick_source_id: Optional[int] = None
        self._glib_loop = None
        self.bridge = loop_mod.LoopBridge()
        # stop() must be idempotent: the SIGTERM source calls it on the loop
        # thread, and main()'s finally: calls it again once the loop exits.
        self._stop_started = False

    def _on_transport(
        self, path: str, mac: Optional[str], state: str,
        rate: Optional[int] = None, codec: Optional[str] = None,
    ) -> None:
        assert self.state_machine is not None
        self.state_machine.on_transport(path, mac, state, rate, codec)

    def _on_pair_success(self, mac: str) -> None:
        """Pair-success hook: re-query actual BlueZ connection state -- the
        PropertiesChanged subscription can race and miss a Connected=True
        that arrived before the device was adopted. Runs entirely on the
        loop thread: the connection-state query is the async form,
        continuing via ``_finish_pair_success``/``_pair_success_probe_error``
        rather than blocking here for the answer. The audio itself follows
        the adoption through the audio source machine."""
        assert self.state_machine is not None and self._ops is not None
        self._ops.is_connected_async(
            mac,
            lambda connected: self._finish_pair_success(mac, connected),
            lambda error: self._pair_success_probe_error(mac, error),
        )

    def _finish_pair_success(self, mac: str, connected: bool) -> None:
        if connected:
            logger.info("bluetooth service: %s already connected at adoption", mac)
        self.state_machine.on_link_state_changed(mac, connected)

    def _pair_success_probe_error(self, mac: str, error: Exception) -> None:
        logger.warning(
            "bluetooth service: error querying connection state for %s after adoption: %s",
            mac, error,
        )
        self._finish_pair_success(mac, False)

    def _sync_startup_state(self) -> None:
        """Startup / adapter-(re)attach self-heal: BlueZ only
        signals InterfacesAdded/PropertiesChanged on *change*, so a daemon
        restart while a device is already connected and streaming never gets
        a fresh signal for either fact; without this the service is stuck
        reporting "disconnected"/zero-fill until something happens to change
        state again. Asks for what is already there and feeds the answer,
        when it comes, through the same paths a live signal would use."""
        self._ops.find_existing_state(self._apply_startup_state, self._startup_state_failed)

    @staticmethod
    def _startup_state_failed(error: Exception) -> None:
        logger.error("bluetooth service: error syncing startup BlueZ state", exc_info=error)

    def _apply_startup_state(self, snapshot: dict) -> None:
        mac = self.state_machine.trusted_mac()
        if mac and snapshot.get("devices", {}).get(mac):
            logger.info("bluetooth service: startup sync found %s already connected", mac)
            self.state_machine.on_link_state_changed(mac, True)
        for transport in snapshot.get("transports") or ():
            logger.info("bluetooth service: startup sync found an active transport for %s",
                        transport.get("mac"))
            self._on_transport(
                transport["path"], transport.get("mac"), bluez_mod.TRANSPORT_ACTIVE,
                transport.get("rate"), transport.get("codec"),
            )

    def _get_status(self) -> dict:
        """Wraps the state machine's status with the pump's actual state and
        the adapter-power-blocked flag: the state machine's inferred
        ``streaming`` flag alone can be true while the pump itself never got
        armed — ``pump_source_active`` lets callers tell the two apart
        without guessing — and ``adapter_present`` alone cannot distinguish
        "no adapter" from "adapter found but could not be powered on"; the
        additive ``adapter_blocked`` key carries that distinction.
        ``adapter_refused`` says why no adapter is in use when BlueZ has only
        radios the daemon may not use.

        ``codec``/``sample_rate`` are additive and present only while a
        transport is active: the codec name and sample rate decoded from the
        transport's negotiated Configuration (falling back to a plain Rate
        property, then — only when a capture PCM is actually open — the
        pump's own negotiated rate, the ground truth of what was opened).
        The live device's transport is preferred over a held one.
        """
        status = self.state_machine.get_status()
        status["pump_source_active"] = self.pump.is_streaming() if self.pump is not None else False
        # Additive: whether the pump currently holds a verified open on the
        # loopback playback end. The monitor-side coordinator gates its own
        # capture open on this, so the shared cable always carries the
        # pump's rate/format by the time the capture side negotiates.
        status["loopback_held"] = self.pump.holds_loopback() if self.pump is not None else False
        # Additive: whether the loopback cable is currently held at
        # incompatible parameters by the other end, pausing the pump. The
        # coordinator watches this to bounce the monitor's inputs and force
        # renegotiation when the lockout persists.
        status["loopback_locked_out"] = self.pump.playback_locked_out() if self.pump is not None else False
        status["adapter_blocked"] = self._attach.blocked()
        status["adapter_refused"] = self._attach.refused()
        status["version"] = proto_mod.BLUETOOTH_SERVICE_VERSION
        # Additive: the feed, servo and counter fields of the pump's last
        # published snapshot (see LoopbackPump.status).
        if self.pump is not None:
            status.update(self.pump.status())
        transport = self.state_machine.active_transport()
        if transport is not None:
            sample_rate = transport.get("rate")
            if not sample_rate and self.pump is not None and self.pump.is_streaming():
                pump_rate = self.pump.get_negotiated_rate()
                if isinstance(pump_rate, int) and pump_rate > 0:
                    sample_rate = pump_rate
            if transport.get("codec"):
                status["codec"] = transport["codec"]
            if sample_rate:
                status["sample_rate"] = sample_rate
        return status

    def _on_props_changed(self, mac: str, changed: dict) -> None:
        if "Connected" in changed:
            self.state_machine.on_link_state_changed(mac, bool(changed["Connected"]))
        if changed.get("Paired") is True:
            self.state_machine.on_device_paired(mac)
        name = changed.get("Alias") or changed.get("Name")
        if name:
            self.state_machine.on_device_name(mac, str(name))

    def _on_tick(self) -> bool:
        """``GLib.timeout_add_seconds`` callback: drives the pairing
        window's limits and the adapter retry. Runs on the loop
        thread, same as every other D-Bus touch point. Must return True to
        stay armed -- GLib disarms a timeout source whose callback returns
        False/None."""
        try:
            self.state_machine.tick()
        except Exception:
            logger.exception("bluetooth service: error in tick loop")
        try:
            self._attach.tick()
        except Exception:
            logger.exception("bluetooth service: error retrying BlueZ adapter connect")
        return True

    def _begin_attach(
        self,
        on_result: Callable[[str, Optional[Exception]], None],
        is_stale: Callable[[], bool],
    ) -> None:
        """One attach attempt, for the attach machine. The first time, open
        the system bus and wire BlueZ's signals (calls to the bus daemon
        only; the receivers serve every later attach, and hear an adapter
        removed while it is being attached). Then run the attach op, every
        step of which is asynchronous: the loop never waits for bluetoothd."""
        if self._bluez is None:
            bluez = bluez_mod.BluezClient(call_timeout=self._call_timeout)
            bluez.open_bus()
            bluez.subscribe(
                on_device_found=self.state_machine.on_device_found,
                on_props_changed=self._on_props_changed,
                on_transport=self._on_transport,
                on_device_removed=self.state_machine.on_device_removed,
                on_adapter_lost=self._attach.lost,
                on_adapter_added=self._attach.adapter_added,
            )
            self._bluez = bluez
        self._ensure_agent()
        cmd_mod.AttachAdapterOp(
            self._bluez, agent_mod.AGENT_PATH, agent_mod.AGENT_CAPABILITY, on_result, is_stale,
        ).start()

    def _ensure_agent(self) -> None:
        """The pairing agent's D-Bus object, made once; every attach
        registers it with BlueZ again."""
        if self._agent is not None:
            return
        sm = self.state_machine
        policy = agent_mod.PairingPolicy(
            window_open=sm.window_open,
            adopting=sm.adopting,
            paired_mac=sm.trusted_mac,
            provisional_macs=sm.provisional_macs,
            mark_provisional=sm.mark_provisional,
        )
        agent_class = agent_mod.build_agent_class(self._dbus)
        self._agent = agent_class(self._dbus.SystemBus(), agent_mod.AGENT_PATH, policy)

    def _on_attached(self) -> None:
        """The attach op succeeded: its adapter goes into use, the ops drive
        it, the state machine hears of it (the window closes and the
        adapter rests) and the startup snapshot is asked for."""
        self._bluez.use_found_adapter()
        self._ops.set_bluez(self._bluez)
        self.state_machine.on_attach()
        self._sync_startup_state()

    def _on_detached(self) -> None:
        """The adapter in use went: close any window, drop the link."""
        self.state_machine.on_adapter_lost()

    def start(self) -> None:
        import dbus
        import dbus.mainloop.glib
        from gi.repository import GLib

        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        self._dbus = dbus
        # start() runs on the thread that goes on to call self._glib_loop.run()
        # below -- i.e. this thread *becomes* the loop thread from here on.
        self.bridge.mark_loop_thread()

        # ops/state-machine/pump/control-socket all come up regardless of
        # whether BlueZ (or an adapter) is reachable yet — the systemd unit
        # must never crash-loop just because bluetoothd hasn't started, or
        # no dongle is plugged in.
        self._ops = state_mod.BluetoothOps()
        self.state_machine = state_mod.BluetoothStateMachine(
            ops=self._ops, state_path=self._state_path, bridge=self.bridge,
        )
        self.state_machine.set_pair_success_callback(self._on_pair_success)

        self.pump = pump_mod.LoopbackPump(buffer_ms=self.state_machine.get_buffer_ms())
        self.pump.start()
        self.state_machine.attach_pump(self.pump)
        self.state_machine.set_buffer_change_callback(
            lambda buffer_ms: self.pump.set_buffer_ms(buffer_ms)
        )

        sm = self.state_machine
        self.control_server = socket_mod.BluetoothControlServer(
            get_status=self._get_status,
            window_start=sm.window_start,
            window_stop=sm.window_stop,
            window_poll=sm.window_poll,
            pair=sm.tap,
            forget=sm.forget,
            configure=sm.configure,
            set_log_level=sm.set_log_level,
            bridge=self.bridge,
            socket_path=self._socket_path,
        )
        self.control_server.start()

        self._attach.begin()

        self._tick_source_id = GLib.timeout_add_seconds(int(TICK_INTERVAL_SECONDS), self._on_tick)

        # SIGTERM is delivered as a GLib source rather than a Python-level
        # signal.signal handler: the latter only runs when the interpreter
        # executes bytecode between GLib dispatches, whereas a unix signal
        # source is dispatched by the loop itself, on the loop thread —
        # shutdown then runs under the same threading contract as everything
        # else.
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, self._on_sigterm)

        self._glib_loop = GLib.MainLoop()
        logger.info("autostream_bluetooth %s started", proto_mod.BLUETOOTH_SERVICE_VERSION)
        self._glib_loop.run()

    def _disconnect_on_shutdown(self) -> None:
        """Best-effort: drop the A2DP link before this service goes away, so
        a source is never left playing into a dead sink once services are
        disabled/stopped (SIGTERM path). Bounded by the underlying D-Bus
        call timeout; any failure is logged, never raised."""
        if self.state_machine is None or self._ops is None:
            return
        mac = self.state_machine.trusted_mac()
        if not mac:
            return
        if self.state_machine.get_status().get("link") != state_mod.LINK_CONNECTED:
            return
        try:
            self._ops.disconnect(mac)
        except Exception:
            logger.exception(
                "bluetooth service: error disconnecting %s during shutdown", mac,
            )

    def _close_window_on_shutdown(self) -> None:
        if self.state_machine is None or self._ops is None:
            return
        try:
            self.state_machine.close_window_for_shutdown()
        except Exception:
            logger.exception("bluetooth service: error closing the pairing window during shutdown")

    def _on_sigterm(self) -> bool:
        """GLib unix-signal callback (loop thread). systemd sends SIGTERM on
        stop/restart; without this the process would die without unlinking
        the control socket, stopping the pump thread, or dropping the A2DP
        link. Returns False: one shot, the source removes itself."""
        logger.info("bluetooth service: received SIGTERM, shutting down")
        try:
            self.stop()
        except Exception:
            logger.exception("bluetooth service: error during signal shutdown")
        return False

    def stop(self) -> None:
        """Orderly shutdown; idempotent. Runs on the loop thread when
        triggered by SIGTERM. Bounded: the window close and the shutdown
        Disconnect are capped by their D-Bus timeouts, and a socket command
        caught mid-flight is answered busy within the bridge's timeout."""
        if self._stop_started:
            return
        self._stop_started = True
        if self._tick_source_id is not None:
            from gi.repository import GLib
            GLib.source_remove(self._tick_source_id)
            self._tick_source_id = None
        self._close_window_on_shutdown()
        self._disconnect_on_shutdown()
        if self.control_server is not None:
            self.control_server.stop()
        if self.pump is not None:
            self.pump.stop()
        if self.state_machine is not None:
            self.state_machine.on_pump_stopped()
        if self._glib_loop is not None:
            self._glib_loop.quit()


def main() -> None:
    _setup_logging()
    service = BluetoothService()
    try:
        service.start()
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()


if __name__ == "__main__":
    main()
