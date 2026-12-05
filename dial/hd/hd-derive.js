// hd-derive.js: the HD page's view model: everything the DOM shows, from the
// state's two parts (the dial's own, and the focused appliance's as it reported
// them) and the page's own facts. It paints nothing; its one outside read is
// the held optimistic values.

import {
    CONFIG, STATUS_RULES, PIN_TEXT, ARTWORK_PREFIX, REPLAY_ROWS, NO_TIME, POWER_CARDS,
    POWER_RULES, AUTO_START_CARD, DIM_FLOOR, EQ_FILTERS, EQ_GRAPH, formatLength
} from "./hd-tables.js";
import { responseFilters, eqLabel } from "./hd-eq.js";
import { bellBadge, bellCard } from "./hd-bell.js";
import { softwareRows, softwareCard } from "./hd-software.js";
import { pending, clockRate, clockPosition, reportedPosition } from "./hd-state.js";
import { speakerRows, masterVolume, nowPlaying, playing, activeInput } from "/static/shared/state_view.js";
import { CHIP, INPUT_TYPE_LABELS, START_FAILURE, AUTO_START_PILL, AUTO_START_CONFIRM } from "/static/shared/texts.js";

const held = (key, live) => pending.value(key, live);

function applianceStatus(a) {
    const rule = STATUS_RULES.find((r) => r[0](a));
    return { label: rule[1], bad: rule[2] };
}

const replayBadge = (a) => (
    a.repeat && a.repeat.state === "hold" ? "Replay " + formatLength(a.repeat.duration_s || a.repeat.recording_s) : "");

function nowPlayingText(dial, p, focus) {
    if (!dial.started) { return { title: "Starting...", sub: "" }; }
    if (!p || !playing(p)) { return { title: "Nothing playing", sub: focus ? focus.name : "" }; }
    const np = nowPlaying(p, {});
    const n = activeInput(p);
    const t = ((p.track && p.track.entries) || {})[String(n === null ? 1 : n)] || {};
    const e = ((p.inputs && p.inputs.entries) || []).find((x) => x.index === n);
    if (!t.enabled) { return { title: n === null ? "Playing" : INPUT_TYPE_LABELS[e && e.input_type] || "Line", sub: "" }; }
    return { title: np.title, sub: t.state === "identified" ? [t.artist, t.album].filter(Boolean).join(" \u00b7 ") : np.subtitle };
}

// The speaker rows as the browser draws them. A PIN being entered for a
// speaker elsewhere leaves its switch alone here.
function deriveSpeakers(dial, p, usable) {
    const own = "dial:" + dial.dial.uuid;
    return (p ? speakerRows(p, { includeOffline: true }) : []).map((row) => {
        const on = held("out:" + row.id + ":selected", row.on);
        const inUse = row.chip === "in-use";
        const elsewhere = !!row.pinClaim && row.pinClaim !== own;
        const connecting = row.connecting && on;
        // Switched off while the speaker still ends its session: the connecting tone
        const stopping = row.stopping && !on;
        const paused = row.paused && on;
        const muted = row.muted && on;
        const tone = inUse ? "in-use" : paused ? "paused" : muted ? "muted" : connecting || stopping ? "connecting"
            : row.offline ? "offline" : on ? "on" : "off";
        return {
            id: row.id, on: on, inUse: inUse, paused: paused, muted: muted, autoStart: row.autoStart, pill: AUTO_START_PILL,
            name: row.name + (connecting ? CHIP.connecting : stopping ? CHIP.stopping : row.offline ? CHIP.offline : ""),
            chip: { text: inUse ? CHIP.inUse(row.inUseBy) : paused ? CHIP.paused : muted ? CHIP.muted : on ? CHIP.on : CHIP.off, tone: tone },
            level: held("out:" + row.id + ":volume", row.volume),
            enabled: usable && !row.disabled && !elsewhere
        };
    });
}

// The paused speakers' ids when every speaker playing here is paused (one a
// Pause could only mute counts as paused), else none. While a resume sent
// from the mute button is waiting for the appliance, none.
function pausedIds(speakers, usable) {
    const live = speakers.filter((s) => s.on && !s.inUse);
    const ids = live.filter((s) => s.paused).map((s) => s.id);
    const all = usable && ids.length > 0 && live.every((s) => s.paused || s.muted) && !held("resume", false);
    return all ? ids : [];
}

function speakerNote(focus, focused, rows) {
    if (!focus || rows.length) { return ""; }
    return focused && focused.reachable ? "No speakers on this appliance." : "Loading speakers...";
}

// What the timer reads for each kind of time in REPLAY_ROWS: [elapsed,
// total] in seconds, null for a time there is none of.
const REPLAY_TIMES = {
    none: () => [null, null],
    length: (r) => [0, r.duration_s || r.recording_s],
    position: (r, position) => [position, r.duration_s]
};

const timeText = (seconds) => (seconds === null ? NO_TIME : formatLength(seconds));

// The core's clock as this page estimates it: the reading the state came
// with plus the time on this page's clock since the state arrived.
const dialNow = (local) => local.time + (local.now - local.stateAt) / 1000;

// The appliance's record and its replay row, or null when the focus has
// no replay row to show.
export function replayOf(focus) {
    const r = focus ? focus.repeat : null;
    const row = r && r.available ? REPLAY_ROWS[r.state] : null;
    return row ? { r: r, row: row } : null;
}

// The replay row's controls for the focused appliance, from its record. The
// position counts whole seconds gone (cut, not rounded) until the end. A
// pressed Stop holds the timer and greys the controls until the press is let
// go; the timer then goes by the state again.
function deriveReplay(focus, usable, local) {
    const replay = replayOf(focus);
    if (!replay) { return { items: [], ticking: false, nextMs: 0 }; }
    const r = replay.r;
    const row = replay.row;
    const pressed = !!local.press;
    const stopping = pressed && local.press.target === "stop";
    const clock = local.replayClock && local.replayClock.id === focus.id ? local.replayClock : null;
    const length = r.duration_s > 0 ? r.duration_s : Infinity;
    const at = stopping ? local.press.base : clock ? clockPosition(clock, local.now) : reportedPosition(r, dialNow(local));
    const ended = at >= length;
    const position = ended ? length : Math.floor(at);
    const ticking = !!clock && clock.running && !ended && !stopping;
    const can = (id) => usable && !stopping && row.usable.indexOf(id) >= 0;
    const items = row.controls.map((id) => {
        if (id === "arm") { return { id: id, on: held("arm", r.armed), enabled: can(id) }; }
        if (id === "counter") {
            const times = REPLAY_TIMES[row.time](r, position);
            return { id: id, text: timeText(times[0]) + " / " + timeText(times[1]), frozen: row.dim || stopping };
        }
        return { id: id, enabled: can(id), pushed: pressed && local.press.target === id };
    });
    return {
        items: items, ticking: ticking,
        // How long until the position reaches its next whole second.
        nextMs: ticking
            ? (Math.floor(at) + 1 - at) / clockRate(clock, local.now) * 1000 + CONFIG.replayTickLagMs : 0
    };
}

// The six bands of the focused appliance's equaliser, when it reports six.
function deriveEq(p, focus, usable, local) {
    const gains = p && p.eq && Array.isArray(p.eq.output_bands) && p.eq.output_bands.length === 6 ? p.eq.output_bands : [];
    const bands = Object.keys(EQ_FILTERS).slice(0, gains.length).map((id, i) => {
        const hz = EQ_FILTERS[id].hz;
        return { id: id, hz: hz, label: eqLabel(hz), min: -EQ_GRAPH.range, max: EQ_GRAPH.range, gain: held("eq:" + id, gains[i]) };
    });
    const available = !!focus && bands.length > 0;
    return {
        available: available,
        open: available && local.eqOpen && focus.id === local.eqFor,
        name: focus ? focus.name : "",
        note: "",
        bands: bands,
        filters: responseFilters(bands),
        enabled: usable
    };
}

// The status card (an update running or finished), which the dial puts up
// itself and, when it has a button, ends by asking the core.
function statusCard(s) {
    return {
        key: s.id, source: "", title: s.title, message: s.message, detail: s.detail || "", severity: s.severity,
        progress: typeof s.progress === "number" ? s.progress : null, busy: !!s.busy,
        buttons: s.buttons.map((b, i) => ({ id: i + ":" + b.action, label: b.label, act: b.action })),
        closable: false, kind: "notice"
    };
}

// The keypad card while the dial's PIN prompt is up for the focused
// appliance and the person has not turned it away. The window and any wait
// count down on this page's clock; a wait's line says nothing once over.
function derivePinCard(dial, p, focus, local) {
    const prompt = dial.pin_prompt;
    if (!prompt || !focus || prompt.appliance_id !== focus.id) { return null; }
    const timed = typeof prompt.until === "number";
    if (timed && dialNow(local) >= prompt.until) { return null; }
    if (local.pin.dismissedAt === prompt.token) { return null; }
    const unit = p && p.outputs ? (p.outputs.units || []).find((u) => u.id === prompt.output_id) : null;
    const name = unit ? unit.name : "this speaker";
    const digits = local.pin.forKey === prompt.key ? local.pin.digits : "";
    const waitLeft = Math.max(0, Math.ceil(prompt.wait_until - dialNow(local)));
    return {
        kind: "pin", key: "pin", source: "", severity: "info", progress: null, closable: false, timed: timed,
        title: "Enter PIN for " + name,
        message: prompt.busy ? prompt.busy_text : PIN_TEXT.instruction(name),
        buttons: [{ id: "cancel", label: "Cancel", act: "pin_cancel" }],
        pin: {
            key: prompt.key, digits: digits, length: prompt.length, busy: prompt.busy, waiting: waitLeft > 0,
            error: waitLeft > 0 ? prompt.wait_text.replace("{seconds}", waitLeft) : prompt.line, errorIsWait: waitLeft > 0,
            canSubmit: !prompt.busy && waitLeft === 0 && digits.length === prompt.length,
            requestedAt: prompt.token, outputId: prompt.output_id
        }
    };
}

// The "could not start" card for the focused appliance, until it is answered.
function deriveStartFailure(dial, focus, local) {
    const f = dial.start_failure;
    if (!f || !focus || f.appliance_id !== focus.id || local.startFailureAnswered === f.key) { return null; }
    return {
        kind: "notice", key: "start_failure", source: "", severity: "warning", progress: null, closable: false,
        timed: false, title: "Could not start " + f.name, message: START_FAILURE[f.reason] || START_FAILURE.other,
        buttons: [{ id: "ok", label: "OK", act: "start_failure_ok" }], failureKey: f.key
    };
}

// The shut-down card to show, if any: its key in POWER_CARDS.
function derivePower(dial, local) {
    const rule = POWER_RULES.find((r) => r[0](dial.power, local.power));
    return rule ? rule[1] : null;
}

// The one modal card to show, if any: the shut-down card first (the person
// has just asked for it), then the software update or restart question and
// the Auto-Start question (asked for too),
// then the PIN recovery confirmation, a speaker's PIN, a speaker that could
// not start, the not-allowed notice, then the status the dial is in, then the
// card of a bell the person has opened.
function deriveModal(dial, p, focus, local) {
    const power = derivePower(dial, local);
    if (power) {
        return Object.assign({ key: "power", source: "", severity: "warning", progress: null, kind: "notice" }, POWER_CARDS[power]);
    }
    const software = softwareCard(local);
    if (software) { return software; }
    if (local.autoStartAsked) { return Object.assign({ message: AUTO_START_CONFIRM }, AUTO_START_CARD); }
    if (dial.recovery.active && !dial.recovery.confirmed) {
        return {
            key: "presence", source: "", title: "Confirm you are at the dial", severity: "warning", progress: null,
            message: "The PIN is being recovered from the web UI. Confirm only if that is you.", closable: false,
            kind: "notice", buttons: [{ id: "presence", label: "Confirm", act: "presence" }]
        };
    }
    const pinCard = derivePinCard(dial, p, focus, local);
    if (pinCard) { return pinCard; }
    const failureCard = deriveStartFailure(dial, focus, local);
    if (failureCard) { return failureCard; }
    const refused = dial.appliances.find((a) => a.id === local.notice && a.auth !== "authorized");
    if (refused) {
        return {
            key: "notice", source: "", title: "Not allowed", severity: "info", progress: null,
            message: "Allow this dial in " + refused.name + "'s web UI (Setup, Dials)", detail: refused.webui,
            closable: true,
            kind: "notice", buttons: [{ id: "ok", label: "OK", act: "close" }]
        };
    }
    // No warning opens by itself: only the status the dial says it is in, and
    // a bell the person has tapped.
    return dial.status ? statusCard(dial.status) : bellCard(dial, local.bell);
}

// The dial's own screen is a loopback page, a laptop is not.
export function isLoopbackHost(host) {
    return host === "127.0.0.1" || host === "localhost" || host === "[::1]";
}

export function derive(dial, focused, local) {
    const focusId = dial.focus.appliance_id;
    const focus = dial.appliances.find((a) => a.id === focusId) || null;
    const p = focused ? focused.parts : null;
    const shownFocus = held("focus", focusId);
    const usable = !local.offline && !!focused && focused.reachable && focused.access === "playback";

    const appliances = dial.appliances.map((a) => {
        const status = applianceStatus(a);
        return {
            id: a.id, name: a.name, label: status.label, bad: status.bad,
            lit: !status.bad && (a.playing || a.replaying), badge: replayBadge(a),
            current: a.id === shownFocus, warn: bellBadge(a.warnings, a.id)
        };
    });

    const speakers = deriveSpeakers(dial, p, usable);
    const resumeIds = pausedIds(speakers, usable);
    // Master volume and mute act on the dial's volume target: usable only while it is focused.
    const mine = !!focused && focused.id === dial.focus.reporting_id;
    const level = mine ? masterVolume(p) : null;
    const known = typeof level === "number";
    const art = dial.artwork && typeof dial.artwork.url === "string" && dial.artwork.url.indexOf(ARTWORK_PREFIX) === 0
        ? dial.artwork.url : "";
    const backdrop = art && typeof dial.artwork.backdrop_url === "string"
        && dial.artwork.backdrop_url.indexOf(ARTWORK_PREFIX) === 0 ? dial.artwork.backdrop_url : "";
    const text = nowPlayingText(dial, p, focus);

    const panel = dial.panel;
    const settings = {
        brightness: held("brightness", panel.brightness),
        sleepAfter: held("sleep_after_s", panel.sleep_after_s),
        sleepChoices: panel.sleep_choices,
        // Any real backlight kind (sysfs or ddc) does the dimming itself.
        dim: panel.backlight === "none"
            ? DIM_FLOOR + (1 - DIM_FLOOR) * held("brightness", panel.brightness) / panel.brightness_max : null
    };

    const replay = deriveReplay(focus, usable, local);
    const eq = deriveEq(p, focus, usable, local);
    const modal = deriveModal(dial, p, focus, local);

    return {
        offline: local.offline,
        asleep: !!panel.asleep,
        appliances: appliances,
        focusId: shownFocus,
        dialBell: bellBadge(dial.bell.entries),
        appliancesNote: dial.started && !appliances.length ? "No appliances found." : "",
        speakersLabel: focus ? "Speakers on " + focus.name : "Speakers",
        speakers: speakers,
        speakersNote: speakerNote(focus, focused, speakers),
        autoStart: { shown: usable && !!p && playing(p), set: !!(p && p.outputs && p.outputs.default_matches) },
        title: text.title, sub: text.sub, art: art, backdrop: backdrop,
        eqVisible: eq.available,
        volume: {
            enabled: usable && known,
            level: known ? held("master", level) : null,
            muted: mine && !!held("mute", !!(p && p.outputs && p.outputs.muted_all)),
            // Everything is paused: the mute button is a pause sign that resumes these
            resumeIds: resumeIds
        },
        replay: replay,
        eq: eq,
        settings: settings,
        hidePointer: !!panel.kiosk && isLoopbackHost(local.host),
        sheet: {
            open: local.sheetOpen, info: deriveInfo(local.info), canPower: !local.offline && !derivePower(dial, local),
            software: softwareRows(dial, local)
        },
        modal: modal,
        // Something on the page changes with the clock.
        live: replay.ticking || !!(modal && modal.timed)
    };
}

function deriveInfo(info) {
    const rows = info ? info.rows.map((row, i) => ({ id: i + ":" + row[0], label: row[0], value: row[1] })) : [];
    return { rows: rows, note: !info ? "Loading..." : info.failed && !rows.length ? "Details are not available." : "" };
}
