// hd-tables.js: the HD page's configuration, rule tables, text and URLs,
// and two pure formatters. Plain data and functions of their arguments: this
// file imports nothing and touches neither the DOM nor the clock.

// ---- Configuration and tables ---------------------------------------

export const CONFIG = {
    sendGapMs: 100,             // at most one request per control in this time while dragging
    pendingMs: 2000,            // how long a dial setting's optimistic value stands in for the state
    requestTimeoutMs: 8000,     // above the dial's own wait for an appliance's answer
    offlineAfterMs: 10000,      // a stream down this long: offline
    toastMs: 3000,
    activityGapMs: 5000,        // at most one panel activity report in this time
    panelIdleCloseMs: 60000,    // the pull-down and the equaliser close after this long with no touch
    infoMaxAgeMs: 10000,        // the dial details are fetched again after this
    tapMovePx: 6,               // a press that moves less than this is a tap
    wakeGuardMs: 400,           // the shield lets go this long after the waking finger lifts, if no click came
    dragCloseFraction: 3,       // a pull-down moved more than 1/this of its height stays moved
    userScrollHoldMs: 3000,     // after the user scrolls a list, the page leaves it alone this long
    autoScrollSettleMs: 400,    // scroll events this soon after the page's own scroll are not the user's
    pictureSettleMs: 2000,      // a picture that has not loaded by then is shown anyway
    replayResyncS: 2,           // the replay clock jumps to the dial's position only when this far out
    replaySlewS: 10,            // a smaller difference is worked off over this long
    replayMaxSlew: 0.05,        // by running the clock at most this much fast or slow
    replayTickLagMs: 15         // how soon after a whole second the timer is drawn again
};

// What a warning entry's severity is called in the first line of its card.
export const LEVEL_NAMES = { info: "Notice", warning: "Warning", critical: "Critical" };

// The first rule that matches gives an appliance row its label: a function
// of the state's texts for the two states the dial words itself, else plain.
export const STATUS_RULES = [
    [(a) => a.auth !== "authorized", (t) => t.not_authorised, true],
    [(a) => a.update_needed, (t) => t.needs_update, true],
    [(a) => !a.reachable, () => "Not responding", true],
    [(a) => a.replaying, () => "Replaying", false],
    [(a) => a.playing, () => "Playing", false],
    [() => true, () => "Idle", false]
];

// The pull-down's question and wait, when none is on.
export const SOFTWARE_IDLE = { asked: null, sending: false };
// A refusal the dial's own words (the state's texts) and the appliance's (the
// shared texts) do not cover, and a request that got no connection.
export const FALLBACK_REFUSAL = "That did not work.";
export const OFFLINE_REFUSAL = "No connection to the dial.";

// The keypad card's own words; the line under the boxes, the busy text and
// the wait come with the dial's PIN prompt.
export const PIN_TEXT = {
    instruction: (name) => "Enter the PIN shown on the screen of " + name + ".", paired: "Paired"
};
// Whether a keypad key is unusable, by key; a digit is the default.
export const PIN_KEY_OFF = {
    ok: (p) => !p.canSubmit,
    del: (p) => p.busy || p.waiting || !p.digits.length
};
export const PIN_KEY_OFF_DIGIT = (p) => p.busy || p.waiting || p.digits.length >= p.length;

// The dial part before the first state arrives.
export const EMPTY_STATE = {
    started: false, dial: { uuid: "" }, focus: { appliance_id: null, reporting_id: null, paused_ids: [] }, appliances: [],
    artwork: null, transport: null, outputs_request: null, pin_prompt: null, start_failure: null,
    bell: { severity: null, entries: [] }, status: null,
    panel: {
        asleep: false, brightness: 80, brightness_max: 100, sleep_after_s: 300, sleep_choices: [0, 60, 300, 900],
        backlight: "none", kiosk: false
    },
    recovery: { active: false, confirmed: false }, power: { state: "idle", changed_at: 0 },
    eq_bands: [],
    texts: {
        refusals: {}, appliance: { not_authorised: "", needs_update: "" },
        software: {
            check_status: {}, available: "", check_button: "", update_button: "", starting: "",
            update_card: { title: "", message: "", button: "" }, restart_card: { title: "", button: "" },
            wifi_card: { title: "", message: "", button: "" }, wifi_starting: "", wifi_failed: ""
        }
    }
};

export const LOGO_URL = "/static/logo.png";
export const ARTWORK_PREFIX = "/api/v1/artwork/";
export const LOGO_BACKDROP_URL = "/api/v1/logo/backdrop";
export const ACTION_PREFIX = "/api/v1/actions/";
export const INTENT_PREFIX = "/api/v1/intents/";

// Everything that is not an action under the action prefix.
export const ENDPOINTS = {
    settings: "/api/v1/settings", panel_wake: "/api/v1/panel/wake",
    panel_sleep: "/api/v1/panel/sleep", panel_activity: "/api/v1/panel/activity"
};
export const INFO_URL = "/api/v1/info";

// The replay row for each state of an appliance's recording (its controls,
// which can be used, what the timer reads and whether it is dimmed) comes with
// the state. The transport buttons: the intent each sends, the kind of
// request the dial records for it, its spoken label and its icon as path data
// on a 24 unit square. Each is held down from the press until the appliance
// has answered.
const SEEK_START = { intent: "repeat.seek", args: { position: 0 }, kind: "seek" };
export const REPLAY_BUTTONS = {
    play: Object.assign({ label: "Play the recording", icon: "M8 5.5v13l11-6.5z" }, SEEK_START),
    restart: Object.assign({ label: "Back to the start", icon: "M4 6h2.2v12H4zM13 6v12l-6-6zM20 6v12l-6-6z" }, SEEK_START),
    stop: { intent: "repeat.transport", args: { action: "stop" }, kind: "stop", label: "Stop the replay", icon: "M6.5 6.5h11v11h-11z" }
};
export const NO_TIME = "-:--";
export const SVG_NS = "http://www.w3.org/2000/svg";

// The card the Auto-Start pin opens; its message is the shared sentence.
export const AUTO_START_CARD = {
    key: "auto_start", kind: "notice", title: "Auto-Start", source: "", severity: "info", progress: null, closable: true,
    buttons: [{ id: "cancel", label: "Cancel", act: "close" }, { id: "yes", label: "Yes", act: "auto_start_yes" }]
};

// The cards the Shut down button leads to, by stage: the question, the
// wait while the dial goes down, and the news that it did not.
export const POWER_CARDS = {
    confirm: {
        title: "Shut down?", closable: true,
        message: "The dial will switch off. Unplug it and plug it back in to start it again.",
        buttons: [{ id: "cancel", label: "Cancel", act: "close" }, { id: "shutdown", label: "Shut down", act: "shutdown" }]
    },
    going: { title: "Shutting down...", closable: false, buttons: [], message: "Wait for the screen to go dark before taking the power away." },
    failed: {
        title: "The dial did not shut down", closable: false,
        message: "Nothing was switched off. You can try again from the power button.",
        buttons: [{ id: "ok", label: "OK", act: "power_ack" }]
    }
};
// The card to show, first match wins: p is the dial's power block, u the page's
// own facts (asked: the question is open; sent: the request is out and the
// state has not yet taken it over; dismissedAt: the failure the person has seen).
export const POWER_RULES = [
    [(p, u) => p.state === "requested" || u.sent, "going"],
    [(p, u) => p.state === "failed" && u.dismissedAt !== p.changed_at, "failed"],
    [(p, u) => u.asked, "confirm"]
];
// Whether the dial's state has taken over from the request the page sent.
export const POWER_TAKEN_OVER = (p, u) =>
    p.state === "requested" || (p.state === "failed" && p.changed_at !== u.dismissedAt);
export const POWER_IDLE_UI = { asked: false, sent: false, dismissedAt: 0 };

// A pull-down choice's label: 0 seconds is never.
export const sleepLabel = (seconds) => (seconds === 0 ? "Never" : `${seconds / 60} min`);
// With no backlight to drive the screen is dimmed instead, down to DIM_FLOOR.
export const DIM_FLOOR = 0.35;
export const SEVERITY_ORDER = ["info", "warning", "critical"];

export const EQ_GRAPH = {
    fs: 48000, fMin: 20, fMax: 20000, range: 12, points: 200, maxDpr: 2,
    padLeft: 34, padRight: 10, padTop: 10, padBottom: 22, labelGap: 38,
    gridDb: [-12, -6, 0, 6, 12],
    gridHz: [[20, "20"], [100, "100"], [1000, "1k"], [10000, "10k"], [20000, "20k"]]
};


export function formatLength(seconds) {
    const total = Math.max(0, Math.round(seconds || 0));
    const h = Math.floor(total / 3600);
    const m = Math.floor(total / 60) % 60;
    const s = total % 60;
    const pad = (n) => (n < 10 ? "0" : "") + n;
    return (h ? h + ":" + pad(m) : String(m)) + ":" + pad(s);
}

export const signed = (value) => (value > 0 ? "+" : "") + value;
