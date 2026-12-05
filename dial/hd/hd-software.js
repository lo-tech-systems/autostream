// hd-software.js: the pull-down's Software update, Wi-Fi setup and Restart rows
// and the cards that confirm them. The update check's outcome comes with the
// dial's state; once an update has started, the Updating card is the dial's own
// status card, which the page already shows, and so is the Wi-Fi setup screen
// once the dial's hotspot is up.

import { $, setText } from "./hd-dom.js";
import { ui, hooks } from "./hd-state.js";
import { post, toast } from "./hd-requests.js";
import { SOFTWARE_IDLE } from "./hd-tables.js";

// The status line for each state of the dial's update check (an available
// release names its version); a state not listed says nothing.
const STATUS_TEXT = { checking: "Checking...", up_to_date: "Up to date", failed: "Could not check" };
const NO_CHECK = { state: "idle", installed: "", candidate: "", channel: "" };
const STARTING_TEXT = "Starting the update...";
const RESTARTING_TEXT = "Restarting...";
const WIFI_STARTING_TEXT = "Starting Wi-Fi setup mode";
const WIFI_FAILED_TEXT = "Could not start Wi-Fi setup.";
// How long a Wi-Fi setup the dial accepted may take to show as the dial's own
// screen before the page says it did not happen.
const WIFI_START_WINDOW_MS = 60000;
const WIFI_STATUS_PREFIX = "wifi_setup";

const cancel = { id: "cancel", label: "Cancel", act: "close" };

// The cards, by what the person asked for: the three questions, and the wait
// while the update or Wi-Fi setup start is on its way.
const CARDS = {
    update: {
        title: "Update this dial?", message: "It will restart when the update is done.", closable: true,
        buttons: [cancel, { id: "update", label: "Update", act: "software_update" }]
    },
    restart: {
        title: "Restart this dial?", message: "The screen goes dark while the dial starts again.", closable: true,
        buttons: [cancel, { id: "restart", label: "Restart", act: "software_restart" }]
    },
    wifi_setup: {
        title: "Wi-Fi setup", message: "Switch to Wi-Fi setup mode to change network?", closable: true,
        buttons: [cancel, { id: "wifi_setup", label: "Continue", act: "wifi_setup" }]
    },
    starting: { title: STARTING_TEXT, message: "", closable: false, buttons: [] },
    wifi_starting: { title: WIFI_STARTING_TEXT, message: "", closable: false, buttons: [], busy: true }
};

const checkOf = (dial) => dial.update_check || NO_CHECK;

// The Software update and Restart rows: the version and channel, the
// check's status, and the one button (Check for update, or Update to the
// release found).
export function softwareRows(dial, local) {
    const check = checkOf(dial);
    const installed = check.installed || dial.dial.version || "";
    const available = check.state === "available" && !!check.candidate;
    return {
        version: installed ? "Version " + installed + (check.channel ? ", " + check.channel : "") : "",
        status: available ? check.candidate + " is available" : STATUS_TEXT[check.state] || "",
        button: available ? "Update to " + check.candidate : "Check for update",
        available: available,
        enabled: !local.offline && check.state !== "checking",
        restartEnabled: !local.offline
    };
}

// The card to show for these rows, if any.
export function softwareCard(local) {
    const s = local.software;
    const key = s.sending || s.asked;
    return key ? Object.assign({ key: "software", source: "", severity: "info", progress: null, kind: "notice" }, CARDS[key]) : null;
}

// Whether the dial's own Wi-Fi setup screen has taken over from the wait the page
// shows while the request is on its way.
export function wifiSetupTookOver(dial, software) {
    return software.sending === "wifi_starting" && !!dial && !!dial.status
        && dial.status.id.startsWith(WIFI_STATUS_PREFIX);
}

function closeSheet() {
    ui.sheetOpen = false;
    hooks.render();
}

// What the cards' buttons do (the page's Cancel and close put the question away).
export const SOFTWARE_ACTIONS = {
    software_update: () => {
        ui.software = { asked: null, sending: "starting" };
        hooks.render();
        post("dial_update", {}).then((went) => {
            ui.software = SOFTWARE_IDLE;
            if (went) { closeSheet(); } else { hooks.render(); }
        });
    },
    // The dial answers once the watcher has queued the change; the dial's own
    // screen then takes over from the wait, or the wait runs out.
    wifi_setup: () => {
        ui.software = { asked: null, sending: "wifi_starting" };
        hooks.render();
        post("dial_wifi_setup", {}).then((went) => {
            if (!went) {
                ui.software = SOFTWARE_IDLE;
                hooks.render();
                return;
            }
            closeSheet();
            setTimeout(() => {
                if (ui.software.sending !== "wifi_starting") { return; }
                ui.software = SOFTWARE_IDLE;
                toast(WIFI_FAILED_TEXT);
                hooks.render();
            }, WIFI_START_WINDOW_MS);
        });
    },
    // Cancel on the dial's own Wi-Fi setup screen: the screen says how it goes.
    wifi_setup_cancel: () => post("dial_wifi_setup_cancel", {}),
    software_restart: () => {
        ui.software = { asked: null, sending: false };
        closeSheet();
        post("dial_restart", {}).then((went) => { if (went) { toast(RESTARTING_TEXT); } });
    }
};

const rows = {
    version: $("update-version"), status: $("update-status"), button: $("update-btn"), restart: $("restart-btn"),
    wifi: $("wifi-setup-btn")
};

export function paintSoftware(view) {
    setText(rows.version, view.version);
    setText(rows.status, view.status);
    setText(rows.button, view.button);
    rows.button.disabled = !view.enabled;
    rows.restart.disabled = !view.restartEnabled;
    rows.wifi.disabled = !view.restartEnabled;
}

const ask = (what) => {
    ui.software = { asked: what, sending: false };
    hooks.render();
};

// A check needs no question: it only reads what is published.
rows.button.addEventListener("click", () => {
    const view = ui.vm && ui.vm.sheet.software;
    if (!view || !view.enabled) { return; }
    if (view.available) { ask("update"); } else { post("dial_update_check", {}); }
});
rows.restart.addEventListener("click", () => ask("restart"));
rows.wifi.addEventListener("click", () => ask("wifi_setup"));
