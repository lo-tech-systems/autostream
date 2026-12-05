// hd-software.js: the pull-down's Software update, Wi-Fi setup and Restart rows
// and the cards that confirm them. The update check's outcome comes with the
// dial's state; once an update has started, the Updating card is the dial's own
// status card, which the page already shows, and so is the Wi-Fi setup screen
// once the dial's hotspot is up.

import { $, setText } from "./hd-dom.js";
import { ui, hooks, texts } from "./hd-state.js";
import { post, toast } from "./hd-requests.js";
import { SOFTWARE_IDLE } from "./hd-tables.js";

const NO_CHECK = { state: "idle", installed: "", candidate: "", channel: "" };
const RESTARTING_TEXT = "Restarting...";
const RESTART_MESSAGE = "The screen goes dark while the dial starts again.";
// How long a Wi-Fi setup the dial accepted may take to show as the dial's own
// screen before the page says it did not happen.
const WIFI_START_WINDOW_MS = 60000;

const cancel = { id: "cancel", label: "Cancel", act: "close" };

// The cards, by what the person asked for: the three questions, and the wait
// while the update or Wi-Fi setup start is on its way. Their words are the
// dial's own, from the state's texts.
const cards = (t) => ({
    update: {
        title: t.update_card.title, message: t.update_card.message, closable: true,
        buttons: [cancel, { id: "update", label: t.update_card.button, act: "software_update" }]
    },
    restart: {
        title: t.restart_card.title, message: RESTART_MESSAGE, closable: true,
        buttons: [cancel, { id: "restart", label: t.restart_card.button, act: "software_restart" }]
    },
    wifi_setup: {
        title: t.wifi_card.title, message: t.wifi_card.message, closable: true,
        buttons: [cancel, { id: "wifi_setup", label: t.wifi_card.button, act: "wifi_setup" }]
    },
    starting: { title: t.starting, message: "", closable: false, buttons: [] },
    wifi_starting: { title: t.wifi_starting, message: "", closable: false, buttons: [], busy: true }
});

const checkOf = (dial) => dial.update_check || NO_CHECK;

// The Software update and Restart rows: the version and channel, the
// check's status, and the one button (Check for update, or Update to the
// release found).
export function softwareRows(dial, local) {
    const check = checkOf(dial);
    const t = dial.texts.software;
    const installed = check.installed || dial.dial.version || "";
    const available = check.state === "available" && !!check.candidate;
    return {
        version: installed ? "Version " + installed + (check.channel ? ", " + check.channel : "") : "",
        status: available ? t.available.replace("{version}", check.candidate) : t.check_status[check.state] || "",
        button: available ? t.update_button.replace("{version}", check.candidate) : t.check_button,
        available: available,
        enabled: !local.offline && check.state !== "checking",
        restartEnabled: !local.offline
    };
}

// The card to show for these rows, if any.
export function softwareCard(local) {
    const s = local.software;
    const key = s.sending || s.asked;
    return key ? Object.assign({ key: "software", source: "", severity: "info", progress: null, kind: "notice" }, cards(texts().software)[key]) : null;
}

// Whether the dial's own Wi-Fi setup screen has taken over from the wait the page
// shows while the request is on its way.
export function wifiSetupTookOver(dial, software) {
    return software.sending === "wifi_starting" && !!dial && !!dial.status
        && dial.status.wifi_setup;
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
                toast(texts().software.wifi_failed);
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
