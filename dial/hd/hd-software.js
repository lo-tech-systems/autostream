// hd-software.js: the pull-down's Software update and Restart rows and the
// cards that confirm them. The update check's outcome comes with the dial's
// state; once an update has started, the Updating card is the dial's own
// status card, which the page already shows.

import { $, setText } from "./hd-dom.js";
import { ui, hooks } from "./hd-state.js";
import { post, toast } from "./hd-requests.js";

// The status line for each state of the dial's update check (an available
// release names its version); a state not listed says nothing.
const STATUS_TEXT = { checking: "Checking...", up_to_date: "Up to date", failed: "Could not check" };
const NO_CHECK = { state: "idle", installed: "", candidate: "", channel: "" };
const STARTING_TEXT = "Starting the update...";
const RESTARTING_TEXT = "Restarting...";

const cancel = { id: "cancel", label: "Cancel", act: "close" };

// The cards, by what the person asked for: the two questions, and the wait
// while the update start is on its way.
const CARDS = {
    update: {
        title: "Update this dial?", message: "It will restart when the update is done.", closable: true,
        buttons: [cancel, { id: "update", label: "Update", act: "software_update" }]
    },
    restart: {
        title: "Restart this dial?", message: "The screen goes dark while the dial starts again.", closable: true,
        buttons: [cancel, { id: "restart", label: "Restart", act: "software_restart" }]
    },
    starting: { title: STARTING_TEXT, message: "", closable: false, buttons: [] }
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
    const key = s.sending ? "starting" : s.asked;
    return key ? Object.assign({ key: "software", source: "", severity: "info", progress: null, kind: "notice" }, CARDS[key]) : null;
}

function closeSheet() {
    ui.sheetOpen = false;
    hooks.render();
}

// What the cards' buttons do (the page's Cancel and close put the question away).
export const SOFTWARE_ACTIONS = {
    software_update: () => {
        ui.software = { asked: null, sending: true };
        hooks.render();
        post("dial_update", {}).then((went) => {
            ui.software = { asked: null, sending: false };
            if (went) { closeSheet(); } else { hooks.render(); }
        });
    },
    software_restart: () => {
        ui.software = { asked: null, sending: false };
        closeSheet();
        post("dial_restart", {}).then((went) => { if (went) { toast(RESTARTING_TEXT); } });
    }
};

const rows = {
    version: $("update-version"), status: $("update-status"), button: $("update-btn"), restart: $("restart-btn")
};

export function paintSoftware(view) {
    setText(rows.version, view.version);
    setText(rows.status, view.status);
    setText(rows.button, view.button);
    rows.button.disabled = !view.enabled;
    rows.restart.disabled = !view.restartEnabled;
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
