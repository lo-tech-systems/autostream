"""Setup page dial card: firmware update progress, outcome and rollback line.

JS-free source-contract checks plus card markup checks, in the style of the
other Setup page tests.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import _source_text

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import webui.browser.setup.cards_dials as cards_dials

_SRC = _source_text.page_source("setup")


def _body(name: str) -> str:
    start = _SRC.index(f"function {name}(")
    nxt = _SRC.find("\n        function ", start + 10)
    nxt2 = _SRC.find("\n        async function ", start + 10)
    ends = [e for e in (nxt, nxt2) if e > 0]
    return _SRC[start:min(ends) if ends else len(_SRC)]


def test_started_update_is_watched_by_polling_status_endpoint():
    assert "dialStartUpdate(card, uuid, storedPin)" in _body("dialUpdateFirmware")
    assert "dialWatchUpdate(card, uuid)" in _body("dialStartUpdate")
    watch = _body("dialWatchUpdate")
    assert "dialPollUntil(" in watch
    assert "/api/dial/update/status/" in watch


def test_update_asks_for_the_dial_pin_when_one_is_set():
    start = _body("dialUpdateFirmware")
    assert "card.dataset.pinSet === 'true' && !storedPin" in start
    assert "_openDialPinModal(card, 'update'" in start
    # A dial whose PIN the card did not know about is asked for it too.
    assert "updResult.error === 'wrong_pin'" in start
    send = _body("dialStartUpdate")
    assert "current_pin: pin" in send
    ok = _body("_handleDialPinModalOk")
    assert "mode === 'update'" in ok
    assert "dialStartUpdate(card, uuid, currentPin)" in ok


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_update_pin_prompt_behaviour():
    """Run the update entry points against stub DOM and fetch: no PIN set
    posts bare; a PIN set and unknown opens the prompt; the prompt posts the
    PIN; a wrong PIN stays in the prompt with its message."""
    def whole(name: str) -> str:
        start = _SRC.rindex("\n", 0, _SRC.index(f"function {name}(")) + 1
        end = _SRC.index("\n        }\n", start) + len("\n        }\n")
        return _SRC[start:end]
    fns = "".join(whole(n) for n in (
        "dialUpdateFirmware", "dialStartUpdate", "_handleDialPinModalOk", "_dialErrorMessage",
    ))
    script = r"""
var posts=[], msgs=[], opened=[], closed=0, watched=0, reply={ok:true};
var _dialUnlockedPins = new Map();
var _dialPinModalCard=null, _dialPinModalMode=null;
function dialUUID(c){return c.uuid;}
function confirm(){return true;}
function dialMsg(c,t,ok){msgs.push([t,ok]);}
function dialWatchUpdate(){watched++;}
async function _dialPost(p,b){posts.push([p,b]); return reply;}
function _dialShowUpdateStartModal(){}
function closeDialUpdateStartModal(){}
var DIAL_UPDATE_START_TIMEOUT_MS=15000;
function _openDialPinModal(c,mode){opened.push(mode); _dialPinModalCard=c; _dialPinModalMode=mode;}
function _closeDialPinModal(){closed++;}
var els={};
function el(id){return els[id]||(els[id]={value:'',style:{},disabled:false,textContent:''});}
var document={getElementById:el};
var DIAL_UPDATE_PIN_MSG='x';
""" + fns + r"""
(async function(){
  var open={uuid:'u1',dataset:{pinSet:'false'}};
  await dialUpdateFirmware(open);
  var locked={uuid:'u2',dataset:{pinSet:'true'}};
  await dialUpdateFirmware(locked);
  el('dialPinModalCurrentInput').value='1234';
  await _handleDialPinModalOk();
  reply={ok:false,error:'wrong_pin'};
  await _handleDialPinModalOk();
  var r={posts:posts,opened:opened,closed:closed,watched:watched,err:el('dialPinModalError').textContent};
  console.log(JSON.stringify(r));
})();
"""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout)
    assert out["posts"][0] == ["/api/dial/update/u1", {}]
    assert out["opened"] == ["update"]
    assert out["posts"][1] == ["/api/dial/update/u2", {"current_pin": "1234"}]
    assert out["closed"] == 1 and out["watched"] == 2
    assert out["err"] == "Incorrect PIN"


def test_update_start_shows_a_modal_with_a_client_timeout():
    assert 'id="dialUpdateStartModal"' in _SRC
    assert "Starting update&hellip;" in _SRC
    assert 'onclick="closeDialUpdateStartModal()">Close<' in _SRC
    assert "var DIAL_UPDATE_START_TIMEOUT_MS = 15000;" in _SRC
    start = _body("dialStartUpdate")
    assert "_dialShowUpdateStartModal('Starting update\\u2026', false)" in start
    assert "'Update started'" in start
    assert "'Could not start update" in start
    assert "AbortController" in start and "signal: ctl.signal" in start
    # The page scripts stay ASCII: the ellipsis is escaped.
    assert "…" not in _body("dialStartUpdate")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_update_start_modal_flow():
    """Starting, started, refused, unanswered and wrong-PIN outcomes."""
    def whole(name: str) -> str:
        start = _SRC.rindex("\n", 0, _SRC.index(f"function {name}(")) + 1
        end = _SRC.index("\n        }\n", start) + len("\n        }\n")
        return _SRC[start:end]
    fns = "".join(whole(n) for n in (
        "_dialShowUpdateStartModal", "closeDialUpdateStartModal", "dialStartUpdate",
        "_dialErrorMessage",
    ))
    script = r"""
var DIAL_UPDATE_START_TIMEOUT_MS=30, reply, hang=false, watched=0, cardMsgs=[];
var els={};
function el(id){return els[id]||(els[id]={style:{},textContent:'',
  classList:{add:function(){els[id].shown=true;},remove:function(){els[id].shown=false;}}});}
var document={getElementById:el};
function dialMsg(c,t,ok){cardMsgs.push(t);}
function dialWatchUpdate(){watched++;}
async function _dialPost(p,b,x){
  if (hang) return new Promise(function(_,rej){x.signal.addEventListener('abort',function(){rej(new Error('aborted'));});});
  return reply;
}
""" + fns + r"""
function snap(){return {msg:el('dialUpdateStartModalMsg').textContent,
  footer:el('dialUpdateStartModalFt').style.display, shown:!!el('dialUpdateStartModal').shown};}
(async function(){
  var out={};
  reply={ok:true};
  var p=dialStartUpdate({}, 'u', '');
  out.during=snap();
  await p; out.ok=snap(); out.watched=watched;
  reply={ok:false,error:'cooldown'};
  await dialStartUpdate({}, 'u', ''); out.refused=snap();
  reply={ok:false};
  await dialStartUpdate({}, 'u', ''); out.refusedBare=snap();
  hang=true;
  try { await dialStartUpdate({}, 'u', ''); } catch(e) { out.threw=true; }
  out.timeout=snap();
  hang=false; reply={ok:false,error:'wrong_pin'};
  await dialStartUpdate({}, 'u', ''); out.wrongPin=snap();
  console.log(JSON.stringify(out));
})();
"""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout)
    assert out["during"] == {"msg": "Starting update…", "footer": "none", "shown": True}
    assert out["ok"] == {"msg": "Update started", "footer": "", "shown": True}
    assert out["watched"] == 1
    assert out["refused"]["msg"] == ("Could not start update: An update was started moments ago; "
                                     "try again in a few minutes")
    assert out["refused"]["footer"] == ""
    assert out["refusedBare"]["msg"] == "Could not start update"
    assert out["threw"] is True
    assert out["timeout"]["msg"] == "Could not start update: the dial did not answer in time"
    assert out["timeout"]["footer"] == ""
    assert out["wrongPin"]["shown"] is False


def test_poll_budget_covers_a_long_update():
    m = re.search(r"DIAL_UPDATE_BUDGET_MS = (\d+) \* (\d+) \* (\d+)", _SRC)
    assert m
    assert int(m[1]) * int(m[2]) * int(m[3]) >= 45 * 60 * 1000


def test_offline_answer_keeps_polling_as_restarting():
    watch = _body("dialWatchUpdate")
    assert "Restarting..." in watch
    assert "return false" in watch


def test_failure_wordings_present():
    text = _body("dialUpdateFailureText")
    assert "'Update to '" in text
    assert "' failed'" in text
    assert "'restored ' + prev" in text
    assert "' kept'" in text
    assert "rolled_back" in text


def test_success_and_retry_and_unknown_wordings_present():
    render = _body("dialRenderUpdateStatus")
    assert "'Updated to '" in render
    assert "Retrying update (attempt " in render
    assert "max_attempts" in render
    assert "percent" in render and "message" in render
    assert "Update status unknown" in _body("dialWatchUpdate")


def test_failure_is_rendered_as_an_error():
    render = _body("dialRenderUpdateStatus")
    assert "dialMsg(card, dialUpdateFailureText(b), false)" in render


def test_panel_open_failure_line_is_age_limited():
    fn = _body("dialShowRecentUpdateFailure")
    assert "state !== 'failed'" in fn
    assert "last_run_at" in fn
    assert "DIAL_UPDATE_STALE_MS" in fn
    assert "7 * 24 * 60 * 60 * 1000" in _SRC
    assert "dialShowRecentUpdateFailure(card); });" in _SRC


def test_card_has_progress_bar_markup_and_style():
    html = cards_dials._dial_card_html(uuid="u1", authorized=True, online=True)
    assert "dial-update-bar" in html
    assert "dial-update-bar-fill" in html
    assert ".dial-update-bar-fill" in _SRC


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_failure_and_progress_text_behaviour():
    start = _SRC.index("function dialUpdateFailureText(")
    end = _SRC.index("function dialWatchUpdate(")
    js = _SRC[start:end].replace("{{", "{").replace("}}", "}").replace("\\u2013", "\u2013")
    script = (
        "var out=[];function dialMsg(c,t,ok){out.push([t,ok]);}"
        "function dialUpdateBar(){}\n" + js + "\n"
        "dialRenderUpdateStatus(null,{state:'failed',tag:'0.7.0',previous_tag:'0.6.0',rolled_back:true});"
        "dialRenderUpdateStatus(null,{state:'failed',tag:'0.7.0',previous_tag:'0.6.0',rolled_back:false});"
        "dialRenderUpdateStatus(null,{state:'complete',tag:'0.7.0'});"
        "dialRenderUpdateStatus(null,{state:'running',percent:40,message:'Installing',attempt:2,max_attempts:4});"
        "dialRenderUpdateStatus(null,{state:'running',phase:'reboot'});"
        "console.log(JSON.stringify(out));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout)
    assert out[0] == ["Update to 0.7.0 failed – restored 0.6.0", False]
    assert out[1] == ["Update to 0.7.0 failed – 0.6.0 kept", False]
    assert out[2] == ["Updated to 0.7.0", True]
    assert out[3] == ["Retrying update (attempt 2 of 4) - Updating... 40% - Installing", True]
    assert out[4] == ["Restarting...", True]
