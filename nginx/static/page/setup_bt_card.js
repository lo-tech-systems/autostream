var pageData = (function () {
  try { return JSON.parse(document.getElementById('page-data').textContent); }
  catch (e) { return {}; }
})();
        var btServicesEnabled = pageData.bt_services_enabled;
        var btOnboardEnabled = pageData.bt_onboard_enabled;
        if (typeof btPaired === 'undefined') var btPaired = pageData.bt_paired;
        if (typeof _btLinkState === 'undefined') var _btLinkState = pageData.bt_link_state;
        window._btLastStatus = pageData.bt_status;
        window._btUiText = pageData.bt_ui_text;

        // Cross-input exclusivity over the wired inputs' device selects (input
        // 3 has none): a device chosen on one is not offered on another.
        function refreshExclusivityOptions() {
          var selects = Array.prototype.slice.call(
            document.querySelectorAll('select[data-input-index]'));
          selects.forEach(function(self) {
            var taken = selects
              .filter(function(other) { return other !== self && other.value; })
              .map(function(other) { return other.value; });
            Array.prototype.forEach.call(self.options, function(opt) {
              var conflict = opt.value !== self.value && taken.indexOf(opt.value) !== -1;
              opt.disabled = conflict;
              opt.hidden = conflict;
            });
          });
        }

        function syncInputExclusivity(changedIndex, value) {
          refreshExclusivityOptions();
        }

        // Input 3's Enable switch is the Bluetooth services switch. A tap
        // leaves the switch where it was and opens the services modal, which
        // goes confirm -> busy -> (page reload | error). Starting the
        // services takes many seconds, so the busy view stays up, without
        // buttons, until they have changed. Either change restarts the
        // inputs and plans the repeat buffer again, so the confirm view says
        // what of the replay will be lost, read from the repeat part when the
        // tap happens.
        var _btServicesText = {
          enable: {
            title: 'Enable Bluetooth',
            confirm: 'Start the Bluetooth services so a Bluetooth device can play through Input 3?',
            ok: 'Enable',
            busy: 'Starting the Bluetooth services. This can take up to 30 seconds\u2026',
            failed: 'The Bluetooth services could not be started.'
          },
          disable: {
            title: 'Disable Bluetooth',
            confirm: 'Stop the Bluetooth services? Any Bluetooth stream stops immediately.',
            ok: 'Disable',
            busy: 'Stopping the Bluetooth services\u2026',
            failed: 'The Bluetooth services could not be stopped.'
          }
        };
        var _btServicesAction = 'enable';
        var _btServicesReplayText = '';

        // What the change costs the replay, from the repeat part's block:
        // nothing held, audio held in the replay buffer (with its length), or
        // a replay playing. Without a block the state is unknown, so the
        // text covers both.
        function _btReplayLossText(block) {
          if (!block) return 'Any replay will stop, and the replay buffer will be cleared.';
          var held = block.recording || {};
          var seconds = Number(held.seconds) || 0;
          var minutes = Math.round(seconds / 60);
          var length = seconds < 60 ? 'Less than a minute'
            : 'About ' + minutes + (minutes === 1 ? ' minute' : ' minutes');
          if (block.replay && block.replay.active)
            return 'A replay is playing. It will stop, and the replay buffer will be cleared.';
          if (seconds > 0) return length + ' held in the replay buffer will be lost.';
          return '';
        }

        async function _btServicesAsk() {
          var block = null;
          try {
            var r = await fetch('/api/v1/state?parts=repeat', { cache: 'no-store' });
            var d = await r.json();
            block = (d && d.parts && d.parts.repeat && d.parts.repeat.block) || null;
          } catch (e) {
            block = null;
          }
          _btServicesReplayText = (block && block.enabled === false) ? '' : _btReplayLossText(block);
          _btServicesView('confirm');
        }

        function _btServicesView(view, error) {
          var text = _btServicesText[_btServicesAction];
          var byId = function(id) { return document.getElementById(id); };
          byId('btServicesModalTitle').textContent = text.title;
          byId('btServicesModalMsg').textContent = view === 'busy' ? text.busy : text.confirm;
          var replayEl = byId('btServicesModalReplay');
          replayEl.textContent = _btServicesReplayText;
          replayEl.style.display = (view === 'confirm' && _btServicesReplayText) ? '' : 'none';
          var note = pageData.bt_memory_note || '';
          var noteEl = byId('btServicesModalNote');
          noteEl.textContent = note;
          noteEl.style.display = (view === 'confirm' && _btServicesAction === 'enable' && note) ? '' : 'none';
          var errEl = byId('btServicesModalError');
          errEl.textContent = error || '';
          errEl.style.display = view === 'error' ? '' : 'none';
          byId('btServicesModalFt').style.display = view === 'busy' ? 'none' : '';
          byId('btServicesOk').style.display = view === 'confirm' ? '' : 'none';
          byId('btServicesOk').textContent = text.ok;
          byId('btServicesCancel').textContent = view === 'error' ? 'Close' : 'Cancel';
          byId('btServicesModal').classList.toggle('show', view !== 'closed');
        }

        function btServicesToggle(el) {
          _btServicesAction = el.checked ? 'enable' : 'disable';
          el.checked = !el.checked;
          _btServicesAsk();
        }

        function _btServicesRun() {
          var text = _btServicesText[_btServicesAction];
          _btServicesView('busy');
          settingsTransact('/api/bluetooth/services', {action: _btServicesAction}, {
            onSuccess: function() { window.location.reload(); },
            onError: function(d) { _btServicesView('error', (d && d.message) || text.failed); }
          });
        }

        document.addEventListener('DOMContentLoaded', function() {
          var ok = document.getElementById('btServicesOk');
          var cancel = document.getElementById('btServicesCancel');
          if (ok) ok.addEventListener('click', _btServicesRun);
          if (cancel) cancel.addEventListener('click', function() { _btServicesView('closed'); });
        });

        function btOnboardToggleChanged(checked) {
          if (!window.confirm('Changing this restarts the appliance. Continue?')) {
            var t = document.getElementById('btOnboardToggle');
            if (t) t.checked = !checked;
            return;
          }
          settingsTransact('/api/bluetooth/onboard', {enabled: checked}, {
            onSuccess: function(d) {
              if (d && d.reboot_required) { window.location.href = '/rebooting'; }
            },
            onError: function() {
              var t = document.getElementById('btOnboardToggle');
              if (t) t.checked = !checked;
            }
          });
        }

        // "Always discoverable": straight to the daemon; the switch goes back
        // if the daemon refuses. While the change is in flight the status
        // poll leaves the switch alone.
        var _btDiscoverablePending = false;
        function btAlwaysDiscoverableChanged(checked) {
          _btDiscoverablePending = true;
          settingsTransact('/api/bluetooth/discoverable', {enabled: checked}, {
            onSuccess: function() { _btDiscoverablePending = false; },
            onError: function() {
              _btDiscoverablePending = false;
              var t = document.getElementById('btAlwaysDiscoverableToggle');
              if (t) t.checked = !checked;
            }
          });
        }

        // Bluetooth Audio Buffer: a stepper on a 50 ms grid. Each change
        // reopens the Bluetooth audio with a moment of silence, so it is sent
        // only once the value has stood for BT_BUFFER_SETTLE_MS, however many
        // presses led to it. A value off the grid (set before the stepper)
        // steps to the grid line in the button's direction.
        var BT_BUFFER_SETTLE_MS = 3000;
        var _btBufferTimer = null;
        function _btBufferLimits() {
          var s = document.getElementById('btBufferStepper');
          return {
            min: s ? Number(s.dataset.min) : 100,
            max: s ? Number(s.dataset.max) : 500,
            def: s ? Number(s.dataset.default) : 300,
          };
        }
        function _btBufferShow(ms) {
          var lim = _btBufferLimits();
          var val = document.getElementById('btBufferVal');
          if (val) {
            val.dataset.ms = String(ms);
            val.textContent = String(ms);
          }
          var s = document.getElementById('btBufferStepper');
          if (!s) return;
          s.querySelectorAll('button[data-step]').forEach(function(b) {
            b.disabled = Number(b.dataset.step) < 0 ? ms <= lim.min : ms >= lim.max;
          });
        }
        function _btBufferSet(ms) {
          _btBufferShow(ms);
          if (_btBufferTimer) clearTimeout(_btBufferTimer);
          _btBufferTimer = setTimeout(function() {
            _btBufferTimer = null;
            settingsTransact('/api/bluetooth/buffer', {buffer_ms: ms});
          }, BT_BUFFER_SETTLE_MS);
        }
        function btBufferStep(step) {
          var lim = _btBufferLimits();
          var val = document.getElementById('btBufferVal');
          var current = val ? Number(val.dataset.ms) : lim.def;
          var size = Math.abs(step);
          var next = step > 0 ? Math.floor(current / size) * size + size
                              : Math.ceil(current / size) * size - size;
          _btBufferSet(Math.max(lim.min, Math.min(lim.max, next)));
        }
        function btBufferReset() {
          _btBufferSet(_btBufferLimits().def);
        }

        // -- SD card health monitoring row (shares this card) --------------
        var sdHealthState = pageData.sd_health;

        function showSdHealthModal() {
          var msg = document.getElementById('sdHealthModalMsg');
          if (msg) {
            msg.textContent = (sdHealthState && sdHealthState.check === 'hung')
              ? 'This function has previously resulted in a system hang and the card may not be supported. Do you wish to continue?'
              : "Querying the card's health uses a manufacturer command that may cause unsupported cards to become unresponsive. If the card stops responding, the system will restart automatically. Continue?";
          }
          var m = document.getElementById('sdHealthModal');
          if (m) m.classList.add('show');
        }

        function hideSdHealthModal() {
          var m = document.getElementById('sdHealthModal');
          if (m) m.classList.remove('show');
        }

        function confirmSdHealthEnable() {
          hideSdHealthModal();
          var sel = document.getElementById('sdHealthMethod');
          var method = sel ? sel.value : 'auto';
          var btn = document.getElementById('sdHealthActionBtn');
          var prevLabel = btn ? btn.textContent : '';
          if (btn) { btn.disabled = true; btn.textContent = 'Checking card\u2026'; }
          settingsTransact('/api/sdcard-health/enable', {method: method}, {
            onSuccess: function() { window.location.reload(); },
            onError: function(d) {
              if (btn) { btn.disabled = false; btn.textContent = prevLabel; }
              var msg = (d && d.reason) ? d.reason
                : (d && d.error === 'hung') ? 'A query of this card did not complete and locked the system up; the card may not be supported.'
                : (d && d.error === 'tool_missing') ? 'The SD card health tool is not installed.'
                : 'The card health check failed.';
              showInfoModal('SD Card Health', msg);
            }
          });
        }

        function sdHealthDisable() {
          if (!window.confirm('Stop monitoring this card\'s health?')) return;
          var btn = document.getElementById('sdHealthActionBtn');
          var prevLabel = btn ? btn.textContent : '';
          if (btn) { btn.disabled = true; btn.textContent = 'Disabling\u2026'; }
          settingsTransact('/api/sdcard-health/disable', {}, {
            onSuccess: function() { window.location.reload(); },
            onError: function() { if (btn) { btn.disabled = false; btn.textContent = prevLabel; } }
          });
        }

        function _btApplyStatus(body) {
          if (!body) return;
          btServicesEnabled = !!body.services_enabled;
          btOnboardEnabled = !!body.onboard_enabled;
          var daemon = body.daemon || null;
          window._btLastStatus = daemon;
          var ui = body.ui || null;
          window._btUiText = (ui && ui.bt_input_text) || 'Not Connected';
          btPaired = !!(daemon && daemon.paired);
          _btLinkState = (daemon && daemon.link) || 'disconnected';
          var adapterPresent = !!(daemon && daemon.adapter_present);

          var adapterRow = document.getElementById('btAdapterRow');
          if (adapterRow) {
            var kind = daemon && daemon.adapter_kind;
            var noAdapter = body.onboard_refused
              ? 'No Bluetooth adapter found \u2014 plug in a USB adapter.'
              : 'No Bluetooth adapter found \u2014 plug in a USB adapter, or enable the onboard device below.';
            var text = !adapterPresent
              ? noAdapter
              : (kind === 'usb' ? 'USB adapter' : (kind === 'onboard' ? 'Onboard' : 'Detected'));
            adapterRow.textContent = 'Adapter: ' + text;
          }
          var onboardToggle = document.getElementById('btOnboardToggle');
          if (onboardToggle) {
            onboardToggle.checked = btOnboardEnabled;
            // Where the board refuses the onboard radio it can only be turned off.
            onboardToggle.disabled = !btServicesEnabled || (!!body.onboard_refused && !btOnboardEnabled);
          }
          var gatedRow = document.getElementById('btAdapterGatedRow');
          if (gatedRow) {
            gatedRow.style.opacity = adapterPresent ? '' : '0.4';
            gatedRow.style.pointerEvents = adapterPresent ? '' : 'none';
          }
          var pairedRow = document.getElementById('btPairedRow');
          if (pairedRow) pairedRow.textContent = (ui && ui.paired_text) || 'No device paired';
          var forgetBtn = document.getElementById('btnBtForget');
          if (forgetBtn) forgetBtn.style.display = btPaired ? '' : 'none';
          var discoverableToggle = document.getElementById('btAlwaysDiscoverableToggle');
          if (discoverableToggle && daemon && !_btDiscoverablePending) {
            discoverableToggle.checked = daemon.always_discoverable === true;
          }

          // Input 3's summary carries the Bluetooth device or connection state.
          if (typeof refreshInputCardSubs === 'function') refreshInputCardSubs();
        }

        async function _btRefreshLinkStatus() {
          var res, body = null;
          try {
            res = await fetch('/api/bluetooth/status', {
              cache: 'no-store',
              headers: {'X-CSRF-Token': window.__CSRF || ''}
            });
            body = await res.json();
          } catch (e) {
            return;
          }
          if (!body || body.ok !== true) return;
          _btApplyStatus(body);
        }

        document.addEventListener('DOMContentLoaded', function() {
          refreshExclusivityOptions();
        });
        // Avoids an unconditional `setInterval` that would keep polling
        // every 5s even with the tab backgrounded or the Bluetooth panel
        // closed. Poller's activeOnly mode ties the poll's lifetime to the
        // panel being open (started/stopped by openPanel()/closePanel())
        // and its built-in visibility gating pauses it whenever the tab
        // is hidden.
        var _btStatusPoller = Poller({
          url: '/api/bluetooth/status',
          intervalMs: 5000,
          activeOnly: true,
          fetchOptions: {headers: {'X-CSRF-Token': window.__CSRF || ''}},
          onData: function(body) {
            if (!body || body.ok !== true) return;
            _btApplyStatus(body);
          },
        });
        // Input level readout: one poller serves every input card and runs
        // only while one of them is open. The "above threshold" mark is the
        // last sample compared with the slider here, so it follows the slider
        // without waiting for the next poll.
        var _inputLevelLast = {};
        // The inputs as the readout wants them, from the inputs and monitor
        // parts: no level unless the monitor is connected, and the texts the
        // page was given for an input that is absent.
        function _inputLevelsFromState(body){
          const parts = (body && body.parts) || {};
          const entries = (parts.inputs && parts.inputs.entries) || [];
          const connected = !!(parts.monitor && parts.monitor.connected);
          const missing = pageData.missing_rate_texts || ['', ''];
          return {inputs: SETUP_INPUT_INDICES.map(function(i){
            const e = entries.find(function(x){ return x && x.index === i; });
            const lv = e && e.level;
            return {
              index: i,
              dbfs: (connected && lv && typeof lv.dbfs === 'number') ? lv.dbfs : null,
              sample_rate_text: e ? e.sample_rate_text : missing[1],
              rate_matching_note: e ? e.rate_note : missing[0],
            };
          })};
        }
        function _applyInputLevelMark(inputIndex){
          const el = document.getElementById('audio' + inputIndex + '_level_val');
          if (!el) return;
          const dbfs = _inputLevelLast[inputIndex];
          if (!Number.isFinite(dbfs)) { el.textContent = 'no level'; return; }
          const slider = document.getElementById(inputField(inputIndex, 'silence_threshold'));
          const above = slider ? dbfs >= Number(slider.value) : false;
          el.textContent = Math.round(dbfs) + ' dB' + (above ? ' (above threshold)' : '');
        }
        function _applyInputLevels(body){
          const inputs = (body && Array.isArray(body.inputs)) ? body.inputs : [];
          SETUP_INPUT_INDICES.forEach(function(i){
            const item = inputs.find(function(x){ return x && x.index === i; });
            _inputLevelLast[i] = (item && typeof item.dbfs === 'number') ? item.dbfs : NaN;
            _applyInputLevelMark(i);
            const rate = document.getElementById('audio' + i + '_sample_rate');
            if (rate && item && typeof item.sample_rate_text === 'string') rate.textContent = item.sample_rate_text;
            const note = document.getElementById('audio' + i + '_rate_matching_note');
            if (note && item && typeof item.rate_matching_note === 'string') note.textContent = item.rate_matching_note;
          });
        }
        var _inputLevelPoller = Poller({
          url: '/api/v1/state?parts=inputs,monitor',
          intervalMs: 1000,
          activeOnly: true,
          fetchOptions: {headers: {'X-CSRF-Token': window.__CSRF || ''}},
          onData: function(body){ _applyInputLevels(_inputLevelsFromState(body)); },
        });
