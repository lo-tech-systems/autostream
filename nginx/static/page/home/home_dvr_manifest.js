// Recorded list (manifest): lines, delete/clear, click-to-seek,
// drawn from dvr_view's recordedTracks.
import { recordedTracks } from '../../shared/dvr_view.js';

export let recordedKey = '';

export function drawRecorded(parts) {
  const rec = recordedTracks(parts);
  const recCard = document.getElementById('recorded-card');
  if (recCard) {
    recCard.hidden = !rec.shown;
    // Rebuild only when the row structure changes: the open
    // track's duration text ticks every 1 s poll, and rebuilding
    // then drops a tap whose down/up straddles the redraw, since
    // the click lands on the container, not the row. Same rows:
    // update their text in place.
    const recKey = rec.shown ? JSON.stringify(rec.lines.map(
      (l) => [l.kind, l.seekSeconds, l.deleteSeconds])) : '';
    const linesEl = document.getElementById('recorded-lines');
    if (rec.shown && recKey === recordedKey && linesEl
        && linesEl.children.length === rec.lines.length) {
      rec.lines.forEach((line, i) => {
        const text = linesEl.children[i].firstChild;
        if (text && text.textContent !== line.text) text.textContent = line.text;
      });
    } else if (rec.shown) {
      recordedKey = recKey;
      const lines = linesEl;
      lines.textContent = '';
      for (const line of rec.lines) {
        const row = document.createElement('div');
        row.className = 'recorded-line'
          + (line.kind === 'track' ? '' : ' recorded-ghost')
          + (line.seekSeconds != null ? ' recorded-clickable' : '');
        if (line.seekSeconds != null) {
          row.setAttribute('data-seek', line.seekSeconds);
          row.setAttribute('role', 'button');
          row.tabIndex = 0;
          row.title = 'Play from start';
        }
        const text = document.createElement('span');
        text.textContent = line.text;
        row.appendChild(text);
        if (line.deleteSeconds != null) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'recorded-delete';
          btn.textContent = '\u00d7';
          btn.setAttribute('data-delete', line.deleteSeconds);
          btn.setAttribute('aria-label', 'Delete track');
          btn.title = 'Delete track';
          row.appendChild(btn);
        }
        lines.appendChild(row);
      }
    }
  }
}


export function initRecorded(dvrSubmit) {
  // Recorded tile: Clear drops the whole buffer; a line's red x
  // deletes that one track by its absolute start; clicking the
  // line itself jumps playback to that track's start. Delegated,
  // as the lines re-render on every draw. The x is checked first
  // and returns, so deleting never also jumps.
  const clear = document.getElementById('recorded-clear');
  if (clear) clear.addEventListener('click', () => {
    if (!clear.disabled) {
      dvrSubmit('dvr.transport', { command: 'clear' }, {});
    }
  });
  const lines = document.getElementById('recorded-lines');
  if (lines) {
    const jump = (row) => dvrSubmit('dvr.transport',
      { command: 'seek', position: Number(row.getAttribute('data-seek')) },
      { jumping: true });
    lines.addEventListener('click', (event) => {
      const btn = event.target.closest('[data-delete]');
      if (btn) {
        if (!btn.disabled) {
          dvrSubmit('dvr.transport',
            { command: 'delete', position: Number(btn.getAttribute('data-delete')) },
            {});
        }
        return;
      }
      const row = event.target.closest('[data-seek]');
      if (row) jump(row);
    });
    lines.addEventListener('keydown', (event) => {
      const row = event.target.closest
        ? event.target.closest('[data-seek]') : null;
      if (row && event.target === row
          && (event.key === 'Enter' || event.key === ' ')) {
        event.preventDefault();
        jump(row);
      }
    });
  }
}
