// Now Recording tile, drawn from state_view's nowRecording.
import { nowRecording } from '../../shared/state_view.js';
import { drawIcon } from './home_now_playing.js';

export function drawNowRecording(parts, icons) {
  const nr = nowRecording(parts);
  const card = document.getElementById('now-recording-card');
  if (card) {
    card.hidden = !nr.shown;
    if (nr.shown) {
      document.getElementById('nr-name').textContent = nr.title;
      document.getElementById('nr-signal').textContent = nr.subtitle;
      drawIcon(document.getElementById('nr-icon'),
        { artUrl: nr.artUrl, iconKind: 'turntable' }, icons);
    }
  }
}

