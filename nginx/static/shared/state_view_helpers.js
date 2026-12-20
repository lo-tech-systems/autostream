// Shared derivations helpers for state_view.js and dvr_view.js.
export const IDENTIFYING = 'Identifying Track\u2026';

export const block = (p) => (p.repeat && p.repeat.block) || {};
export const cleanText = (v) => String(v || '').trim().replace(/\s+/g, ' ');
export const normalizedArtist = (artist) => cleanText(artist)
  .normalize('NFC').toLowerCase();
export const safeArtUrl = (url) => (/^https?:\/\//.test(url || '') ? url : '');
// Artist \u00b7 Album for the Now Playing subtitle; an unknown album, or
// one repeating the artist (self-titled), adds nothing.
export const artistAlbum = (artist, album) => {
  const a = cleanText(artist);
  const b = cleanText(album);
  const showAlbum = b && !/^(unknown( album)?|\.\.\.)$/i.test(b)
    && normalizedArtist(b) !== normalizedArtist(a);
  return [a, showAlbum ? b : ''].filter(Boolean).join(' \u00b7 ');
};

export const clock = (s) => {
  const t = Math.max(0, Math.round(Number(s) || 0));
  return Math.floor(t / 60) + ':' + (t % 60 < 10 ? '0' : '') + (t % 60);
};
