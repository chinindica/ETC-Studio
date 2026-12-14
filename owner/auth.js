// Owners' logins. logins.json holds, for each login ID, a bundle {GitHub access key, data key} ENCRYPTED with
// that person's password (PBKDF2-SHA256, 600k rounds -> AES-GCM). Without the right password it can't be read.
window.ETC_AUTH = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const ROUNDS = 600000;
  async function keyFor(pw, salt, rounds) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: rounds}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  }
  return {
    newDataKey() { return b64(crypto.getRandomValues(new Uint8Array(32))); },
    importDataKey(s) { return crypto.subtle.importKey('raw', unb64(s), 'AES-GCM', false, ['encrypt', 'decrypt']); },
    async make(id, pw, bundle) {
      const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, await keyFor(pw, salt, ROUNDS), enc.encode(JSON.stringify(bundle)));
      return {id: id.trim().toLowerCase(), rounds: ROUNDS, salt: b64(salt), iv: b64(iv), ct: b64(ct)};
    },
    async unlock(id, pw) {
      const r = await fetch('logins.json?t=' + Date.now(), {cache: 'no-store'});
      if (!r.ok) throw new Error('No logins have been set up yet.');
      const u = ((await r.json()).users || []).find(x => x.id === id.trim().toLowerCase());
      if (!u) throw new Error('Wrong login ID or password.');
      try {
        const pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(u.iv)}, await keyFor(pw, unb64(u.salt), u.rounds), unb64(u.ct));
        return JSON.parse(dec.decode(pt));
      } catch (_) { throw new Error('Wrong login ID or password.'); }
    }
  };
})();
