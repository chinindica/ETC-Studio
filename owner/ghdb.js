// ETC. data store on GitHub: the whole database is ONE ENCRYPTED file on the repo's `data` branch.
// The repo is public, so the file is AES-GCM encrypted with the owners' data key; GitHub only ever sees scrambled text.
// Same small API the app already uses (doc/collection, set/delete, onSnapshot), so app code is unchanged.
// Every save is a commit. Two people saving at once: the later save re-reads the file, re-applies its
// change and tries again, so nothing is lost. Other people's changes show up within ~20 seconds.
window.GHDB = function (cfg, token, dataKey) {
  const BR = cfg.branch || 'data';
  const API = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/contents/${cfg.path || 'owner-data.enc'}`;
  const H = {Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'};
  let data = {}, sha = null, etag = null, pending = [], busy = false, loaded = false;
  const subs = [];
  const b64 = s => { const u = new TextEncoder().encode(s); let o = ''; for (let i = 0; i < u.length; i += 0x8000) o += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(o); };
  const unb64 = s => new TextDecoder().decode(Uint8Array.from(atob(s.replace(/\n/g, '')), c => c.charCodeAt(0)));
  const clone = x => JSON.parse(JSON.stringify(x));
  const rawB64 = u => { let o = ''; for (let i = 0; i < u.length; i += 0x8000) o += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(o); };
  const rawUnb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  async function seal(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, dataKey, new TextEncoder().encode(JSON.stringify(obj))));
    return JSON.stringify({v: 1, iv: rawB64(iv), ct: rawB64(ct)});
  }
  async function open(text) {
    if (!text.trim()) return {};
    const e = JSON.parse(text);
    try { return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: rawUnb64(e.iv)}, dataKey, rawUnb64(e.ct)))); }
    catch (_) { const er = new Error('This login can\'t open the data (wrong data key)'); er.code = 'permission-denied'; throw er; }
  }
  const split = p => { const a = p.split('/'); return [a.slice(0, -1).join('/'), a[a.length - 1]]; };
  const applyOp = (d, op) => {
    const [col, id] = split(op.path);
    if (op.op === 'set') (d[col] ||= {})[id] = clone(op.data);
    else if (d[col]) delete d[col][id];
  };
  const view = () => { const d = clone(data); pending.forEach(o => applyOp(d, o)); return d; };
  function notify() {
    const d = view();
    for (const s of subs) {
      if (s.doc) { const [col, id] = split(s.path); const v = d[col] && d[col][id];
        s.next({exists: !!v, id, data: () => v, metadata: {fromCache: false, hasPendingWrites: pending.length > 0}}); }
      else s.next({docs: Object.entries(d[s.path] || {}).map(([id, v]) => ({id, exists: true, data: () => v})), metadata: {fromCache: false, hasPendingWrites: pending.length > 0}});
    }
  }
  async function pull(force) {
    const h = {...H}; if (etag && !force) h['If-None-Match'] = etag;
    const r = await fetch(API + `?ref=${BR}&t=${force ? Date.now() : ''}`, {headers: h, cache: 'no-store'});
    if (r.status === 304) return false;
    if (r.status === 404) { data = {}; sha = null; loaded = true; return true; }
    if (!r.ok) { const e = new Error(r.status === 401 ? 'The access key is wrong or expired' : `GitHub said ${r.status}`); e.code = r.status === 401 || r.status === 403 ? 'permission-denied' : 'unavailable'; throw e; }
    etag = r.headers.get('ETag');
    const j = await r.json(); sha = j.sha; data = await open(unb64(j.content || '')); loaded = true; return true;
  }
  async function flush() {
    if (busy || !pending.length) return; busy = true;
    try {
      for (let tries = 0; pending.length && tries < 5; tries++) {
        const batch = pending.slice(), next = clone(data); batch.forEach(o => applyOp(next, o));
        const body = {message: batch.length === 1 ? `${batch[0].op} ${batch[0].path}` : `${batch.length} changes`, content: b64(await seal(next)), branch: BR};
        if (sha) body.sha = sha;
        const r = await fetch(API, {method: 'PUT', headers: {...H, 'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        if (r.ok) { const j = await r.json(); sha = j.content.sha; etag = null; data = next; pending = pending.slice(batch.length); batch.forEach(o => o.done()); continue; }
        if (r.status === 409 || r.status === 422) { await pull(true); continue; }   // someone else saved first: re-read and retry
        const e = new Error(`Could not save (GitHub ${r.status})`); e.code = r.status === 403 ? 'permission-denied' : 'unavailable'; throw e;
      }
    } catch (e) { const failed = pending; pending = []; failed.forEach(o => o.fail(e)); }
    finally { busy = false; notify(); if (pending.length) flush(); }
  }
  function write(op) {
    return new Promise((done, fail) => { pending.push({...op, done, fail}); notify(); setTimeout(flush, 150); });
  }
  const ref = path => ({
    path, id: split(path)[1],
    set: d => write({op: 'set', path, data: d}),
    delete: () => write({op: 'delete', path}),
    get: async () => { const [c, i] = split(path); const v = view()[c]?.[i]; return {exists: !!v, id: i, data: () => v}; },
    onSnapshot(next, err) { const s = {doc: true, path, next, err}; subs.push(s); if (loaded) notify(); return () => subs.splice(subs.indexOf(s), 1); }
  });
  const db = {
    doc: ref,
    collection: path => ({path, doc: id => ref(`${path}/${id}`),
      onSnapshot(next, err) { const s = {doc: false, path, next, err}; subs.push(s); if (loaded) notify(); return () => subs.splice(subs.indexOf(s), 1); }}),
    batch() { const ops = []; return {set: (r, d) => ops.push({op: 'set', path: r.path, data: d}), commit: () => Promise.all(ops.map(write))}; },
    async start() {
      await pull(true); notify();
      setInterval(async () => { if (document.hidden || busy || pending.length) return; try { if (await pull()) notify(); } catch (e) { subs.forEach(s => s.err && s.err(e)); } }, 20000);
      document.addEventListener('visibilitychange', async () => { if (!document.hidden && !busy && !pending.length) { try { if (await pull()) notify(); } catch (_) {} } });
    }
  };
  return db;
};
