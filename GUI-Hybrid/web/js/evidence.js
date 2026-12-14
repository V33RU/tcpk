/* Local evidence sessions. Keys identify file contents, never names or paths. */
(function (root) {
  'use strict';
  const R = root.TCPKRender;
  const MAX_MARKS = 32;
  const valid = (n, size) => Number.isSafeInteger(n) && n >= 0 && n < size;
  const address = n => '0x' + n.toString(16).toUpperCase().padStart(8, '0');
  const timestamp = () => new Date().toISOString();

  // Keep the UI responsive and avoid allocating a whole-file buffer.
  async function digest(file, active, progress) {
    const hash = root.TcpkDigest.sha256.create();
    try {
      for (let p = 0; p < file.size; p += 1048576) {
        const end = Math.min(file.size, p + 1048576);
        const bytes = new Uint8Array(await file.slice(p, end).arrayBuffer());
        if (!active()) return null;
        if (bytes.length !== end - p) throw Error('Incomplete read');
        hash.update(bytes);
        progress(Math.floor(100 * end / file.size));
      }
      return Array.from(hash.digest(), n => n.toString(16).padStart(2, '0')).join('');
    } finally { hash.destroy(); }
  }

  function wire(doc, selection, jump, invalidate) {
    const id = name => doc.getElementById('review-' + name);
    const status = text => R.setText(id('status'), text);
    const bridge = root.TCPKBridge;
    let file, sha, verified, marks, serial = 0, busy = false, stale = false;
    const key = () => 'tcpk.hex.v1.' + sha;

    function controls() {
      id('verify').disabled = busy || stale;
      id('stop').hidden = !busy;
      R.setText(id('verify'), sha ? 'Verify again' : 'Calculate SHA-256');
      id('actions').hidden = !sha || stale;
      id('add').disabled = busy || !file.size || marks.length >= MAX_MARKS;
      id('note').disabled = busy || !file.size;
      id('forget').disabled = busy;
      id('export').disabled = busy || !bridge.available;
      id('export').title = bridge.available ? 'Save a new JSON file without raw bytes' : 'Requires the desktop host';
    }

    function changed() {
      if (id('dialog').open) id('dialog').close();
      serial++;
      busy = false;
      stale = true;
      controls();
      invalidate();
      status('File changed or could not be read. Choose it again before continuing.');
    }

    let persisted = false;
    function storageStatus() {
      R.setText(id('storage'), persisted ? marks.length + ' of ' + MAX_MARKS +
        ' bookmarks. Notes and selection are stored locally in plain text for this SHA-256.' :
        'Local storage unavailable. Export to keep this review.');
    }
    function save() {
      if (!sha || stale) return;
      try {
        root.localStorage.setItem(key(), JSON.stringify({ marks, position: selection() }));
        persisted = true;
      } catch (_) { persisted = false; }
      storageStatus();
    }

    function restore(position = true) {
      let saved;
      try { saved = JSON.parse(root.localStorage.getItem(key())); }
      catch (_) { return; }
      if (!saved || !Array.isArray(saved.marks)) return;
      const inFile = pair => Array.isArray(pair) && pair.length === 2 && pair.every(n => valid(n, file.size));
      for (const m of saved.marks.slice(0, MAX_MARKS)) {
        if (!m || !inFile([m.start, m.end]) || m.start > m.end ||
            typeof m.note !== 'string' || m.note.length > 240 ||
            typeof m.createdUtc !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(m.createdUtc)) continue;
        marks.push({start:m.start, end:m.end, note:m.note, createdUtc:m.createdUtc});
      }
      if (position && inFile(saved.position)) jump(...saved.position);
    }

    function render() {
      controls();
      R.replace(id('marks'), marks.map((m, i) => {
        const label = address(m.start) + ' - ' + address(m.end);
        const open = R.h('button', {type:'button', className:'btn wrap-any'}, label + (m.note ? '  ' + m.note : ''));
        const remove = R.h('button', {type:'button', className:'btn', 'aria-label':'Remove bookmark ' + label}, 'Remove');
        open.addEventListener('click', () => { if (!busy && !stale) jump(m.end, m.start); });
        remove.addEventListener('click', () => {
          if (busy || stale) return;
          marks.splice(i, 1);
          save();
          render();
        });
        return R.h('li', null, open, remove);
      }));
    }

    function open(chosen, saved) {
      if (id('dialog').open) id('dialog').close();
      serial++;
      file = chosen;
      sha = verified = '';
      marks = [];
      busy = stale = false;
      id('panel').hidden = !file;
      if (!file) { R.clear(id('marks')); id('note').value = ''; return; }
      if (saved && saved.sha) {
        sha = saved.sha;
        verified = saved.verified;
        // A second tab with identical bytes may have modified or cleared the bookmarks.
        persisted = saved.persisted;
        if (persisted) restore(false);
        else marks = saved.marks;
        id('note').value = saved.note;
        R.setText(id('digest'), sha);
        storageStatus();
        status('SHA-256 recorded at ' + verified);
        render();
        return;
      }
      id('note').value = '';
      R.setText(id('digest'), '');
      status('Calculate the file hash to start or restore a review. Saved notes stay on this device.');
      render();
    }

    async function verify(exporting) {
      if (!file || stale || busy) return;
      if (exporting && id('note').value.trim()) {
        status('Bookmark the pending note or clear it before exporting.');
        return;
      }
      const token = ++serial;
      const active = () => token === serial;
      busy = true;
      controls();
      status('Calculating SHA-256...');
      let value;
      try {
        value = await digest(file, active, percent => status('Calculating SHA-256... ' + percent + '%'));
      } catch (_) {
        if (active()) changed();
        return;
      }
      if (!active()) return;
      if (sha && sha !== value) { changed(); return; }
      const first = !sha;
      sha = value;
      verified = timestamp();
      R.setText(id('digest'), sha);
      if (first) {
        restore();
        save();
        render();
      }
      status((first ? 'SHA-256 recorded' : 'SHA-256 matches') + ' at ' + verified);
      try {
        if (!exporting) return;
        const [start,end] = selection().sort((a,b) => a-b);
        const report = { schema:'tcpk.hex.v1', fileName:file.name, size:file.size,
          modifiedUtc:new Date(file.lastModified).toISOString(), sha256:sha, verifiedUtc:verified,
          offsets:'Zero-based, inclusive', selection:file.size ? {start, end, length:end-start+1} : null,
          bookmarks:marks };
        id('stop').hidden = true;
        const result = await bridge.request('exportEvidence', {report: JSON.stringify(report, null, 2)});
        if (active()) status(result.saved ? 'Saved to ' + result.saved : 'Export cancelled.');
      } catch (err) {
        if (active()) status('Export failed. ' + err.message);
      } finally {
        if (active()) { busy = false; controls(); }
      }
    }

    id('verify').addEventListener('click', () => verify(false));
    id('export').addEventListener('click', () => verify(true));
    id('stop').addEventListener('click', () => {
      serial++;
      busy = false;
      controls();
      status('Hashing stopped. No new verification was recorded.');
    });
    id('add').addEventListener('click', () => {
      if (!sha || stale || busy || !file.size || marks.length >= MAX_MARKS) return;
      const [start,end] = selection().sort((a,b)=>a-b);
      marks.push({start, end, note:id('note').value.trim().slice(0,240), createdUtc:timestamp()});
      id('note').value = '';
      save();
      render();
    });
    id('forget').addEventListener('click', () => {
      if (sha && !busy && !stale) id('dialog').showModal();
    });
    id('keep').addEventListener('click', () => id('dialog').close());
    id('clear').addEventListener('click', () => {
      id('dialog').close();
      if (!sha || busy || stale) return;
      try { root.localStorage.removeItem(key()); }
      catch (_) { status('Unable to clear the saved review.'); return; }
      open(file);
      status('Saved review cleared. Calculate SHA-256 to start a new one.');
    });
    return {open, save, changed, snapshot: () => ({sha, verified, marks,
      note:id('note').value, persisted})};
  }
  root.TcpkEvidence = {wire, digest};
}(window));
