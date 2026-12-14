/* Read-only, absolute-offset comparison. Keep only a bounded report preview.
 * Navigation reads chunks on demand so it also works past the preview. */
(function (root) {
  'use strict';
  const CHUNK = 256 * 1024;
  const MAX_RANGES = 128;
  const offset = n => '0x' + n.toString(16).toUpperCase().padStart(8, '0');

  async function read(file, start, end) {
    const limit = Math.min(end, file.size);
    if (start >= limit) return new Uint8Array(0);
    const data = new Uint8Array(await file.slice(start, limit).arrayBuffer());
    if (data.length !== limit - start) throw Error('Incomplete file read.');
    return data;
  }

  function pair(a, b, start, end) {
    return Promise.all([read(a, start, end), read(b, start, end)]);
  }

  function identity(file, hash) {
    const sha256 = Array.from(hash.digest(), n => n.toString(16).padStart(2, '0')).join('');
    return {name:file.name, size:file.size, sha256};
  }

  async function compare(a, b, active, progress) {
    const length = Math.max(a.size, b.size);
    const common = Math.min(a.size, b.size);
    const hashes = [root.TcpkDigest.sha256.create(), root.TcpkDigest.sha256.create()];
    const ranges = [];
    let first = null, last = null, changed = 0, rangeCount = 0;
    try {
      for (let start = 0; start < length; start += CHUNK) {
        const [left, right] = await pair(a, b, start, start + CHUNK);
        if (!active()) return null;
        hashes[0].update(left);
        hashes[1].update(right);
        const count = Math.max(left.length, right.length);
        for (let i = 0; i < count; i++) {
          if (left[i] === right[i]) continue;
          const pos = start + i;
          if (pos < common) changed++;
          if (first === null) first = pos;
          if (last === null || last + 1 !== pos) {
            rangeCount++;
            if (rangeCount <= MAX_RANGES) ranges.push({start:pos, end:pos});
          } else if (rangeCount <= MAX_RANGES) {
            ranges[rangeCount - 1].end = pos;
          }
          last = pos;
        }
        progress(Math.floor(100 * (start + count) / length));
      }
      return {
        schema:'tcpk.hex.diff.v1', comparedUtc:new Date().toISOString(),
        method:'Same byte offsets, zero-based, inclusive ranges, no realignment',
        a:identity(a, hashes[0]), b:identity(b, hashes[1]),
        equal:common - changed, changed, onlyA:a.size - common, onlyB:b.size - common,
        differences:changed + length - common, first, last, rangeCount,
        rangesTruncated:rangeCount > MAX_RANGES, ranges
      };
    } finally {
      hashes.forEach(hash => hash.destroy());
    }
  }

  // Skip the selected byte. Wrap at either end, including a single difference.
  async function seek(a, b, report, cursor, step, active) {
    if (!report.differences) return null;
    if (step > 0 && (cursor < report.first || cursor >= report.last)) return report.first;
    if (step < 0 && (cursor <= report.first || cursor > report.last)) return report.last;
    // Use the saved ranges wherever they cover the requested offset.
    const ranges = report.ranges;
    if (!report.rangesTruncated || cursor + step <= ranges[ranges.length - 1].end) {
      if (step > 0) {
        for (const r of ranges) if (r.end > cursor) return Math.max(cursor + 1, r.start);
      } else {
        for (let i = ranges.length - 1; i >= 0; i--) {
          if (ranges[i].start < cursor) return Math.min(cursor - 1, ranges[i].end);
        }
      }
    }
    for (let pos = cursor + step; pos >= report.first && pos <= report.last;) {
      const start = step > 0 ? pos : Math.max(report.first, pos - CHUNK + 1);
      const end = step > 0 ? Math.min(report.last + 1, start + CHUNK) : pos + 1;
      const [left, right] = await pair(a, b, start, end);
      if (!active()) return null;
      while (pos >= start && pos < end) {
        if (left[pos - start] !== right[pos - start]) return pos;
        pos += step;
      }
    }
    throw Error('Comparison no longer matches the files.');
  }

  function wire(doc, R, view) {
    const id = name => doc.getElementById('diff-' + name);
    const message = text => R.setText(id('message'), text);
    const summary = text => R.setText(id('summary'), text);
    const bridge = root.TCPKBridge;
    let a, b, report, version = 0, task = '';
    function controls(mode) {
      task = mode;
      id('stop').hidden = !mode || mode === 'export';
      id('retry').hidden = !!mode || !!report;
      id('prev').disabled = id('next').disabled = !!mode || !report || !report.differences;
      id('export').disabled = !!mode || !report || !bridge.available;
      id('export').title = bridge.available ? 'Save this comparison as JSON' : 'Requires the desktop host';
    }
    function reset(primary) {
      version++;
      a = primary;
      b = report = null;
      task = '';
      id('file').value = '';
      id('picker').hidden = !a;
      id('panel').hidden = true;
    }
    function cancel() {
      if (!task || task === 'export') return;
      version++;
      if (!report) summary('Comparison stopped. No whole-file result.');
      message('');
      controls('');
    }
    function changed() {
      if (b) {
        version++;
        report = null;
        controls('');
        summary('File changed or unreadable. Select the files again.');
        id('retry').hidden = true;
        message('');
        view.failed();
      }
    }
    async function run() {
      const token = ++version;
      report = null;
      controls('compare');
      summary('Comparing files...');
      message('');
      try {
        const result = await compare(a, b, () => token === version, percent => summary('Comparing files... ' + percent + '%'));
        if (version !== token) return;
        report = result;
        const n = v => v.toLocaleString();
        const totals = result.differences ?
          n(result.differences) + ' differing bytes / ' + n(result.changed) + ' changed / ' +
          n(result.onlyA) + ' only in A / ' + n(result.onlyB) + ' only in B / ' +
          n(result.rangeCount) + ' ranges' : 'Files are identical. ' + n(result.equal) + ' bytes compared.';
        summary(totals + (result.rangesTruncated ? ' Export lists the first 128 ranges and full counts.' : ''));
        if (result.first !== null) view.jump(result.first);
        controls('');
      } catch (_) { if (token === version) changed(); }
    }
    async function move(step) {
      if (task || !report) return;
      const token = ++version;
      controls('seek');
      message('Looking for the next differing byte...');
      try {
        const pos = await seek(a, b, report, view.cursor(), step, () => token === version);
        if (token !== version) return;
        controls('');
        if (pos !== null) { view.jump(pos); message('Difference at ' + offset(pos)); }
      } catch (_) { if (token === version) changed(); }
    }
    async function save() {
      if (!report || task) return;
      const token = ++version;
      controls('verify');
      const active = () => token === version;
      try {
        for (const [label, file, identity] of [['A', a, report.a], ['B', b, report.b]]) {
          const digest = await root.TcpkEvidence.digest(file, active,
            percent => message('Verifying ' + label + '... ' + percent + '%'));
          if (!active()) return;
          if (digest !== identity.sha256) { changed(); return; }
        }
      } catch (_) {
        if (active()) changed();
        return;
      }
      controls('export');
      message('Choose a new JSON file.');
      try {
        const verified = Object.assign({}, report, {verifiedUtc:new Date().toISOString()});
        const result = await bridge.request('exportEvidence', {report:JSON.stringify(verified, null, 2)});
        if (token === version) message(result.saved ? 'Saved to ' + result.saved : 'Export cancelled.');
      } catch (err) {
        if (token === version) message('Export failed. ' + err.message);
      } finally { if (token === version) controls(''); }
    }
    function show(second) {
      b = second;
      id('panel').hidden = false;
      R.setText(id('a'), 'A / ' + a.name + ' / ' + a.size.toLocaleString() + ' bytes');
      R.setText(id('b'), 'B / ' + b.name + ' / ' + b.size.toLocaleString() + ' bytes');
    }
    function resume(saved) {
      show(saved.b);
      report = saved.report;
      controls('');
      summary(report ? saved.summary : 'Comparison paused. Choose Compare again to restart.');
      message('');
    }
    id('file').addEventListener('change', () => {
      if (!a || !id('file').files[0]) return;
      show(id('file').files[0]);
      id('file').value = '';
      view.start(b);
      run();
    });
    id('close').addEventListener('click', () => { reset(a); view.close(); });
    id('stop').addEventListener('click', cancel);
    id('retry').addEventListener('click', run);
    id('prev').addEventListener('click', () => move(-1));
    id('next').addEventListener('click', () => move(1));
    id('export').addEventListener('click', save);
    return {reset, changed, resume, snapshot: () => ({b, report, summary:id('summary').textContent}), interrupt() { if (task === 'seek') cancel(); }};
  }

  root.TcpkCompare = {wire, pair, compare, seek};
}(window));
