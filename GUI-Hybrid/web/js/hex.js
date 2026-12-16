/* Local file viewer with hex editing. The host never receives file contents. */
(function (root) {
  'use strict';
  const ROWS = 128, CHUNK = 256 * 1024;
  const hex = (n, digits = 2) => n.toString(16).toUpperCase().padStart(digits, '0');
  const address = n => '0x' + hex(n, 8);
  const printable = n => n >= 32 && n <= 126 ? String.fromCharCode(n) : '.';

  function parseOffset(input, size) {
    const s = input.trim();
    if (!/^(0x[0-9a-f]+|[0-9]+)$/i.test(s)) throw Error('Enter a decimal offset or use 0x for hex.');
    const n = Number(s);
    if (!Number.isSafeInteger(n) || n >= size) throw Error('Last byte is at ' + address(size - 1) + '.');
    return n;
  }

  function pattern(input, mode) {
    if (!input.length) throw Error('Enter a search value.');
    if (mode === 'text') return new TextEncoder().encode(input);
    const s = input.replace(/\s/g, '');
    if (!/^(?:[a-f0-9]{2})+$/i.test(s)) throw Error('Use pairs of hex digits, for example 4D 5A.');
    return Uint8Array.from(s.match(/../g), pair => parseInt(pair, 16));
  }

  // Carry the matched prefix between chunks, including repeated prefixes.
  async function find(file, needle, from, end, active, progress) {
    const prefix = new Uint32Array(needle.length);
    for (let i = 1, j = 0; i < needle.length; i++) {
      while (j && needle[i] !== needle[j]) j = prefix[j - 1];
      if (needle[i] === needle[j]) j++;
      prefix[i] = j;
    }
    let matched = 0;
    for (let pos = from; pos < end && active(); pos += CHUNK) {
      const bytes = new Uint8Array(await file.slice(pos, Math.min(end, pos + CHUNK)).arrayBuffer());
      if (!active()) return -1;
      if (bytes.length !== Math.min(end - pos, CHUNK)) throw Error('Incomplete read.');
      for (let i = 0; i < bytes.length; i++) {
        while (matched && bytes[i] !== needle[matched]) matched = prefix[matched - 1];
        if (bytes[i] === needle[matched]) matched++;
        if (matched === needle.length) return pos + i + 1 - matched;
      }
      progress(pos + bytes.length);
    }
    return -1;
  }

  function wire(doc, R) {
    const el = name => doc.getElementById(name);
    const id = name => el('hex-' + name);
    const h = R.h, panel = el('output-hex'), rows = id('rows'), head = id('head');
    const query = id('query'), slider = id('position');
    const status = message => R.setText(el('status-hex'), message);
    let file, base = 0, anchor = 0, cursor = 0, revision = 0, searchId = 0;
    let lastMatch = -1, cells = [], loading = false, totalRows = 0;
    let width = 16, previousHeight = 0;
    let other = null, originalPosition, failed = false;
    const modifications = new Map();
    const size = () => other ? Math.max(file.size, other.size) : file.size;
    const rowOf = n => Math.floor(n / width);
    const rowHeight = () => (head.getBoundingClientRect && head.getBoundingClientRect().height) || 24;
    const visible = () => Math.max(1, Math.floor(panel.clientHeight / rowHeight()) - 1);
    const lastBase = () => Math.max(0, totalRows - ROWS);
    const topRow = () => base + Math.floor(panel.scrollTop / rowHeight());
    const range = () => [Math.min(anchor, cursor), Math.max(anchor, cursor)];
    const review = root.TcpkEvidence.wire(doc, () => other ? originalPosition : [anchor, cursor], (a, c) => {
      if (other) { originalPosition = [a, c]; return; }
      resetSearch();
      anchor = a;
      select(c, true);
    }, () => {
      revision++;
      loading = false;
      resetSearch();
      id('workspace').hidden = id('tools').hidden = true;
      R.clear(rows);
      cells = [];
      comparison.reset(null);
      other = null;
      el('review-panel').hidden = false;
      file = null;
      clearCopy();
    });

    const comparison = root.TcpkCompare.wire(doc, R, {
      cursor: () => cursor,
      jump: pos => select(pos, false),
      start: second => {
        if (!other) originalPosition = [anchor, cursor];
        other = second;
        anchor = cursor = 0;
        display();
      },
      close: () => {
        other = null;
        [anchor, cursor] = originalPosition;
        display();
      },
      failed: () => {
        revision++;
        failed = true;
        clearCopy();
        R.clear(rows);
        cells = [];
        id('workspace').hidden = id('tools').hidden = true;
      }
    });

    function display() {
      clearCopy();
      id('source-field').hidden = !other;
      id('edit-field').hidden = !!other;
      id('source').value = 'A';
      resetSearch();
      revision++;
      base = 0;
      failed = loading = false;
      cells = [];
      R.clear(rows);
      for (const part of ['mode-field','query-field','find']) id(part).hidden = !!other;
      el('review-panel').hidden = !!other;
      id('workspace').hidden = id('tools').hidden = !size();
      id('offset').value = '';
      slider.max = String(Math.max(0, size() - 1));
      slider.value = String(cursor);
      panel.scrollTop = panel.scrollLeft = 0;
      if (!size()) { status(other ? 'Both files are empty.' : 'Empty file.'); return; }
      header();
      layout(true);
    }

    function header() {
      panel.setAttribute('data-columns', String(width));
      panel.setAttribute('data-compact', String(!!other && size() <= 0x1000000000));
      head.className = other ? 'hex-twins' : 'hex-line';
      const labels = label => [h('span', { className: 'hex-address' }, label),
        Array.from({length: width}, (_, i) => h('span', null, hex(i))),
        h('span', {className: 'hex-ascii'}, 'ASCII')];
      if (other) {
        R.replace(head, h('div', {className:'hex-line'}, labels('A Offset')),
          h('div', {className:'hex-line'}, labels('B Offset')));
      } else R.replace(head, labels('Offset'));
    }

    function layout(initial) {
      if (!file || failed || !size() || (!initial && !panel.clientWidth)) return;
      // Each hex column is 3ch. Measure it with the active font and zoom.
      const sample = (other ? head.firstChild : head).children[1];
      const ch = sample && sample.getBoundingClientRect && sample.getBoundingClientRect().width / 3;
      const room = ch && panel.clientWidth ? panel.clientWidth / ch / (other ? 2 : 1) : Infinity;
      // Up to nine digits per address fit the compact gutter.
      const available = room - (other && size() <= 0x1000000000 ? 12 : 16);
      const next = 32;
      const height = rowHeight();
      if (!initial && next === width && height === previousHeight) { scroll(); return; }
      const oldHeight = previousHeight || height;
      const oldTop = base + Math.floor(panel.scrollTop / oldHeight);
      const oldBottom = base + Math.ceil((panel.scrollTop + panel.clientHeight) / oldHeight) - 1;
      const inView = rowOf(cursor) >= oldTop && rowOf(cursor) < oldBottom;
      const focus = initial || loading || inView ? cursor : oldTop * width;
      previousHeight = height;
      width = next;
      totalRows = Math.ceil(size() / width);
      header();
      panel.scrollLeft = 0;
      load(Math.max(0, rowOf(focus) - (inView ? Math.floor(visible() / 2) : 0)));
    }

    function updateRange() {
      const start = Math.max(0, topRow());
      const end = Math.ceil((panel.scrollTop + panel.clientHeight) / rowHeight()) - 1;
      R.setText(id('range'), address(start * width) + ' - ' +
        address(Math.min(size(), (base + Math.max(1, end)) * width) - 1));
    }

    function highlight() {
      slider.value = String(cursor);
      const [lo, hi] = range();
      for (const pair of cells) {
        const selected = pair.pos >= lo && pair.pos <= hi;
        if (pair.selected === selected) continue;
        pair.selected = selected;
        for (const node of pair.nodes) {
          if (selected) node.classList.add('hex-selected');
          else node.classList.remove('hex-selected');
        }
      }
      const pair = cells[cursor - base * width];
      const value = n => n === undefined ? 'absent' : '0x' + hex(n) + ' (' + n + ')';
      R.setText(id('selection'), 'Selected ' + address(lo) + (hi === lo ? '' : ' - ' + address(hi)) +
        '  /  ' + (hi - lo + 1).toLocaleString() + (hi === lo ? ' byte' : ' bytes') +
        (pair ? (other ? '  /  A ' + value(pair.value) + '  /  B ' + value(pair.second) : '  /  Value ' + value(pair.value)) : ''));
    }

    function draw(bytes, right) {
      const lines = [];
      cells = [];
      const length = Math.max(bytes.length, right ? right.length : 0);
      function side(data, i) {
        const start = base * width + i;
        const line = h('div', { className: 'hex-line' }, h('span', { className: 'hex-address' }, hex(start, 8)));
        const ascii = h('span', { className: 'hex-ascii' });
        for (let k = i; k < Math.min(i + width, length); k++) {
          const pos = base * width + k;
          const mod = modifications.has(pos);
          const value = mod ? modifications.get(pos) : data[k];
          const props = { 'data-byte': String(pos), title: address(pos) };
          if (right && bytes[k] !== right[k]) {
            props.className = k >= bytes.length || k >= right.length ? 'diff-tail' : 'diff-change';
          } else if (mod) {
            props.className = 'hex-modified';
          }
          const nodes = [h('span', props, value === undefined ? '--' : hex(value)),
            h('span', props, value === undefined ? '-' : printable(value))];
          if (!cells[k]) cells[k] = { pos, value: mod ? value : bytes[k], second:right && right[k], nodes:[], selected:false };
          cells[k].nodes.push(...nodes);
          line.appendChild(nodes[0]);
          ascii.appendChild(nodes[1]);
        }
        line.appendChild(ascii);
        return line;
      }
      for (let i = 0; i < length; i += width) {
        lines.push(right ? h('div', {className:'hex-twins'}, side(bytes, i), side(right, i)) : side(bytes, i));
      }
      R.replace(rows, lines);
      highlight();
    }

    // Recenter the bounded window while preserving the visible row and fractional scroll.
    async function load(top, scrolling = false) {
      const ticket = ++revision;
      const next = Math.min(lastBase(), Math.max(0, Math.floor(top) - ROWS / 2));
      loading = true;
      try {
        const start = next * width;
        const end = Math.min(size(), start + width * ROWS);
        const [bytes, right] = other ? await root.TcpkCompare.pair(file, other, start, end) :
          [new Uint8Array(await file.slice(start, end).arrayBuffer())];
        if (ticket !== revision) return;
        if (!right && bytes.length !== end - start) throw Error('Incomplete read.');
        const keep = scrolling ? base + panel.scrollTop / rowHeight() : top;
        base = next;
        draw(bytes, right);
        if (!scrolling) revealColumn();
        panel.scrollTop = Math.max(0, (keep - base) * rowHeight());
        updateRange();
      } catch (err) {
        if (ticket === revision) (other ? comparison : review).changed();
      } finally {
        if (ticket === revision) loading = false;
      }
    }

    function scroll() {
      if (!file || failed || !size() || loading || !panel.clientHeight) return;
      updateRange();
      const top = topRow();
      if ((base > 0 && top - base < 16) ||
          (base < lastBase() && top - base + visible() > ROWS - 16)) load(top, true);
    }

    // Fixed column counts can exceed the viewport. Follow keyboard jumps on side A.
    function revealColumn() {
      const pair = cells[cursor - base * width];
      if (!pair || panel.scrollWidth <= panel.clientWidth || !panel.getBoundingClientRect) return;
      const left = panel.getBoundingClientRect().left + panel.clientLeft;
      const rect = pair.nodes[0].getBoundingClientRect();
      if (rect.left < left) panel.scrollLeft += rect.left - left;
      else if (rect.right > left + panel.clientWidth) panel.scrollLeft += rect.right - left - panel.clientWidth;
    }

    function select(pos, extend, reveal = true) {
      if (!file || failed || !size()) return;
      clearCopy();
      comparison.interrupt();
      cursor = Math.max(0, Math.min(size() - 1, pos));
      if (!extend) anchor = cursor;
      if (!other) review.save();
      const row = rowOf(cursor), top = topRow();
      if (row < base || row >= base + ROWS || loading) {
        load(Math.max(0, row - Math.floor(visible() / 2)));
      } else {
        highlight();
        if (reveal) revealColumn();
        if (row < top || row >= top + visible()) {
          panel.scrollTop = Math.max(0, row - base - Math.floor(visible() / 2)) * rowHeight();
        }
      }
    }

    function stop() {
      searchId++;
      id('stop').hidden = true;
      id('find').disabled = false;
    }
    function resetSearch() {
      stop();
      lastMatch = -1;
      status('');
    }
    async function search() {
      stop();
      const ticket = searchId;
      const active = () => ticket === searchId;
      try {
        let needle;
        try { needle = pattern(query.value, id('mode').value); }
        catch (err) { status(err.message); return; }
        const from = lastMatch >= 0 ? lastMatch + 1 : cursor;
        id('find').disabled = true;
        id('stop').hidden = false;
        status('Searching...');
        const progress = n => status('Searching at ' + address(n) + '...');
        let hit = await find(file, needle, from, file.size, active, progress);
        let wrapped = false;
        if (hit === -1 && active() && from) {
          wrapped = true;
          hit = await find(file, needle, 0, Math.min(file.size, from + needle.length - 1), active, progress);
        }
        if (!active()) return;
        lastMatch = hit;
        if (hit === -1) { status('No match in this file.'); return; }
        anchor = hit + needle.length - 1;
        select(hit, true);
        status((wrapped ? 'Wrapped to start. ' : '') + 'Match at ' + address(hit) + '.');
      } catch (err) {
        if (active()) review.changed();
      } finally {
        if (active()) stop();
      }
    }
    function navigate(pos, extend = false) {
      resetSearch();
      select(pos, extend);
      panel.focus();
    }
    function go() {
      try { navigate(parseOffset(id('offset').value, size())); }
      catch (err) { status(err.message); }
    }
    const feedback = text => R.setText(id('feedback'), text);
    const editInput = id('edit');
    function clearCopy() {
      feedback('');
      modifications.clear();
      id('save').disabled = true;
    }
    function editByte(value) {
      if (other || !file || failed) return;
      const s = value.trim();
      if (!/^[0-9a-f]{1,2}$/i.test(s)) return feedback('Enter a hex byte (00-FF).');
      const byte = parseInt(s, 16);
      modifications.set(cursor, byte);
      id('save').disabled = false;
      feedback('Set ' + address(cursor) + ' = 0x' + hex(byte));
      load(rowOf(cursor));
    }
    editInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') { editByte(editInput.value); editInput.value = ''; panel.focus(); }
    });
    id('save').addEventListener('click', async () => {
      if (!file || !modifications.size) return;
      const buf = new Uint8Array(await file.arrayBuffer());
      for (const [pos, val] of modifications) { if (pos < buf.length) buf[pos] = val; }
      const blob = new Blob([buf], {type: 'application/octet-stream'});
      const url = URL.createObjectURL(blob);
      const a = h('a', {download: file.name || 'modified.bin'});
      a['\x68ref'] = url;
      a.click();
      URL.revokeObjectURL(url);
      feedback('Saved ' + modifications.size + ' modified bytes.');
    });

    function snapshot() {
      if (!file) return {};
      return {position:other ? originalPosition : [anchor,cursor], review:review.snapshot(),
        diff:other && !failed ? comparison.snapshot() : null, anchor, cursor,
        query:query.value, mode:id('mode').value};
    }
    function activate(entry) {
      revision++;
      resetSearch();
      clearCopy();
      file = entry && entry.file;
      const saved = entry && entry.state || {};
      comparison.reset(file);
      review.open(file, saved.review);
      other = null;
      R.clear(rows);
      cells = [];
      R.setText(id('size'), file ? file.size.toLocaleString() + ' bytes' : '');
      if (!file) {
        query.value = '';
        id('workspace').hidden = id('tools').hidden = true;
        status('Open files or drop them here to inspect their bytes.');
        return;
      }
      query.value = saved.query || '';
      id('mode').value = saved.mode || 'hex';
      query.placeholder = id('mode').value === 'text' ? 'Case-sensitive text' : '4D 5A';
      [anchor,cursor] = saved.position || [0,0];
      if (saved.diff) {
        originalPosition = saved.position;
        other = saved.diff.b;
        anchor = saved.anchor;
        cursor = saved.cursor;
        comparison.resume(saved.diff);
      }
      display();
    }
    root.TcpkHexWorkspace = root.TcpkWorkspace.wire(doc, R, {snapshot, activate, layout:() => layout(true)});
    panel.addEventListener('scroll', scroll);
    if (typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(() => layout(false));
      observer.observe(panel);
      observer.observe(head);
    }
    rows.addEventListener('click', e => {
      const byte = e.target.getAttribute('data-byte');
      if (byte !== null) {
        resetSearch();
        select(Number(byte), e.shiftKey, false);
        panel.focus();
      }
    });
    rows.addEventListener('dblclick', e => {
      const byte = e.target.getAttribute('data-byte');
      if (byte !== null && !other) {
        editInput.value = '';
        editInput.focus();
      }
    });
    let editAccum = '';
    panel.addEventListener('keydown', e => {
      if (e.ctrlKey && (e.key === 'PageUp' || e.key === 'PageDown')) return;
      if (!e.ctrlKey && !e.altKey && !e.metaKey && !other && /^[0-9a-fA-F]$/.test(e.key)) {
        e.preventDefault();
        editAccum += e.key;
        if (editAccum.length === 2) { editByte(editAccum); editAccum = ''; navigate(cursor + 1); }
        return;
      }
      editAccum = '';
      const moves = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -width, ArrowDown: width,
        PageUp: -visible() * width, PageDown: visible() * width, Home: -cursor, End: size() - 1 - cursor };
      if (Object.prototype.hasOwnProperty.call(moves, e.key)) {
        e.preventDefault();
        navigate(cursor + moves[e.key], e.shiftKey);
      }
    });
    slider.addEventListener('input', () => { resetSearch(); select(Number(slider.value), false); });
    id('go').addEventListener('click', go);
    id('offset').addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    query.addEventListener('input', resetSearch);
    query.addEventListener('keydown', e => { if (e.key === 'Enter') search(); });
    id('mode').addEventListener('change', () => {
      resetSearch();
      query.placeholder = id('mode').value === 'text' ? 'Case-sensitive text' : '4D 5A';
    });
    id('find').addEventListener('click', search);
    id('stop').addEventListener('click', () => { stop(); status('Search stopped.'); });
  }

  if (typeof module === 'object' && module.exports) module.exports = { parseOffset, pattern, find };
  else wire(root.document, root.TCPKRender);
}(typeof window === 'undefined' ? null : window));
