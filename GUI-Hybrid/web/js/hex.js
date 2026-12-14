/* Local read-only file viewer. The host never receives file contents. */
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
    const field = el('file-hex'), query = id('query'), slider = id('position');
    const status = message => R.setText(el('status-hex'), message);
    let file, base = 0, anchor = 0, cursor = 0, revision = 0, searchId = 0;
    let lastMatch = -1, cells = [], loading = false, totalRows = 0;
    let width = 16, previousHeight = 0;
    const rowOf = n => Math.floor(n / width);
    const rowHeight = () => (head.getBoundingClientRect && head.getBoundingClientRect().height) || 24;
    const visible = () => Math.max(1, Math.floor(panel.clientHeight / rowHeight()) - 1);
    const lastBase = () => Math.max(0, totalRows - ROWS);
    const topRow = () => base + Math.floor(panel.scrollTop / rowHeight());
    const range = () => [Math.min(anchor, cursor), Math.max(anchor, cursor)];

    function header() {
      panel.setAttribute('data-columns', String(width));
      R.replace(head, h('span', { className: 'hex-address' }, 'Offset'),
        Array.from({length: width}, (_, i) => h('span', null, hex(i))),
        h('span', {className: 'hex-ascii'}, 'ASCII'));
    }

    function layout(initial) {
      if (!file || !file.size || (!initial && !panel.clientWidth)) return;
      // Each hex column is 3ch. Measure it with the active font and zoom.
      const sample = head.children[1];
      const ch = sample && sample.getBoundingClientRect && sample.getBoundingClientRect().width / 3;
      const room = ch && panel.clientWidth ? panel.clientWidth / ch : Infinity;
      // The gutter and ASCII padding use 16ch. Each byte needs another 4ch.
      const next = room >= 80 ? 16 : room >= 48 ? 8 : 4;
      const height = rowHeight();
      if (!initial && next === width && height === previousHeight) { scroll(); return; }
      const oldHeight = previousHeight || height;
      const oldTop = base + Math.floor(panel.scrollTop / oldHeight);
      const oldBottom = base + Math.ceil((panel.scrollTop + panel.clientHeight) / oldHeight) - 1;
      const inView = rowOf(cursor) >= oldTop && rowOf(cursor) < oldBottom;
      const focus = initial || loading || inView ? cursor : oldTop * width;
      previousHeight = height;
      width = next;
      totalRows = Math.ceil(file.size / width);
      header();
      panel.scrollLeft = 0;
      load(Math.max(0, rowOf(focus) - (inView ? Math.floor(visible() / 2) : 0)));
    }

    function updateRange() {
      const start = Math.max(0, topRow());
      const end = Math.ceil((panel.scrollTop + panel.clientHeight) / rowHeight()) - 1;
      R.setText(id('range'), address(start * width) + ' - ' +
        address(Math.min(file.size, (base + Math.max(1, end)) * width) - 1));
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
      R.setText(id('selection'), 'Selected ' + address(lo) + (hi === lo ? '' : ' - ' + address(hi)) +
        '  /  ' + (hi - lo + 1).toLocaleString() + (hi === lo ? ' byte' : ' bytes') +
        (pair ? '  /  Value 0x' + hex(pair.value) + ' (' + pair.value + ')' : ''));
    }

    function draw(bytes) {
      const lines = [];
      cells = [];
      for (let i = 0; i < bytes.length; i += width) {
        const start = base * width + i;
        const line = h('div', { className: 'hex-line' }, h('span', { className: 'hex-address' }, hex(start, 8)));
        const ascii = h('span', { className: 'hex-ascii' });
        for (let k = i; k < Math.min(i + width, bytes.length); k++) {
          const pos = base * width + k, value = bytes[k];
          const props = { 'data-byte': String(pos), title: address(pos) };
          const nodes = [h('span', props, hex(value)), h('span', props, printable(value))];
          cells.push({ pos, value, nodes, selected: false });
          line.appendChild(nodes[0]);
          ascii.appendChild(nodes[1]);
        }
        line.appendChild(ascii);
        lines.push(line);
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
        const end = Math.min(file.size, start + width * ROWS);
        const bytes = new Uint8Array(await file.slice(start, end).arrayBuffer());
        if (ticket !== revision) return;
        if (bytes.length !== end - start) throw Error('Incomplete read.');
        const keep = scrolling ? base + panel.scrollTop / rowHeight() : top;
        base = next;
        draw(bytes);
        panel.scrollTop = Math.max(0, (keep - base) * rowHeight());
        updateRange();
      } catch (err) {
        if (ticket === revision) {
          stop();
          id('workspace').hidden = true;
          id('tools').hidden = true;
          status('Cannot read this file. Choose it again. ' + err.message);
        }
      } finally {
        if (ticket === revision) loading = false;
      }
    }

    function scroll() {
      if (!file || !file.size || loading || !panel.clientHeight) return;
      updateRange();
      const top = topRow();
      if ((base > 0 && top - base < 16) ||
          (base < lastBase() && top - base + visible() > ROWS - 16)) load(top, true);
    }

    function select(pos, extend) {
      if (!file || !file.size) return;
      cursor = Math.max(0, Math.min(file.size - 1, pos));
      if (!extend) anchor = cursor;
      const row = rowOf(cursor), top = topRow();
      if (row < base || row >= base + ROWS || loading) {
        load(Math.max(0, row - Math.floor(visible() / 2)));
      } else {
        highlight();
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
        const needle = pattern(query.value, id('mode').value);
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
        if (active()) status(err.message);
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
      try { navigate(parseOffset(id('offset').value, file.size)); }
      catch (err) { status(err.message); }
    }
    field.addEventListener('change', function () {
      const chosen = field.files[0];
      if (!chosen) return;
      resetSearch();
      revision++;
      file = chosen;
      base = cursor = anchor = 0;
      cells = [];
      R.clear(rows);
      id('tools').hidden = id('workspace').hidden = !file.size;
      R.setText(id('size'), file.size.toLocaleString() + ' bytes');
      id('offset').value = '';
      slider.max = String(Math.max(0, file.size - 1));
      slider.value = '0';
      panel.scrollTop = panel.scrollLeft = 0;
      if (!file.size) { status('Empty file.'); return; }
      if (!head.firstChild) header();
      layout(true);
    });
    panel.addEventListener('scroll', scroll);
    if (typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(() => layout(false));
      observer.observe(panel);
      observer.observe(head);
    }
    rows.addEventListener('click', e => {
      const byte = e.target.getAttribute('data-byte');
      if (byte !== null) navigate(Number(byte), e.shiftKey);
    });
    panel.addEventListener('keydown', e => {
      const moves = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -width, ArrowDown: width,
        PageUp: -visible() * width, PageDown: visible() * width, Home: -cursor, End: file.size - 1 - cursor };
      if (Object.prototype.hasOwnProperty.call(moves, e.key)) {
        e.preventDefault();
        navigate(cursor + moves[e.key], e.shiftKey);
      }
    });
    id('first').addEventListener('click', () => navigate(0));
    id('last').addEventListener('click', () => navigate(file.size - 1));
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
