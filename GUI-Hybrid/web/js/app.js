/*
 * TCPK Hybrid GUI - views and state.
 *
 * The render* functions are pure: data in, DOM nodes out, built only through
 * TCPKRender.h, so every host value lands in the page as text. start() wires
 * them to the static page and to the bridge.
 *
 * Browser: window.TCPKApp, started at load. Node (tests): module.exports.
 */
(function (root, factory) {
  'use strict';
  var R = (root && root.TCPKRender) ? root.TCPKRender :
    (typeof require === 'function' ? require('./render.js') : null);
  if (!R) { throw new Error('app.js: render.js must load first'); }
  var graphs = root && root.TcpkGraphs || require('./graphs.js');
  var api = factory(R, graphs);
  if (typeof module === 'object' && module && module.exports) {
    module.exports = api;
  } else {
    root.TCPKApp = api;
    if (root.document && root.TCPKBridge) {
      api._app = api.start(root.document, root.TCPKBridge, root);
    }
  }
}(typeof window !== 'undefined' ? window : this, function (R, graphs) {
  'use strict';

  var h = R.h;
  var str = R.str;
  var hasOwn = Object.prototype.hasOwnProperty;

  // ---------------------------------------------------------------- constants

  var SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  var SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  var REPORT_VIEWS = ['recon', 'sbom', 'hardening', 'signing', 'runtime', 'graph', 'dependencies', 'outdated'];
  var SHORTCUTS = ['target', 'scan', 'triage', 'prove', 'report', 'dashboard', 'logs'];
  var VIEWS = ['dashboard', 'target', 'scan', 'triage', 'prove', 'report', 'logs'].concat(['agent'], REPORT_VIEWS, ['exploits', 'procmon', 'hex', 'asar', 'pcap', 'edit', 'decompile', 'toolbox']);
  var PROFILES = ['Quick', 'Standard', 'Full'];
  var PROC_RE = /^[A-Za-z0-9._ -]{1,128}$/;
  var CTRL_RE = /[\u0000-\u001f\u007f]/;
  var SCAN_STATES = ['idle', 'starting', 'running', 'pausing', 'paused', 'cancelling', 'cancelled', 'done', 'failed'];
  var ACTIVE_STATES = ['starting', 'running', 'pausing', 'paused', 'cancelling'];
  var STATE_LABEL = {
    idle: 'Idle', starting: 'Starting', running: 'Running', pausing: 'Pausing after this check',
    paused: 'Paused', cancelling: 'Cancelling...', cancelled: 'Cancelled',
    done: 'Done', failed: 'Failed'
  };
  // Category and CVSS are worked out by the host in the background after a run is loaded.
  // cancelled is page-only: the host stopped that work because a new scan started.
  var ENRICH_STATES = ['off', 'pending', 'ready', 'failed', 'cancelled'];
  var FEED_MAX = 500;
  var LATE_MAX = 20;
  var LOG_MAX = 2000;
  var TABLE_MAX = 2000;
  var THEME_KEY = 'tcpk-hybrid-theme';
  var SORT_KEYS = {
    severity: { field: 'severity', dir: 'desc' },
    confidence: { field: 'confidence', dir: 'desc' },
    rule: { field: 'ruleId', dir: 'asc' },
    title: { field: 'title', dir: 'asc' },
    file: { field: 'file', dir: 'asc' }
  };
  var FORMATS = [
    { fmt: 'html', label: 'HTML report', file: 'index.html' },
    { fmt: 'intel', label: 'Intel report', file: 'intel.html' },
    { fmt: 'markdown', label: 'Markdown', file: 'report.md' },
    { fmt: 'excel', label: 'Excel', file: 'report.xlsx' },
    { fmt: 'sarif', label: 'SARIF', file: 'report.sarif' },
    { fmt: 'json', label: 'Findings JSON', file: 'findings.json' }
  ];
  var CONFIRMED_SOURCE = {
    '(IL)': 'shown by analysis of the compiled IL code',
    '(dynamic)': 'observed while the target was running',
    '(exploit)': 'shown by a proof step in an earlier run',
    '(OSV)': 'the component version matches an OSV advisory',
    '(NVD)': 'the component version matches an NVD record',
    '(LLM)': 'judged by an LLM review of the code; check it by hand'
  };

  // ---------------------------------------------------------------- pure helpers

  function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

  function num(v) { return (typeof v === 'number' && isFinite(v)) ? v : null; }

  function asArray(v) {
    if (Array.isArray(v)) { return v; }
    if (v === null || v === undefined || v === '') { return []; }
    return [v];
  }

  function toIndex(v) {
    var n = num(v);
    return (n !== null && n >= 0 && Math.floor(n) === n) ? n : null;
  }

  function normSev(s) {
    var u = str(s).toUpperCase();
    return hasOwn.call(SEV_RANK, u) ? u : null;
  }

  // Class names come from a fixed set, never from data.
  function sevClass(s) {
    var n = normSev(s);
    return n ? 'sev sev-' + n.toLowerCase() : 'sev sev-unknown';
  }

  function sevBadge(s) {
    return h('span', { className: sevClass(s) }, str(s) || '?');
  }

  function confRank(c) {
    var s = str(c);
    if (/^Confirmed/.test(s)) { return 5; }
    if (s === 'Inferred') { return 4; }
    if (/^Uncertain/.test(s)) { return 3; }
    if (s === 'Unverified') { return 2; }
    if (/^Likely-FP/.test(s)) { return 1; }
    if (s === 'Skipped') { return 0; }
    return -1;
  }

  function confidenceMeaning(c) {
    var s = str(c);
    var m = /^(Confirmed|Likely-FP|Uncertain)\s*(\(.*\))?$/.exec(s);
    var src = (m && m[2] && hasOwn.call(CONFIRMED_SOURCE, m[2])) ? CONFIRMED_SOURCE[m[2]] : '';
    if (m && m[1] === 'Confirmed') {
      return 'Confirmed: the check observed this on the target.' + (src ? ' Source: ' + src + '.' : '');
    }
    if (s === 'Inferred') {
      return 'Inferred: derived from other facts, not observed directly. Check it by hand before you rely on it.';
    }
    if (s === 'Unverified') {
      return 'Unverified: the check could neither confirm nor rule this out.';
    }
    if (s === 'Skipped') {
      return 'Skipped: the check did not run for this item, so nothing was tested.';
    }
    if (m && m[1] === 'Likely-FP') {
      return 'Likely false positive: a later verification stage judged this probably not real.' + (m[2] ? ' Stage: ' + m[2] + '.' : '');
    }
    if (m && m[1] === 'Uncertain') {
      return 'Uncertain: a review stage could not decide either way. Treat it as unverified.';
    }
    if (!s) { return 'No grade recorded. Treat it as unverified.'; }
    return 'Unknown grade. Treat it as unverified.';
  }

  function fmtDuration(sec) {
    var n = num(sec);
    if (n === null || n < 0) { return '-'; }
    n = Math.floor(n);
    var hh = Math.floor(n / 3600);
    var mm = Math.floor((n % 3600) / 60);
    var ss = n % 60;
    var two = function (x) { return x < 10 ? '0' + x : String(x); };
    if (hh > 0) { return hh + ':' + two(mm) + ':' + two(ss); }
    return mm + ':' + two(ss);
  }

  function cvssScore(v) {
    if (isObj(v)) { return num(v.score); }
    return num(v);
  }

  function zeroCounts() {
    return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  }

  function countBySeverity(list) {
    var c = zeroCounts();
    for (var i = 0; i < list.length; i++) {
      var s = normSev(list[i] && list[i].severity);
      if (s) { c[s] += 1; }
    }
    return c;
  }

  // filters: { sev: [], cat: [], conf: [] }; needle lower case; extra = text
  // from a loaded detail (evidence) when the summary has none.
  function matchesFilters(f, filters, needle, extra) {
    if (filters.sev.length && filters.sev.indexOf(normSev(f.severity) || '') < 0) { return false; }
    if (filters.conf.length && filters.conf.indexOf(str(f.confidence)) < 0) { return false; }
    if (filters.cat.length) {
      var cats = asArray(f.category);
      var hit = false;
      for (var i = 0; i < cats.length; i++) {
        if (filters.cat.indexOf(str(cats[i])) >= 0) { hit = true; break; }
      }
      if (!hit) { return false; }
    }
    if (needle) {
      var hay = [str(f.title), str(f.ruleId), str(f.file), str(f.evidence), str(extra)].join('\n').toLowerCase();
      if (hay.indexOf(needle) < 0) { return false; }
    }
    return true;
  }

  function compareBy(key) {
    var spec = SORT_KEYS[key] || SORT_KEYS.severity;
    return function (a, b) {
      if (spec.field === 'severity') {
        var sa = normSev(a.severity), sb = normSev(b.severity);
        return (sa ? SEV_RANK[sa] : -1) - (sb ? SEV_RANK[sb] : -1);
      }
      if (spec.field === 'confidence') {
        var d = confRank(a.confidence) - confRank(b.confidence);
        return d !== 0 ? d : str(a.confidence).localeCompare(str(b.confidence));
      }
      return str(a[spec.field]).toLowerCase().localeCompare(str(b[spec.field]).toLowerCase());
    };
  }

  // Stable sort; ties keep findings.json order.
  function sortFindings(list, key, dir) {
    var cmp = compareBy(key);
    var sign = dir === 'desc' ? -1 : 1;
    var copy = list.slice();
    copy.sort(function (a, b) {
      var r = cmp(a, b) * sign;
      if (r !== 0) { return r; }
      return (toIndex(a.index) || 0) - (toIndex(b.index) || 0);
    });
    return copy;
  }

  function slowText(d) {
    if (!isObj(d)) { return '-'; }
    var parts = [];
    if (str(d.file)) { parts.push(str(d.file)); }
    if (str(d.check)) { parts.push('in ' + str(d.check)); }
    var extra = [];
    if (num(d.seconds) !== null) { extra.push(num(d.seconds) + ' s'); } else if (str(d.seconds)) { extra.push(str(d.seconds) + ' s'); }
    if (str(d.progress)) { extra.push(str(d.progress)); }
    var out = parts.join(' ');
    if (extra.length) { out += (out ? ' ' : '') + '(' + extra.join(', ') + ')'; }
    return out || '-';
  }

  // The compact lists of an 'enriched' event (see ConvertTo-HybridEnrichPatch on the host):
  // names = category names, cats = per finding indexes into names joined by ',', findings
  // joined by ';', scores = per finding a number or nothing, joined by ';'. Returns
  // { cat: [[name...]...], cvss: [number|null...] } with count entries, or null when
  // anything does not fit.
  var SCORE_RE = /^-?\d{1,4}(\.\d{1,17})?([eE][+-]?\d{1,3})?$/;

  function decodeEnrichPatch(d, count) {
    if (!isObj(d) || !Array.isArray(d.names) || typeof d.cats !== 'string' || typeof d.scores !== 'string') { return null; }
    var names = d.names;
    var cats = d.cats.split(';');
    var scores = d.scores.split(';');
    if (cats.length !== count || scores.length !== count) { return null; }
    var outCat = [];
    var outScore = [];
    for (var i = 0; i < count; i++) {
      var list = [];
      if (cats[i] !== '') {
        var ids = cats[i].split(',');
        for (var j = 0; j < ids.length; j++) {
          if (!/^\d{1,6}$/.test(ids[j])) { return null; }
          var k = parseInt(ids[j], 10);
          if (k >= names.length || typeof names[k] !== 'string') { return null; }
          list.push(names[k]);
        }
      }
      outCat.push(list);
      var n = SCORE_RE.test(scores[i]) ? Number(scores[i]) : null;
      outScore.push((n !== null && isFinite(n)) ? n : null);
    }
    return { cat: outCat, cvss: outScore };
  }

  function errText(err) {
    var t = (err && typeof err.message === 'string') ? err.message : str(err);
    return t.length > 1000 ? t.slice(0, 1000) + '...' : t;
  }

  // ---------------------------------------------------------------- pure renderers

  function renderFindingRow(f, opts) {
    opts = opts || {};
    var idx = toIndex(f.index);
    var tr = h('tr', {
      className: opts.selected ? 'frow selected' : 'frow',
      tabIndex: opts.selected ? 0 : -1,
      'aria-selected': opts.selected ? 'true' : 'false',
      'data-index': idx === null ? '' : String(idx)
    },
      h('td', { className: 'c-sev' }, sevBadge(f.severity)),
      h('td', { className: 'c-conf' }, str(f.confidence)),
      h('td', { className: 'c-rule mono' }, str(f.ruleId)),
      h('td', { className: 'c-title', title: str(f.title) }, str(f.title)),
      h('td', { className: 'c-file mono', title: str(f.file) }, str(f.file).split(/[\\/]/).pop()));
    if (typeof opts.onClick === 'function') {
      tr.addEventListener('click', function () { opts.onClick(idx); });
    }
    if (typeof opts.onKeyDown === 'function') {
      tr.addEventListener('keydown', function (e) { opts.onKeyDown(e, idx); });
    }
    return tr;
  }

  function kv(label, value) {
    return [h('dt', null, label), h('dd', null, value)];
  }

  function block(label, value, pre) {
    var t = str(value);
    return h('div', { className: 'block' },
      h('h4', null, label),
      t ? (pre ? h('pre', { className: 'pre mono' }, t) : h('p', { className: 'para' }, t))
        : h('p', { className: 'muted' }, 'Not recorded.'));
  }

  function renderCvss(c) {
    if (!isObj(c)) { return h('span', { className: 'muted' }, 'Not scored'); }
    var score = num(c.score);
    return h('div', { className: 'cvss' },
      h('div', null, h('strong', null, score !== null ? score.toFixed(1) : (str(c.score) || '-')), ' ', str(c.rating)),
      str(c.assurance) ? h('div', null, 'Assurance: ' + str(c.assurance)) : null,
      str(c.vector) ? h('div', null, h('code', { className: 'mono wrap-any' }, str(c.vector))) : null);
  }

  // What the detail shows for category and CVSS: the values when they are known, else a
  // note. opts.enrich (the page's state for the run) wins over a detail that still says
  // pending, so a stopped or failed run does not show "pending" forever.
  function enrichNote(d, pageState) {
    var st = str(d.enrichment);
    if (st === 'pending' && (pageState === 'failed' || pageState === 'cancelled')) { st = pageState; }
    if (st === 'pending') { return 'Pending: still being worked out'; }
    if (st === 'failed') { return 'Not available: it could not be worked out'; }
    if (st === 'cancelled') { return 'Not worked out: stopped when a new scan started'; }
    return null;
  }

  // True when a finding's own text points to obfuscated or packed content. A UI affordance
  // for the Deobfuscate button, not a claim on the finding; Explain stays available regardless.
  var OBFUS_RE = /obfuscat|packer|packed|confuser|dotfuscat|smartassembly|anti.?decompil|control.?flow.?flat|name.?mangl/i;
  function hasObfuscation(d) {
    if (!isObj(d)) { return false; }
    var parts = [str(d.ruleId), str(d.title), str(d.description), str(d.evidence)]
      .concat(asArray(d.category).map(str));
    return OBFUS_RE.test(parts.join(' '));
  }

  function renderDetail(d, opts) {
    opts = opts || {};
    if (!isObj(d)) { return h('p', { className: 'muted' }, 'No detail.'); }
    var affected = asArray(d.affected);
    var cwe = asArray(d.cwe);
    var cats = asArray(d.category);
    var note = enrichNote(d, opts.enrich);
    var proveBtn = null;
    if (typeof opts.onProve === 'function') {
      proveBtn = h('button', { type: 'button', className: 'btn' }, 'Manual verification steps');
      proveBtn.addEventListener('click', function () { opts.onProve(); });
    }
    // opts.ai: state per command, { busy, text }. opts.onAi(cmd, button) starts one.
    var aiCmds = [['explainFinding', 'Explain', 'AI explanation'], ['narrateFinding', 'Attack narrative', 'AI attack narrative'],
      ['remediateFinding', 'Remediate', 'AI remediation advice']];
    if (hasObfuscation(d)) { aiCmds.push(['deobfuscateFinding', 'Deobfuscate', 'AI deobfuscation hints']); }
    var aiParts = aiCmds.map(function (a) {
      var st = (opts.ai && opts.ai[a[0]]) || {};
      var btn = null;
      if (typeof opts.onAi === 'function') {
        btn = h('button', { type: 'button', className: 'btn' }, st.busy ? 'Working...' : a[1]);
        btn.disabled = !!st.busy;
        btn.addEventListener('click', function () { opts.onAi(a[0], btn); });
      }
      return { btn: btn, block: st.text ? h('div', { className: 'block' }, h('h4', null, a[2]), h('p', { className: 'para' }, st.text)) : null };
    });
    return h('div', { className: 'detail' },
      h('h3', { className: 'detail-title' }, str(d.title) || '(no title)'),
      h('dl', { className: 'kv' },
        kv('Severity', sevBadge(d.severity)),
        kv('Confidence', str(d.confidence) || '-'),
        kv('Rule', h('code', { className: 'mono' }, str(d.ruleId))),
        kv('CWE', cwe.length ? cwe.map(str).join(', ') : '-'),
        kv('Category', note ? h('span', { className: 'muted' }, note) : (cats.length ? cats.map(str).join(', ') : '-')),
        kv('CVSS', note ? h('span', { className: 'muted' }, note) : renderCvss(d.cvss)),
        kv('File', h('code', { className: 'mono wrap-any' }, str(d.file) || '-')),
        kv('Module', str(d.module) || '-'),
        kv('Origin', str(d.origin) || '-'),
        str(d.subject) ? kv('Subject', str(d.subject)) : null),
      affected.length ? h('div', { className: 'block' },
        h('h4', null, 'Affected (' + affected.length + ')'),
        h('ul', { className: 'affected mono' }, affected.slice(0, 500).map(function (a) { return h('li', null, str(a)); })),
        affected.length > 500 ? h('p', { className: 'muted' }, (affected.length - 500) + ' more not shown') : null) : null,
      block('Description', d.description),
      block('Evidence', d.evidence, true),
      block('Impact', d.impact),
      block('Fix', d.fix),
      block('Attribution basis', d.attributionBasis),
      aiParts.map(function (p) { return p.block; }),
      h('div', { className: 'row' }, proveBtn, aiParts.map(function (p) { return p.btn; })));
  }

  function renderProve(d, opts) {
    opts = opts || {};
    if (!isObj(d)) { return h('p', { className: 'muted' }, 'No finding selected.'); }
    var hint = str(d.verifyHint);
    var hintNodes;
    if (hint) {
      var pre = h('pre', { className: 'pre mono hint' }, hint);
      var status = h('span', { className: 'muted', role: 'status' });
      var copy = h('button', { type: 'button', className: 'btn' }, 'Copy steps');
      if (typeof opts.onCopy === 'function') {
        copy.addEventListener('click', function () { opts.onCopy(hint, status, pre); });
      }
      hintNodes = [pre, h('div', { className: 'row' }, copy, status)];
    } else {
      hintNodes = h('p', { className: 'muted' }, 'No manual verification steps are recorded for this rule.');
    }
    return h('div', { className: 'prove' },
      h('h3', null, str(d.title) || '(no title)'),
      h('p', null, sevBadge(d.severity), ' ', h('code', { className: 'mono' }, str(d.ruleId)),
        ' ', h('span', { className: 'mono wrap-any' }, str(d.file))),
      h('h4', null, 'What the grade means'),
      h('p', null, confidenceMeaning(d.confidence)),
      h('h4', null, 'Attribution basis'),
      h('p', { className: 'para' }, str(d.attributionBasis) || 'Not recorded.'),
      h('h4', null, 'Manual verification steps'),
      hintNodes,
      h('h4', null, 'Evidence'),
      str(d.evidence) ? h('pre', { className: 'pre mono' }, str(d.evidence)) : h('p', { className: 'muted' }, 'Not recorded.'));
  }

  function renderFeedItem(f) {
    f = isObj(f) ? f : {};
    return h('li', { className: 'feed-item' },
      sevBadge(f.severity), ' ',
      h('span', { className: 'muted' }, str(f.confidence)), ' ',
      h('code', { className: 'mono' }, str(f.ruleId)), ' ',
      h('span', { className: 'feed-title' }, str(f.title)));
  }

  function renderLogLine(line) {
    return h('div', { className: 'log-line' }, str(line));
  }


  function renderChip(label, count, pressed, onToggle, kind) {
    var cls = 'chip' + (kind ? ' ' + kind : '');
    var b = h('button', { type: 'button', className: cls, 'aria-pressed': pressed ? 'true' : 'false' },
      str(label), count !== null && count !== undefined ? h('span', { className: 'chip-n' }, String(count)) : null);
    if (typeof onToggle === 'function') {
      b.addEventListener('click', function () { onToggle(label); });
    }
    return b;
  }

  function renderCountTiles(counts) {
    return SEVERITIES.map(function (s) {
      var n = (counts && num(counts[s]) !== null) ? counts[s] : 0;
      return h('div', { className: 'tile tile-' + s.toLowerCase() },
        h('span', { className: 'tile-n' }, String(n)),
        h('span', { className: 'tile-l' }, s.charAt(0) + s.slice(1).toLowerCase()));
    });
  }

  function renderFormatRow(spec, availability, onExport) {
    var b = h('button', { type: 'button', className: 'btn', 'aria-label': 'Export ' + spec.label }, 'Export');
    if (typeof onExport === 'function') {
      b.addEventListener('click', function () { onExport(spec.fmt); });
    }
    return h('tr', { 'data-fmt': spec.fmt },
      h('td', null, spec.label),
      h('td', { className: 'mono' }, spec.file),
      h('td', { className: 'wrap-any' }, str(availability)),
      h('td', null, b));
  }

  // ---------------------------------------------------------------- app wiring

  // Display only selected columns from saved artifacts. Report data is untrusted.
  function reportTable(view, data) {
    function value(x) {
      if (Array.isArray(x)) { return x.map(value).join(', '); }
      return x == null || typeof x === 'object' ? '' : String(x);
    }
    function records(list, keys, headers, caption) {
      if (!Array.isArray(list) || !list.every(isObj)) { throw new Error('Invalid report rows.'); }
      return { headers: headers, caption: caption || '', rows: list.map(function (r) {
        return keys.map(function (key) { return value(r[key]); });
      }) };
    }
    if (view === 'recon') {
      if (!isObj(data) || !data.Name) { throw new Error('Expected profile.json.'); }
      var rows = [];
      function add(label, v) { var s = value(v); if (s !== '') { rows.push([label, s]); } }
      function addEach(label, arr, fmt) {
        if (!Array.isArray(arr)) { return; }
        arr.forEach(function (item) {
          var s = fmt ? fmt(item) : value(item);
          if (s !== '') { rows.push([label, s]); }
        });
      }
      function title(c) { return isObj(c) ? value(c.Title) : value(c); }
      ['Name','Version','Publisher','Architecture','AppType','Runtime','RuntimeDetail',
        'UiFrameworks','MainExecutable','PackageFullName','InstallPath'].forEach(function (key) { add(key, data[key]); });
      var sig = data.Signature;
      add('Signature', sig && sig.Status);
      add('Signer', sig && sig.Subject);
      add('Cert thumbprint', sig && sig.Thumbprint);
      add('Cert expires', sig && (sig.Expires || sig.NotAfter));
      add('Cert issuer', sig && sig.Issuer);
      add('Privilege model', data.PrivilegeModel);
      if (isObj(data.Counts)) {
        Object.keys(data.Counts).forEach(function (k) {
          var n = data.Counts[k];
          if (n != null && n !== '') { rows.push(['Count ' + k, String(n)]); }
        });
      }
      addEach('Endpoint', data.Endpoints, function (e) {
        return isObj(e) ? ((e.Host ? e.Host + ' ' : '') + value(e.Detail)).trim() : value(e);
      });
      addEach('Port', data.ListeningPorts, function (p) {
        return isObj(p) ? (value(p.Proto) + ' ' + value(p.Endpoint) + (p.Scope ? ' (' + value(p.Scope) + ')' : '')).trim() : value(p);
      });
      addEach('Update URL', data.UpdateUrls);
      addEach('Non-prod endpoint', data.NonProdEndpoints);
      addEach('COM server', data.ComServers, title);
      addEach('Named pipe', data.NamedPipes, title);
      addEach('URI handler', data.ProtocolHandlers, title);
      addEach('File association', data.FileAssociations, title);
      addEach('SDK', data.ThirdPartySdks);
      addEach('TLS', data.TlsPosture);
      var strings = data._strings;
      if (isObj(strings)) {
        addEach('URL', strings.Urls);
        addEach('File path', strings.FilePaths);
        addEach('Registry key', strings.RegistryKeys);
        addEach('IP address', strings.IpAddresses);
        addEach('Email', strings.Emails);
        addEach('Command', strings.Commands);
        addEach('Interesting', strings.Interesting);
      }
      return { headers: ['Property','Value'], rows: rows, caption: 'Recon profile and attack surface recorded at scan time' };
    }
    if (view === 'sbom') {
      if (!Array.isArray(data.components)) { throw new Error('Expected a CycloneDX component list.'); }
      var inventory = records(data.components, ['name','version','publisher','type'], ['Component','Version','Publisher','Type']);
      inventory.headers.push('SHA-256');
      data.components.forEach(function (c, i) {
        var hash = Array.isArray(c.hashes) && c.hashes.find(function (item) { return item && item.alg === 'SHA-256'; });
        inventory.rows[i].push(hash ? value(hash.content) : '');
      });
      inventory.cellClass = function (val, col) {
        if (col === 4) { return val ? 'cell-pass' : 'cell-fail'; }
        return '';
      };
      return inventory;
    }
    if (view === 'dependencies') return graphs.table(graphs.build(data));
    if (view === 'runtime') {
      var procName = value(data.processAttached);
      var hasPid = Number.isSafeInteger(data.attachedPid) && data.attachedPid > 0;
      var processLabel = hasPid ? (procName ? procName + ' / ' : '') + 'PID ' + data.attachedPid :
        (procName ? procName + ' (attachment unconfirmed)' : 'none attached');
      var elevation = data.elevated === true ? 'Elevated' : data.elevated === false ? 'Non-elevated' : 'Elevation unknown';
      var online = data.onlineCve === true ? 'Online CVE enabled' : data.onlineCve === false ? 'Offline' : 'CVE setting unknown';
      return records(data.checks, ['name','status','count','durationMs'], ['Check','Status','Records','Time (ms)'],
        'Recorded scan coverage. Process: ' + processLabel + ' / Profile: ' + value(data.scanProfile) +
          ' / ' + elevation + ' / ' + online);
    }
    var list = Array.isArray(data) ? data : [data];
    if (list.some(function (item) { return !item || !item.DLL; })) { throw new Error('Expected a binary matrix.'); }
    if (view === 'signing') {
      var st = records(list, ['DLL','Status','Signer','Expires','Thumbprint'], ['File','Status','Signer','Expires','Thumbprint']);
      st.cellClass = function (val, col) {
        if (col !== 1) { return ''; }
        if (val === 'SIGNED' || val === 'CATALOG') { return 'cell-pass'; }
        if (val === 'EXPIRED-TS') { return 'cell-warn'; }
        if (val === 'EXPIRED' || val === 'UNSIGNED' || val === 'TAMPERED' || val === 'UNTRUSTED') { return 'cell-fail'; }
        return 'cell-dim';
      };
      return st;
    }
    var ht = records(list, ['DLL','Arch','ASLR','DEP','CFG','XFG','GS','Status'], ['File','Arch','ASLR','DEP','CFG','XFG','GS','Status']);
    ht.cellClass = function (val, col) {
      if (col >= 2 && col <= 6) {   // ASLR, DEP, CFG, XFG, GS
        if (val === 'YES') { return 'cell-pass'; }
        if (val === 'NO') { return 'cell-fail'; }
        return 'cell-dim';          // N/A (e.g. XFG when CFG is off)
      }
      if (col === 7) {
        if (val === 'HARDENED') { return 'cell-pass'; }
        if (val === 'WEAK') { return 'cell-fail'; }
        if (val === 'PARTIAL') { return 'cell-warn'; }
      }
      return '';
    };
    return ht;
  }

  // One row per package version, from the findings of the loaded run.
  function outdatedTable(findings, online, notes) {
    var packages = new Map();
    findings.forEach(function (f) {
      var rule = /^deps\.nuget-(outdated|deprecated)$/.exec(str(f.ruleId));
      var runtime = f.ruleId === 'electron.outdated-runtime';
      if (!rule && !runtime) { return; }
      var ev = str(f.evidence);
      var old = /^nuget\.org: (\S+) (\S+) shipped; latest stable (\S+); newest \S+ (\S+); (\d+) major/.exec(ev);
      var dep = /^nuget\.org: (\S+) (\S+) deprecated; reasons: ([^;]*)/.exec(ev);
      var electron = runtime && /Electron (\S+)/.exec(str(f.title));
      var latest = electron && /electron latest=([^,\s]+)/.exec(ev);
      var m = old || dep;
      var name = m ? m[1] : electron ? 'Electron' : str(f.title);
      var version = m ? m[2] : electron ? electron[1] : '';
      var file = str(f.file).split(/[\\/]/).pop();
      var key = JSON.stringify([name.toLowerCase(), version, file]);
      var p = packages.get(key);
      if (!p) { packages.set(key, p = { name: name, version: version, file: file, status: [], behind: 0, index: f.index, confidence: str(f.confidence) }); }
      if (old) { p.latest = old[3]; p.same = old[4] === 'none' ? '' : old[4]; p.behind = Number(old[5]); p.index = f.index; }
      if (latest) { p.latest = latest[1]; }
      p.status.push(dep ? 'Deprecated (' + dep[3].trim() + ')' : rule && rule[1] === 'deprecated' ? 'Deprecated' : 'Outdated');
    });
    var rows = Array.from(packages.values()).sort(function (a, b) {
      return b.behind - a.behind || a.name.localeCompare(b.name);
    }).map(function (p) {
      var row = [p.name, p.version, p.latest || '', p.same || '', p.behind ? String(p.behind) : '', p.status.sort().reverse().join(', '), p.confidence, p.file];
      row.index = p.index;
      return row;
    });
    var checks = (Array.isArray(notes) ? notes : []).map(function (note) {
      var n = /checked (\d+) of (\d+)/.exec(str(note));
      return n ? (/deprecation/i.test(note) ? 'Deprecation' : 'Version') + ' check: ' + n[1] + ' of ' + n[2] + ' packages.' : str(note);
    });
    var coverage = checks.length ? checks.join(' ') :
      online === false ? 'Offline scan: NuGet packages were not checked.' : 'NuGet check coverage was not recorded.';
    return { headers: ['Package', 'Shipped', 'Latest', 'Newest in same major', 'Majors behind', 'Status', 'Confidence', 'File'], rows: rows,
      caption: coverage + (rows.length ? ' Select a package to open it in Triage.' : ' No outdated packages recorded.') };
  }

  function renderInventory(box, table, source, state, open) {
    var search = h('input', { type: 'search', placeholder: 'Filter rows', 'aria-label': 'Filter rows' });
    var prev = h('button', { type: 'button', className: 'btn' }, 'Previous');
    var next = h('button', { type: 'button', className: 'btn' }, 'Next');
    var status = h('span', { className: 'muted', role: 'status' });
    var body = h('tbody');
    var offset = 0;
    var rows = table.rows;
    function paint() {
      state.query = search.value;
      state.offset = offset;
      var end = Math.min(rows.length, offset + 50);
      R.setText(status, rows.length ? (offset + 1) + '-' + end + ' of ' + rows.length : 'No matching rows');
      prev.disabled = offset === 0;
      next.disabled = end >= rows.length;
      var cc = table.cellClass;
      R.replace(body, rows.slice(offset, end).map(function (row) {
        return h('tr', null, row.map(function (cell, i) {
          var cls = cc ? cc(cell, i) : '';
          if (i || !open) { return h('td', { className: cls || undefined }, cell || '-'); }
          var link = h('button', { type: 'button', className: 'preview-link', title: cell }, cell);
          link.addEventListener('click', function () { open(row.index); });
          return h('td', { className: cls || undefined }, link);
        }));
      }));
    }
    function filter(start) {
      var needle = search.value.trim().toLowerCase();
      rows = table.rows.filter(function (row) { return row.join(' ').toLowerCase().indexOf(needle) >= 0; });
      offset = start < rows.length ? start : 0;
      paint();
    }
    search.addEventListener('input', function () { filter(0); });
    prev.addEventListener('click', function () { offset -= 50; paint(); });
    next.addEventListener('click', function () { offset += 50; paint(); });
    R.replace(box, h('strong', { className: 'wrap-any' }, source),
      table.caption ? h('p', { className: 'muted wrap-any' }, table.caption) : null,
      h('div', { className: 'row wrap' }, search, status, prev, next),
      h('div', { className: 'matrix' }, h('table', null,
        h('thead', null, h('tr', null, table.headers.map(function (label) { return h('th', null, label); }))), body)));
    search.value = state.query || '';
    filter(state.offset || 0);
    return search;
  }

  // Local previews read bounded slices. No file contents cross the host bridge.
  function previewBytes(kind, bytes) {
    var view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    function hex(n, width) { return n.toString(16).padStart(width, '0'); }
    var out = [];
    if (kind === 'pcap') {
      if (bytes.length < 24) { throw new Error('Incomplete capture header.'); }
      var magic = hex(view.getUint32(0), 8);
      var ng = magic === '0a0d0d0a';
      var order = ng ? hex(view.getUint32(8), 8) : magic;
      if (ng ? (bytes.length < 28 || !/^(1a2b3c4d|4d3c2b1a)$/.test(order)) :
          !/^(a1b2c3d4|d4c3b2a1|a1b23c4d|4d3cb2a1)$/.test(order)) { throw new Error('Invalid capture header.'); }
      var le = /^(4d3c2b1a|d4c3b2a1|4d3cb2a1)$/.test(order);
      var pos = ng ? 12 : 4;
      out.push(ng ? 'PCAPNG' : 'PCAP', 'Version ' + view.getUint16(pos, le) + '.' + view.getUint16(pos + 2, le),
        le ? 'Little endian' : 'Big endian');
      if (!ng) { out.push('Snapshot length ' + view.getUint32(16, le), 'Link type ' + view.getUint16(le ? 20 : 22, le)); }
      return out.join('\n');
    }
    if (kind === 'asar') {
      if (bytes.length < 16) { throw new Error('File too small for an ASAR archive.'); }
      var hdr0 = view.getUint32(0, true);
      if (hdr0 !== 4) { throw new Error('Not an ASAR archive (expected header 4, got ' + hdr0 + ').'); }
      var length = view.getUint32(12, true);
      if (length > bytes.length - 16) { throw new Error('ASAR index truncated (header claims ' + length + ' bytes, file has ' + (bytes.length - 16) + ').'); }
      var index = JSON.parse(new TextDecoder().decode(bytes.subarray(16, 16 + length)));
      var budget = 5000;
      function walk(tree, prefix, depth) {
        if (!isObj(tree) || depth > 48) { throw new Error('Invalid or deeply nested ASAR index.'); }
        var keys = Object.keys(tree);
        for (var j = 0; j < keys.length; j++) {
          if (budget <= 0) { return; }
          budget--;
          var item = tree[keys[j]];
          var path = (prefix + keys[j]).slice(0, 512);
          if (item && item.files) { walk(item.files, path + '/', depth + 1); }
          else { out.push(path); }
        }
      }
      walk(index.files, '', 0);
      if (!budget) { out.push('Display limited to 5,000 entries.'); }
      return out.join('\n') || 'Empty archive';
    }
    throw new Error('Unknown preview type.');
  }

  function wireLocalFiles(doc, copy) {
    var readers = {};
    var draft = doc.getElementById('json-draft');
    var note = doc.getElementById('status-edit');
    ['pcap','asar','edit'].forEach(function (kind) {
      var field = doc.getElementById('file-' + kind);
      var status = doc.getElementById('status-' + kind);
      var output = doc.getElementById('output-' + kind);
      var limit = { pcap: 28, edit: 1048576 }[kind];
      var version = 0;
      var button = doc.getElementById('copy-' + kind);
      var copied = doc.getElementById('copy-status-' + kind);
      if (button) button.addEventListener('click', function () { copy(output.textContent, copied, output); });
      field.addEventListener('change', function () { readers[kind](field.files); });
      readers[kind] = function (files) {
        var file = files[0];
        if (!file) return;
        var ticket = ++version;
        field.value = '';
        if (output) {
          button.hidden = output.hidden = true;
          R.clear(output);
          R.setText(copied, '');
        }
        if (files.length !== 1) { R.setText(status, 'Open one file at a time.'); return; }
        if (kind === 'edit' && file.size > limit) { R.setText(status, 'File exceeds 1 MiB.'); return; }
        var before = draft.value;
        R.setText(status, 'Reading local preview...');
        var readPromise;
        if (kind === 'asar') {
          readPromise = file.slice(0, 16).arrayBuffer().then(function (hdrBuf) {
            if (ticket !== version) return;
            var hdr = new DataView(hdrBuf);
            if (hdrBuf.byteLength < 16) throw new Error('File too small for an ASAR archive.');
            if (hdr.getUint32(0, true) !== 4) throw new Error('Not an ASAR archive (expected header 4, got ' + hdr.getUint32(0, true) + ').');
            var idxLen = hdr.getUint32(12, true);
            return file.slice(0, 16 + idxLen).arrayBuffer();
          }).then(function (buf) {
            if (!buf || ticket !== version) return;
            R.setText(output, previewBytes(kind, new Uint8Array(buf)));
            button.hidden = output.hidden = false;
            R.setText(status, file.name + ' / ' + file.size + ' bytes');
          });
        } else {
          readPromise = file.slice(0, limit).arrayBuffer().then(function (buf) {
            if (ticket !== version) { return; }
            if (kind === 'edit') {
              var text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
              JSON.parse(text);
              if (draft.value !== before || before) {
                field.value = '';
                R.setText(status, 'Existing draft retained. Clear it before opening another file.');
                return;
              }
              draft.value = text;
            } else {
              R.setText(output, previewBytes(kind, new Uint8Array(buf)));
              button.hidden = output.hidden = false;
            }
            R.setText(status, file.name + ' / ' + file.size + ' bytes');
          });
        }
        readPromise.catch(function (err) {
          if (ticket === version) { R.setText(status, 'Preview unavailable. ' + errText(err)); }
        });
      };
    });
    draft.addEventListener('input', function () { R.setText(note, 'Unsaved draft'); });
    doc.getElementById('format-json').addEventListener('click', function () {
      try {
        if (draft.value.length > 1048576) { throw new Error('Draft exceeds the size limit.'); }
        draft.value = JSON.stringify(JSON.parse(draft.value), null, 2);
        R.setText(note, 'Valid JSON. Draft formatted.');
      } catch (err) { R.setText(note, errText(err)); }
    });
    doc.getElementById('select-json').addEventListener('click', function () { draft.select(); });
    return readers;
  }

  function start(doc, bridge, win) {
    win = win || {};

    function byId(id) {
      var e = doc.getElementById(id);
      if (!e) { throw new Error('index.html has no element #' + id); }
      return e;
    }

    function now() { return Date.now(); }

    function freshScan() {
      return {
        state: 'idle', run: null, outDir: null, target: null,
        done: 0, total: 0, percent: 0, phase: 'checks', currentCheck: '',
        elapsed: null, elapsedAt: 0, eta: null, active: null, cpu: null, ram: null, peak: null,
        counts: zeroCounts(), feedShown: 0, feedHidden: 0, logLines: 0, logDropped: 0,
        pauseAsk: null, finished: null
      };
    }

    var S = {
      view: 'target',
      scan: freshScan(),
      tri: {
        run: null, outDir: null, complete: false, findings: [], reports: null,
        sortKey: 'severity', sortDir: 'desc', sev: [], cat: [], conf: [], search: '',
        selected: null, displayed: [], details: Object.create(null), pending: Object.create(null), detailError: '',
        enrich: 'off', enrichError: '', enrichVersion: '', ai: Object.create(null)
      },
      // getFindings requests in flight. 'enriched' events that arrive while one is on its
      // way wait in lateEnrich (oldest dropped past LATE_MAX) and are looked at once the
      // reply (or its error) is in.
      loads: 0,
      lateEnrich: [],
      reportStatus: Object.create(null),
      ticker: null
    };

    // ------------------------------------------------------------ theme

    function applyTheme(t) {
      doc.documentElement.setAttribute('data-theme', t);
      overview.repaint();
      var b = byId('theme-toggle');
      R.setText(b, t === 'dark' ? 'Light theme' : 'Dark theme');
      b.setAttribute('aria-label', t === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme');
    }

    function loadTheme() {
      try {
        var v = win.localStorage ? win.localStorage.getItem(THEME_KEY) : null;
        if (v === 'light' || v === 'dark') { return v; }
      } catch (e) { /* storage blocked: keep the default */ }
      return 'dark';
    }

    function saveTheme(t) {
      try { if (win.localStorage) { win.localStorage.setItem(THEME_KEY, t); } } catch (e) { /* not fatal */ }
    }

    var displayDefaults = [];
    function displaySetting(id, choices) {
      var key = 'tcpk-hybrid-' + id;
      var field = byId(id);
      function apply(value) {
        field.value = choices.indexOf(value) >= 0 ? value : choices[0];
        doc.documentElement.setAttribute('data-' + id, field.value);
      }
      var saved;
      try { saved = win.localStorage.getItem(key); } catch (e) { /* optional storage */ }
      apply(saved);
      function update(value) {
        apply(value);
        try { win.localStorage.setItem(key, field.value); } catch (e) { /* session only */ }
        overview.repaint();
      }
      field.addEventListener('change', function () { update(field.value); });
      displayDefaults.push(function () { update(choices[0]); });
    }

    // Counts of the loaded run. A run that stopped early has only what was streamed.
    function loadedCounts() {
      var t = S.tri;
      return !t.complete && t.run === S.scan.run ? S.scan.counts : countBySeverity(t.findings);
    }

    function openOverviewFinding(index) {
      var t = S.tri;
      t.sev = []; t.conf = []; t.cat = []; t.search = '';
      byId('search').value = '';
      renderChips();
      renderTable();
      showView('triage');
      if (index !== null) onRowClick(index);
    }

    var overview = win.TcpkDashboard.wire(doc, R, bridge, {
      levels: SEVERITIES, tiles: renderCountTiles, format: fmtDuration,
      preview: function (list) { return sortFindings(list, 'severity', 'desc').slice(0, 4); },
      select: openOverviewFinding,
      filter: function () { showView('triage'); byId('search').focus(); },
      exportRun: function () { showView('report'); }
    });

    function renderDashboard() {
      if (S.view !== 'dashboard') return;
      var loaded = !isActive() && S.tri.run;
      overview.render(S.scan, loaded ? S.tri : null, loaded ? loadedCounts() : S.scan.counts, isActive());
    }

    // ------------------------------------------------------------ views

    var reportRequest = 0;
    var reportFilters = Object.create(null);
    var activeFilter = null;
    function renderSavedView(name) {
      var token = ++reportRequest;
      activeFilter = null;
      if (REPORT_VIEWS.indexOf(name) < 0) { return; }
      var box = byId('data-' + name);
      var run = S.tri.run;
      if (!run || !S.tri.complete) {
        R.setText(box, 'Open a completed run from Target or Dashboard to see this view.');
        return;
      }
      var state = reportFilters[name];
      if (!state || state.run !== run) state = reportFilters[name] = {run:run};
      if (name === 'graph') {
        activeFilter = graphs.distribution(box, S.tri.findings, state, openOverviewFinding, run);
        return;
      }
      R.setText(box, 'Loading ' + run + '...');
      bridge.request('getRunData', { run: run, section: name === 'dependencies' ? 'sbom' : name === 'outdated' ? 'runtime' : name }).then(function (reply) {
        if (token !== reportRequest) { return; }
        var data = JSON.parse(reply.text);
        activeFilter = name === 'outdated' ? renderInventory(box, outdatedTable(S.tri.findings, data.onlineCve, reply.packageChecks), run, state, openOverviewFinding) :
          name === 'dependencies' ? graphs.dependencies(box, data, state, run, renderInventory) :
          renderInventory(box, reportTable(name, data), run, state);
        if (positions[name] && !byId('main').scrollTop) byId('main').scrollTop = positions[name];
        if (name === 'recon') {
          // Interesting strings are a sidecar; fetch best-effort and re-render if present.
          bridge.request('getRunData', { run: run, section: 'strings' }).then(function (sreply) {
            if (token !== reportRequest) { return; }
            var sdata;
            try { sdata = JSON.parse(sreply.text); } catch (e) { return; }
            if (!isObj(sdata)) { return; }
            data._strings = sdata;
            activeFilter = renderInventory(box, reportTable('recon', data), run, state);
          }, function () { return; });
        }
      }).catch(function (error) {
        if (token === reportRequest) { R.setText(box, 'Cannot display this report. ' + errText(error)); }
      });
    }

    // ------------------------------------------------------------ exploits
    // Read-only exploit plan from the loaded run's exploits.json. The Hybrid runs no module;
    // each item shows the exact command to run in an authorised console.
    var exReq = 0;
    var exPlan = [];
    function renderExploits() {
      var run = S.tri.run;
      byId('ex-detail').hidden = true;
      if (!run || !S.tri.complete) {
        R.replace(byId('ex-list')); byId('ex-list').hidden = true;
        R.setText(byId('ex-status'), 'Open a completed run from Target or Dashboard to see the exploit plan.');
        return;
      }
      var token = ++exReq;
      R.setText(byId('ex-status'), 'Loading ' + run + '...');
      bridge.request('getRunData', { run: run, section: 'exploits' }).then(function (reply) {
        if (token !== exReq) { return; }
        var plan;
        try { plan = JSON.parse(reply.text); } catch (e) { R.setText(byId('ex-status'), 'Cannot parse the exploit plan.'); return; }
        exPlan = Array.isArray(plan) ? plan : [plan];
        renderExList(run);
      }, function (err) {
        if (token !== exReq) { return; }
        R.replace(byId('ex-list')); byId('ex-list').hidden = true;
        byId('ex-detail').hidden = true;
        R.setText(byId('ex-status'), errText(err));
      });
    }
    function exRow(it, i) {
      var sig = str(it.Kind) + '  [' + str(it.Severity) + ']  ' + str(it.Id);
      var line = str(it.Module || it.Area) + '  --  ' + str(it.Status);
      var btn = h('button', { type: 'button', className: 'dc-result' },
        h('span', { className: 'dc-sig' }, sig),
        h('span', { className: 'dc-line' }, line));
      btn.addEventListener('click', function () { showExDetail(i); });
      return btn;
    }
    function renderExList(run) {
      var n = exPlan.length;
      R.setText(byId('ex-status'), run + ': ' + n + ' actionable item' + (n === 1 ? '' : 's') + '. Read-only -- run the shown command in an authorised console.');
      var rows = exPlan.map(exRow);
      var box = byId('ex-list');
      box.hidden = rows.length === 0;
      R.replace.apply(R, [box].concat(rows));
      byId('ex-detail').hidden = true;
    }
    function showExDetail(i) {
      var it = exPlan[i];
      if (!it) { return; }
      var L = [];
      L.push(str(it.Id) + '   [' + str(it.Severity) + ']   (' + str(it.Kind) + ')');
      L.push(new Array(73).join('-'));
      L.push('Title     : ' + str(it.Title));
      L.push('Component : ' + str(it.Component));
      L.push('Area      : ' + str(it.Area));
      L.push('Status    : ' + str(it.Status));
      if (it.Module) { L.push('Module    : ' + str(it.Module) + (it.ParamSpec ? '  (params: ' + str(it.ParamSpec) + ')' : '')); }
      L.push('');
      L.push('Technique:');
      L.push('  ' + str(it.Technique));
      L.push('');
      L.push('Verification (what Generate PoC + Verify does in the classic GUI):');
      L.push('  ' + str(it.Verify));
      var refs = it.References;
      if (refs && refs.length) {
        L.push('');
        L.push('References:');
        (Array.isArray(refs) ? refs : [refs]).forEach(function (r) { L.push('  ' + str(r)); });
      }
      L.push('');
      L.push('Run this in an authorised PowerShell console (nothing is sent anywhere):');
      L.push('  Enable-TcpkExploit -Acknowledge');
      if (it.Module) { L.push('  ' + str(it.Module) + (it.ParamSpec ? '   # ' + str(it.ParamSpec) : '')); }
      else { L.push('  # version-presence verification -- see Technique and References above'); }
      var el = byId('ex-detail'); el.hidden = false; R.setText(el, L.join('\n'));
    }

    var suggested = null;
    var identityHint = 'Preview application details and suggest names before scanning.';
    function clearSuggestions() {
      if (!suggested || byId('target-path').value.trim() === suggested.path) { return; }
      if (byId('package-name').value === suggested.pkg) { byId('package-name').value = ''; }
      if (byId('process-name').value === suggested.proc) { byId('process-name').value = ''; }
      suggested = null;
      R.clear(byId('identity-preview'));
      byId('identity-preview').hidden = true;
      R.setText(byId('identity-note'), identityHint);
    }
    function showIdentity(reply) {
      var mine = suggested;
      if (!mine || !mine.ticket || reply.ticket !== mine.ticket || mine.path !== byId('target-path').value.trim()) { return; }
      mine.ticket = '';
      var name = PROC_RE.test(reply.name || '') ? reply.name : '';
      if (PROC_RE.test(reply.package || '') && byId('package-name').value === mine.pkg) {
        byId('package-name').value = mine.pkg = reply.package;
      }
      if (byId('process-name').value === mine.proc) { byId('process-name').value = mine.proc = name; }
      var f = reply.fields || {};
      var rows = [
        ['Application', f.Name], ['Version', f.Version], ['Type', f.AppType], ['Architecture', f.Architecture],
        ['Executable', f.MainExecutable], ['Runtime', f.Runtime], ['UI frameworks', f.UiFrameworks],
        ['Publisher', f.Publisher], ['Signature', f.SignatureStatus === 'NotSigned' ? 'Unsigned' : f.SignatureStatus],
        ['Signer', f.Signer]
      ];
      var box = byId('identity-preview');
      var partial = false;
      rows.forEach(function (row) {
        var value = str(row[1]).trim();
        if (!value || /^(unknown|not determined|n\/a)/i.test(value)) {
          if (row[0] !== 'Signer' || f.SignatureStatus === 'Valid') { partial = true; }
          return;
        }
        box.appendChild(h('div', { className: 'wrap-any' }, h('span', { className: 'muted' }, row[0]), h('strong', null, value)));
      });
      box.hidden = !box.firstChild;
      var status = box.hidden ? 'Identity unavailable.' : (partial || reply.note ? 'Partial identity.' : 'Application identity.');
      var process = name ? name + (reply.running ? ' is running.' : ' is not running.') : 'No process detected.';
      R.setText(byId('identity-note'), status + ' ' + process + (reply.note ? ' ' + reply.note : ''));
    }
    function suggestNames() {
      clearSuggestions();
      var target = byId('target-path').value.trim();
      if (!target) { setTargetError('Choose a target first.'); return; }
      var leaf = target.replace(/[\\/]+$/, '').split(/[\\/]/).pop();
      var pkg = leaf.replace(/\.(exe|dll|appx|msix|appxbundle|msixbundle|msi|zip)$/i, '');
      var match = /^(.+)_\d+\.\d+\.\d+\.\d+_(x86|x64|arm|arm64|neutral)_.*$/i.exec(pkg);
      if (match) { pkg = match[1]; }
      var mine = {
        path: target, pkg: suggested ? suggested.pkg : '', proc: suggested ? suggested.proc : ''
      };
      suggested = mine;
      if (byId('package-name').value === mine.pkg) {
        byId('package-name').value = mine.pkg = PROC_RE.test(pkg) ? pkg : '';
      }
      R.clear(byId('identity-preview'));
      byId('identity-preview').hidden = true;
      setTargetError('');
      R.setText(byId('identity-note'), 'Reading application metadata...');
      bridge.request('detectProcess', { target: target }).then(function (reply) {
        if (suggested !== mine) { return; }
        if (!reply || !reply.ticket) { throw new Error('Missing preview identifier.'); }
        mine.ticket = reply.ticket;
      }).catch(function (error) {
        if (suggested === mine) { R.setText(byId('identity-note'), 'Preview unavailable. ' + errText(error)); }
      });
    }

    var recentViews = [];
    var positions = Object.create(null);
    function modalOpen() {
      return ['cancel','path','review','switch'].some(function (name) { return byId(name + '-dialog').open; });
    }
    function expandView(on) {
      byId('main').setAttribute('data-expanded', String(on));
      byId('exit-view').hidden = !on;
      byId(on ? 'exit-view' : 'expand-view').focus({preventScroll:true});
    }
    function filterViews() {
      var query = byId('switch-query').value.trim().toLowerCase();
      var results = [];
      recentViews.concat(VIEWS.filter(function (v) { return recentViews.indexOf(v) < 0; })).forEach(function (v) {
        var title = byId('h-' + v).textContent;
        var label = byId('nav-' + v).textContent.replace(/[1-7]$/, '').trim();
        if ((v + ' ' + label + ' ' + title).toLowerCase().indexOf(query) < 0) return;
        var b = h('button', {type:'button',className:'btn'}, label === title ? title : label + ' / ' + title);
        b.addEventListener('click', function () {
          byId('switch-dialog').close();
          showView(v);
        });
        results.push(b);
      });
      if (query) {
        var matches = 0;
        for (var i = 0; i < S.tri.findings.length && matches < 12; i++) {
          var item = S.tri.findings[i];
          if ([item.title, item.file, item.ruleId].join(' ').toLowerCase().indexOf(query) < 0) continue;
          matches++;
          results.push(switchFinding(item));
        }
      }
      R.replace(byId('switch-results'), results.length ? results : 'No matching views or findings.');
    }
    function switchFinding(item) {
      var button = h('button', {type:'button', className:'btn wrap-any'}, sevBadge(item.severity), str(item.title));
      var run = S.tri.run;
      button.addEventListener('click', function () {
        byId('switch-dialog').close();
        if (run === S.tri.run) openOverviewFinding(toIndex(item.index));
      });
      return button;
    }
    function switchDialog() {
      byId('switch-query').value = '';
      filterViews();
      byId('switch-dialog').showModal();
      byId('switch-query').focus();
    }
    function wireWorkspace() {
      byId('switch-view').addEventListener('click', switchDialog);
      byId('switch-close').addEventListener('click', function () { byId('switch-dialog').close(); });
      byId('switch-query').addEventListener('input', filterViews);
      byId('switch-dialog').addEventListener('keydown', function (e) {
        var list = Array.from(byId('switch-results').children);
        var i = list.indexOf(e.target);
        if (e.key === 'Enter' && e.target === byId('switch-query') && list.length) {
          e.preventDefault();
          list[0].click();
        } else if (list.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
          e.preventDefault();
          list[(i + (e.key === 'ArrowDown' ? 1 : i < 0 ? 0 : -1) + list.length) % list.length].focus();
        }
      });
      byId('expand-view').addEventListener('click', function () { expandView(true); });
      byId('exit-view').addEventListener('click', function () { expandView(false); });
      ['dragover','drop'].forEach(function (type) {
        doc.addEventListener(type, function (e) {
          e.preventDefault();
          var dt = e.dataTransfer;
          if (!dt) return;
          var local = S.view === 'hex' || Object.prototype.hasOwnProperty.call(localFiles, S.view);
          var accept = local && !modalOpen() && byId('view-' + S.view).contains(e.target) &&
            Array.from(dt.types).indexOf('Files') >= 0;
          if (type === 'dragover') dt.dropEffect = accept ? 'copy' : 'none';
          else if (accept && S.view === 'hex') win.TcpkHexWorkspace.open(dt.files);
          else if (accept) localFiles[S.view](dt.files);
        }, true);
      });
    }
    function showView(name, keepFocus) {
      if (VIEWS.indexOf(name) < 0) { return; }
      if (S.view !== name) {
        positions[S.view] = byId('main').scrollTop;
        if (!byId('exit-view').hidden) expandView(false);
      }
      recentViews = [name].concat(recentViews.filter(function (v) { return v !== name; }));
      S.view = name;
      for (var i = 0; i < VIEWS.length; i++) {
        var v = VIEWS[i];
        var on = v === name;
        byId('view-' + v).hidden = !on;
        var b = byId('nav-' + v);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
        b.tabIndex = on ? 0 : -1;
        if (on) { b.classList.add('active'); } else { b.classList.remove('active'); }
      }
      if (name === 'prove') { renderProveView(); }
      if (name === 'report') { renderReportView(); }
      if (name === 'exploits') { renderExploits(); }
      if (name === 'procmon') { renderProcmon(); }
      if (name === 'runtime') { rtInit(); }
      if (name === 'agent') { agInit(); }
      var tab = byId('nav-' + name);
      if (tab.scrollIntoView) { tab.scrollIntoView({ block: 'nearest' }); }
      renderSavedView(name);
      if (name === 'dashboard') { renderDashboard(); }
      if (name === 'logs') { byId('scan-log').scrollTop = byId('scan-log').scrollHeight; }
      if (!keepFocus) {
        byId('h-' + name).focus({preventScroll:true});
        byId('main').scrollTop = positions[name] || 0;
      }
    }

    function focusNav(j) {
      for (var k = 0; k < VIEWS.length; k++) {
        byId('nav-' + VIEWS[k]).tabIndex = k === j ? 0 : -1;
      }
      byId('nav-' + VIEWS[j]).focus();
    }

    function wireNav() {
      VIEWS.forEach(function (v, i) {
        var b = byId('nav-' + v);
        b.addEventListener('click', function () { showView(v); });
        b.addEventListener('keydown', function (e) {
          var k = e.key;
          if (k === 'ArrowDown' || k === 'ArrowUp') {
            e.preventDefault();
            focusNav((i + (k === 'ArrowDown' ? 1 : VIEWS.length - 1)) % VIEWS.length);
          } else if (k === 'Home') {
            e.preventDefault(); focusNav(0);
          } else if (k === 'End') {
            e.preventDefault(); focusNav(VIEWS.length - 1);
          } else if (k === 'Enter' || k === ' ' || k === 'Spacebar') {
            e.preventDefault(); showView(v);
          }
        });
      });
    }

    function digitOf(e) {
      if (typeof e.key === 'string' && /^[1-9]$/.test(e.key)) { return parseInt(e.key, 10); }
      var m = /^(?:Digit|Numpad)([1-9])$/.exec(str(e.code));
      return m ? parseInt(m[1], 10) : 0;
    }

    function isTyping(t) {
      if (!t || typeof t.tagName !== 'string') { return false; }
      var tag = t.tagName.toUpperCase();
      return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || t.isContentEditable === true;
    }

    function onGlobalKey(e) {
      if (modalOpen() || e.defaultPrevented) return;
      if (!e.altKey && !e.metaKey && !e.shiftKey) {
        var key = String(e.key).toLowerCase();
        if (e.ctrlKey && key === 'k') { e.preventDefault(); switchDialog(); return; }
        if (e.ctrlKey && (key === 'pageup' || key === 'pagedown')) {
          e.preventDefault();
          showView(VIEWS[(VIEWS.indexOf(S.view) + (key === 'pageup' ? -1 : 1) + VIEWS.length) % VIEWS.length]);
          return;
        }
        if (!e.ctrlKey && (key === 'f11' || (key === 'escape' && !byId('exit-view').hidden && !isTyping(e.target)))) {
          e.preventDefault(); expandView(byId('exit-view').hidden); return;
        }
        if (e.ctrlKey && key === 'o' && localFiles[S.view]) {
          e.preventDefault(); byId('file-' + S.view).click(); return;
        }
        if (e.ctrlKey && key === 'f' && activeFilter) {
          e.preventDefault(); activeFilter.focus(); return;
        }
        if (e.ctrlKey && key === 'f' && (S.view === 'target' || S.view === 'triage')) {
          e.preventDefault();
          if (S.view === 'target') byId('target-search').click();
          else byId('search').focus();
          return;
        }
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey) {
        var n = digitOf(e);
        if (n >= 1 && n <= 7) {
          e.preventDefault();
          showView(SHORTCUTS[n - 1]);
          return;
        }
      }
      if (e.key === '/' && !e.ctrlKey && !e.altKey && !e.metaKey && S.view === 'triage' && !isTyping(e.target)) {
        e.preventDefault();
        byId('search').focus();
      }
    }

    // Disabling the focused button would drop keyboard focus to the page body. Move it to
    // the heading of the open view first, so Tab continues from there.
    function setDisabled(el, off) {
      off = !!off;
      if (off && !el.disabled && doc.activeElement === el) {
        var head = doc.getElementById('h-' + S.view);
        if (head && typeof head.focus === 'function') { head.focus(); }
      }
      el.disabled = off;
    }

    // ------------------------------------------------------------ header

    function updateHeader() {
      var sc = S.scan;
      var t = STATE_LABEL[sc.state] || 'Idle';
      if (sc.state === 'running' || sc.state === 'pausing') { t += ' ' + Math.round(sc.percent) + '%'; }
      R.setText(byId('header-status'), !bridge.available ? 'Preview' : (sc.state === 'idle' || sc.state === 'done') ? 'Engine ready' : 'Scan: ' + t);
      byId('header-status').setAttribute('data-state', sc.state);
    }

    // ------------------------------------------------------------ target

    function setTargetError(msg) {
      var e = byId('target-error');
      R.setText(e, msg || '');
      e.hidden = !msg;
    }

    // Keep recent paths in this window only. Installed apps come from the host.
    var recentPaths = [];
    function rememberPath(value) {
      var path = str(value).trim();
      if (!path || path.length > 4096 || CTRL_RE.test(path)) { return; }
      recentPaths = [path].concat(recentPaths.filter(function (item) {
        return item.toLowerCase() !== path.toLowerCase();
      })).slice(0, 20);
    }

    function closePathSearch() {
      byId('path-dialog').close();
      byId('target-path').focus();
    }

    var installed = { apps: [], state: '' };
    function loadInstalled() {
      if (installed.state === 'loading') { return; }
      installed.state = 'loading';
      (function ask() {
        bridge.request('getInstalledApps').then(function (d) {
          if (d && d.pending) { win.setTimeout(ask, 300); return; }
          installed.apps = d && Array.isArray(d.apps) ? d.apps : [];
          installed.state = 'ready';
          showPathResults();
        }, function () { installed.state = 'failed'; showPathResults(); });
      }());
    }

    function showPathResults() {
      var query = byId('path-query').value.trim().toLowerCase();
      var list = byId('path-results');
      R.clear(list);
      var matches = recentPaths.filter(function (path) { return path.toLowerCase().indexOf(query) >= 0; })
        .map(function (path) { return { path: path }; });
      if (query) {
        installed.apps.forEach(function (app) {
          var exes = (Array.isArray(app.exes) ? app.exes : []).map(str);
          var exe = exes.find(function (name) { return name.toLowerCase().indexOf(query) >= 0; });
          if (!exe && (str(app.name) + '\n' + str(app.path)).toLowerCase().indexOf(query) < 0) { return; }
          matches.push({ path: str(app.path), name: str(app.name), exe: exe, exact: !!exe && exes.some(function (name) {
            return name.toLowerCase() === query || name.toLowerCase() === query + '.exe';
          }) });
        });
        matches.sort(function (a, b) { return (b.exact ? 1 : 0) - (a.exact ? 1 : 0); });
      }
      R.setText(byId('path-message'), matches.length ? (query ? '' : 'Recent paths') :
        installed.state === 'loading' ? 'Loading installed apps...' :
          installed.state === 'failed' ? 'Could not read installed apps.' :
            query ? 'No matching app. Use Folder or File.' : 'Type an app or exe name.');
      matches.slice(0, 50).forEach(function (match) {
        var path = match.path;
        var button = h('button', { type: 'button', className: 'run-link' },
          match.name ? h('span', { className: 'app-name' }, match.name + (match.exe ? ' (' + match.exe + ')' : '')) : null, path);
        button.addEventListener('click', function () {
          byId('target-path').value = path;
          clearSuggestions();
          setTargetError('');
          rememberPath(path);
          closePathSearch();
        });
        list.appendChild(h('li', null, button));
      });
    }

    function pick(kind) {
      setTargetError('');
      bridge.request('pickTarget', { kind: kind }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) {
          byId('target-path').value = d.path;
          clearSuggestions();
          rememberPath(d.path);
        }
        byId('target-path').focus();
      }, function (err) { setTargetError(errText(err)); });
    }

    // The key stays in its field: never stored, never in the page state.
    var ai = { providers: [], saved: {}, ticket: '', busy: false };
    function aiProvider() {
      return ai.providers.find(function (p) { return p.Provider === byId('ai-provider').value; }) || {};
    }
    function aiRemote() {
      var url = byId('ai-url').value.trim();
      return !!aiProvider().Cloud || (!!url && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?=[:\/]|$)/i.test(url));
    }
    function aiChanged() {
      ai.ticket = '';
      ai.busy = false;
      setDisabled(byId('ai-test'), false);
      byId('ai-consent-row').hidden = !aiRemote();
      R.setText(byId('ai-status'), aiRemote() ? 'Code leaves this computer.' : 'Runs on this computer.');
    }
    function aiPick() {
      var p = aiProvider();
      var saved = ai.saved.provider === p.Provider ? ai.saved : {};
      byId('ai-model').value = str(saved.model) || str(p.DefaultModel);
      byId('ai-url').value = str(saved.baseUrl);
      byId('ai-url').placeholder = str(p.BaseUrl) || 'Required';
      byId('ai-key').value = '';
      byId('ai-key').placeholder = saved.hasKey ? 'Using the saved key' : p.NeedsKey ? 'Required' : 'Not needed';
      byId('ai-consent').checked = false;
      R.clear(byId('ai-models'));
      aiChanged();
    }
    function aiArgs() {
      var args = { aiProvider: byId('ai-provider').value, aiModel: byId('ai-model').value.trim(), aiConsent: !!byId('ai-consent').checked };
      var p = aiProvider();
      var key = byId('ai-key').value.trim();
      var url = byId('ai-url').value.trim();
      var problem = !args.aiProvider ? 'AI providers are not loaded.' : !args.aiModel ? 'Enter an AI model name.' :
        !url && !p.BaseUrl ? 'Enter the base URL of the AI service.' :
        p.NeedsKey && !key && !(ai.saved.provider === p.Provider && ai.saved.hasKey) ? 'Enter the API key for ' + p.Provider + '.' :
        aiRemote() && !args.aiConsent ? 'Allow sending code to this AI service first.' : '';
      if (problem) { throw new Error(problem); }
      if (key) { args.aiKey = key; }
      if (url) { args.aiUrl = url; }
      return args;
    }
    function aiTest() {
      var args;
      if (ai.busy) { return; }
      try { args = aiArgs(); } catch (e) { R.setText(byId('ai-status'), e.message); return; }
      aiChanged();
      ai.busy = true;
      var mine = ai.request = {};
      setDisabled(byId('ai-test'), true);
      R.setText(byId('ai-status'), 'Testing...');
      bridge.request('testAi', args).then(function (reply) {
        if (ai.request === mine && ai.busy) { ai.ticket = str(reply.ticket); }
      }, function (err) {
        if (ai.request !== mine || !ai.busy) { return; }
        aiChanged();
        R.setText(byId('ai-status'), errText(err));
      });
    }
    function onAiTest(d) {
      if (!ai.ticket || d.ticket !== ai.ticket) { return; }
      aiChanged();
      R.setText(byId('ai-status'), str(d.message));
      var models = Array.isArray(d.models) ? d.models.filter(function (m) { return typeof m === 'string'; }) : [];
      if (!models.length) { return; }
      R.setText(byId('ai-status'), str(d.message) + ' ' + models.length + ' models loaded.');
      R.replace(byId('ai-models'), models.map(function (m) { return h('option', { value: m }); }));
    }
    // Sends one AI command with the panel's settings. The host answers with a ticket, and
    // done(text) gets the answer, or the reason there is none, when that ticket's event comes.
    var aiWaiting = Object.create(null);
    function askAi(cmd, args, done) {
      (ai.providers.length ? Promise.resolve() : loadAi()).then(function () {
        try { Object.assign(args, aiArgs()); }
        catch (e) { throw new Error(e.message + ' AI settings: Target page, AI-verify findings.'); }
        return bridge.request(cmd, args);
      }).then(function (r) {
        if (!r || !str(r.ticket)) { throw new Error('The host did not start the request.'); }
        aiWaiting[r.ticket] = done;
      }).then(null, function (err) { done('Error: ' + errText(err)); });
    }
    function onAiReply(d) {
      var done = aiWaiting[str(d.ticket)];
      if (!done) { return; }
      delete aiWaiting[d.ticket];
      done((d.ok === true ? '' : 'Error: ') + str(d.text));
    }
    // A host command that answers with a ticket, like askAi but with no AI settings forced.
    // Used by the Decompiler tab; the reply arrives on the same aiReply event, by ticket.
    function sendTicketed(cmd, args, done) {
      bridge.request(cmd, args).then(function (r) {
        if (!r || !str(r.ticket)) { throw new Error('The host did not start the request.'); }
        aiWaiting[r.ticket] = done;
      }).then(null, function (err) { done('Error: ' + errText(err)); });
    }
    // ---------------------------------------------------------------- decompiler
    // Decompiler tab state. codeLines holds the C# currently in the view; hlPattern
    // is the persistent search highlight; the find.* fields drive the inline find bar.
    var dc = { results: [], history: [], codeLines: [], activeLine: 0, hlPattern: null,
      searchRe: null, hlSpans: [], findOn: false, findIdx: 0, types: [], methods: [] };
    var DC_TYPE_CAP = 2000;
    function dcDll(file) {
      var f = str(file).trim().replace(/:\d+(:\d+)?$/, '');
      return /\.(dll|exe)$/i.test(f) ? f : '';
    }
    // Open the host file dialog to choose any .dll or .exe, then load its type list.
    // No scan needs to be loaded; the chosen file can live anywhere on disk.
    function dcBrowse() {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) {
          byId('dc-path').value = d.path;
          byId('dc-type-filter').value = '';
          dcResetMethods();
          byId('dc-pe').hidden = true;
          dcLoadTypes();
        }
      }, function (err) { R.setText(byId('dc-status'), errText(err)); });
    }
    // Read the managed types in the browsed assembly and fill the type picker. A native or
    // unreadable file reports a plain message here instead of failing later.
    function dcLoadTypes() {
      var path = byId('dc-path').value.trim();
      if (!path) { return; }
      dc.types = [];
      R.replace(byId('dc-type-list'), [h('option', { value: '' }, 'Reading types...')]);
      R.setText(byId('dc-status'), 'Reading the assembly...');
      bridge.request('listTypes', { path: path }).then(function (r) {
        dc.types = (r && Array.isArray(r.types)) ? r.types : [];
        dcFillTypes('');
        R.setText(byId('dc-status'), (r && r.name ? r.name : 'Assembly') + ': ' + dc.types.length + ' type' + (dc.types.length === 1 ? '' : 's') + '. Pick one, or decompile the whole assembly.');
      }, function (err) {
        dc.types = [];
        R.replace(byId('dc-type-list'), [h('option', { value: '' }, 'No types')]);
        var msg = errText(err);
        byId('dc-pe').hidden = !/native file with no \.NET metadata/i.test(msg);
        R.setText(byId('dc-status'), msg + (/native file with no \.NET metadata/i.test(msg) ? ' Use View as native PE.' : ''));
      });
    }
    // Build the type dropdown: the whole assembly first, then the (optionally filtered)
    // types, capped so a huge assembly stays responsive.
    function dcFillTypes(filter) {
      var f = str(filter).toLowerCase();
      var opts = [h('option', { value: '' }, '(whole assembly)')];
      var shown = 0, matched = 0;
      for (var i = 0; i < dc.types.length; i++) {
        var name = str(dc.types[i]);
        if (f && name.toLowerCase().indexOf(f) < 0) { continue; }
        matched++;
        if (shown < DC_TYPE_CAP) { opts.push(h('option', { value: name }, name)); shown++; }
      }
      if (matched > shown) { opts.push(h('option', { value: '', disabled: true }, '... ' + (matched - shown) + ' more, type to filter')); }
      R.replace(byId('dc-type-list'), opts);
    }
    // The assembly selection shared by Decompile and Search code: the browsed path.
    function dcTargetArgs(msgEl) {
      var path = byId('dc-path').value.trim();
      if (!path) { R.setText(msgEl, 'Browse to a .NET assembly first.'); return null; }
      return { path: path };
    }
    function runDecompile() {
      var args = dcTargetArgs(byId('dc-status'));
      if (!args) { return; }
      var type = byId('dc-type-list').value;
      if (type) { args.type = type; }
      byId('dc-output').hidden = true;
      R.setText(byId('dc-status'), type ? ('Decompiling ' + type + '...') : 'Decompiling the whole assembly...');
      setDisabled(byId('dc-run'), true);
      sendTicketed('decompile', args, function (text) {
        setDisabled(byId('dc-run'), false);
        var t = str(text);
        if (t.indexOf('Error:') === 0) { byId('dc-output').hidden = true; R.setText(byId('dc-status'), t.slice(6).trim()); return; }
        R.setText(byId('dc-status'), '');
        dc.hlPattern = null;
        dcCloseFind();
        dcSetCode(t, 0);
      });
    }
    // --- code view -----------------------------------------------------------
    function dcEscapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
    function dcBuildRe(pattern, useRegex, caseSensitive) {
      var src = useRegex ? pattern : dcEscapeRe(pattern);
      try { return new RegExp(src, caseSensitive ? 'g' : 'gi'); } catch (e) { return null; }
    }
    // Split text into the children of one code line: plain segments plus a span.hl for
    // each match of rx. collect, when given, gathers the created highlight spans in order.
    function dcMatchChildren(text, rx, collect) {
      if (!rx) { return [text]; }
      rx.lastIndex = 0;
      var out = [], last = 0, m, guard = 0;
      while ((m = rx.exec(text)) !== null && guard < 2000) {
        guard++;
        if (m.index > last) { out.push(text.slice(last, m.index)); }
        var span = h('span', { className: 'hl' }, m[0]);
        if (collect) { collect.push(span); }
        out.push(span);
        last = m.index + m[0].length;
        if (m[0].length === 0) { rx.lastIndex++; }
      }
      if (last < text.length) { out.push(text.slice(last)); }
      return out;
    }
    // --- methods + IL + native PE ---------------------------------------------
    function dcResetMethods() {
      dc.methods = [];
      R.replace(byId('dc-method-list'), [h('option', { value: '' }, 'Pick a type first')]);
      setDisabled(byId('dc-il'), true);
    }
    // When a specific type is chosen, list its methods (with annotations). The whole-assembly
    // option clears the method picker.
    function dcLoadMethods() {
      var path = byId('dc-path').value.trim();
      var type = byId('dc-type-list').value;
      if (!path || !type) { dcResetMethods(); return; }
      R.replace(byId('dc-method-list'), [h('option', { value: '' }, 'Reading methods...')]);
      setDisabled(byId('dc-il'), true);
      bridge.request('decompileMethods', { path: path, type: type }).then(function (r) {
        dc.methods = (r && Array.isArray(r.methods)) ? r.methods : [];
        if (!dc.methods.length) { R.replace(byId('dc-method-list'), [h('option', { value: '' }, 'No methods')]); return; }
        var opts = [h('option', { value: '' }, '(' + dc.methods.length + ' method' + (dc.methods.length === 1 ? '' : 's') + ')')];
        dc.methods.forEach(function (m) {
          var ann = str(m.visibility) + (m.static ? ', static' : '') + (m.abstract ? ', abstract' : '') + ', ' + str(m.instructions) + ' IL';
          opts.push(h('option', { value: str(m.name) }, str(m.signature) + '  --  ' + ann));
        });
        R.replace(byId('dc-method-list'), opts);
        setDisabled(byId('dc-il'), false);
        R.setText(byId('dc-status'), type + ': ' + dc.methods.length + ' method' + (dc.methods.length === 1 ? '' : 's') + '. Pick one and click View IL.');
      }, function (err) {
        dc.methods = [];
        R.replace(byId('dc-method-list'), [h('option', { value: '' }, 'No methods')]);
        R.setText(byId('dc-status'), errText(err));
      });
    }
    function dcViewIl() {
      var path = byId('dc-path').value.trim();
      var type = byId('dc-type-list').value;
      var method = byId('dc-method-list').value;
      if (!path || !type) { R.setText(byId('dc-status'), 'Pick a type first.'); return; }
      if (!method) { R.setText(byId('dc-status'), 'Pick a method first.'); return; }
      byId('dc-output').hidden = true;
      R.setText(byId('dc-status'), 'Disassembling ' + method + '...');
      setDisabled(byId('dc-il'), true);
      bridge.request('decompileIl', { path: path, type: type, method: method }).then(function (r) {
        setDisabled(byId('dc-il'), false);
        R.setText(byId('dc-status'), '');
        dc.hlPattern = null; dcCloseFind();
        dcSetCode(str(r && r.il), 0);
      }, function (err) { setDisabled(byId('dc-il'), false); R.setText(byId('dc-status'), errText(err)); });
    }
    // Native PE fallback: a file with no .NET metadata cannot be decompiled, so show its PE
    // header, sections and a few exports as text in the same code view.
    function dcViewPe() {
      var path = byId('dc-path').value.trim();
      if (!path) { R.setText(byId('dc-status'), 'Browse to a file first.'); return; }
      byId('dc-output').hidden = true;
      R.setText(byId('dc-status'), 'Reading PE headers...');
      setDisabled(byId('dc-pe'), true);
      bridge.request('decompilePe', { path: path }).then(function (r) {
        setDisabled(byId('dc-pe'), false);
        R.setText(byId('dc-status'), '');
        dc.hlPattern = null; dcCloseFind();
        dcSetCode(dcFormatPe(r), 0);
      }, function (err) { setDisabled(byId('dc-pe'), false); R.setText(byId('dc-status'), errText(err)); });
    }
    function dcFormatPe(r) {
      var pe = (r && r.pe && r.pe[0]) || null;
      if (!pe) { return 'No PE information.'; }
      var L = [];
      L.push('// Native PE: ' + str(r.path));
      ['Machine', 'Arch', 'Is64Bit', 'Subsystem', 'TimeDateStamp', 'Characteristics', 'DllCharacteristics', 'NumberOfSections', 'EntryPoint', 'ImageBase'].forEach(function (k) {
        if (pe[k] !== undefined && pe[k] !== null && pe[k] !== '') { L.push('  ' + k + ': ' + str(pe[k])); }
      });
      var secs = pe.Sections || [];
      if (secs.length) {
        L.push(''); L.push('// Sections (' + secs.length + ')');
        secs.forEach(function (se) { L.push('  ' + str(se.Name) + '  ' + str(se.Characteristics || '')); });
      }
      var imps = pe.Imports || pe.ImportedDlls || [];
      if (imps.length) {
        L.push(''); L.push('// Imports (' + imps.length + ')');
        imps.slice(0, 60).forEach(function (im) { L.push('  ' + str(im.Dll || im.Name || im)); });
        if (imps.length > 60) { L.push('  ... ' + (imps.length - 60) + ' more'); }
      }
      return L.join('\n');
    }

    function dcSetCode(text, activeLine) {
      var t = str(text);
      dc.codeLines = t.length ? t.split(/\r?\n/) : [];
      dc.activeLine = activeLine || 0;
      byId('dc-output').hidden = dc.codeLines.length === 0;
      byId('dc-clear').hidden = !dc.hlPattern;
      dcPaintCode();
    }
    // The pattern painted right now: the inline find text when the find bar is open,
    // otherwise the persistent search highlight.
    function dcActivePattern() {
      if (dc.findOn) {
        var q = byId('dc-find').value;
        return q ? dcBuildRe(q, false, false) : null;
      }
      return dc.hlPattern;
    }
    function dcPaintCode() {
      var out = byId('dc-output');
      var rx = dcActivePattern();
      dc.hlSpans = [];
      var lines = [];
      for (var i = 0; i < dc.codeLines.length; i++) {
        var lc = h('span', { className: 'lc' }, dcMatchChildren(dc.codeLines[i], rx, dc.findOn ? dc.hlSpans : null));
        lines.push(h('div', { className: 'code-line' }, h('span', { className: 'ln' }, String(i + 1)), lc));
      }
      R.replace.apply(R, [out].concat(lines));
      if (dc.findOn) { dcAfterFindPaint(); }
      else if (dc.activeLine > 0) { dcScrollToLine(dc.activeLine); }
    }
    function dcScrollToLine(n) {
      var rows = byId('dc-output').childNodes;
      if (n >= 1 && n <= rows.length) {
        var row = rows[n - 1];
        row.className = 'code-line line-active';
        if (row.scrollIntoView) { row.scrollIntoView({ block: 'center' }); }
      }
    }
    // --- global code search --------------------------------------------------
    function dcToggle(btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
    }
    function dcPushHistory(q) {
      var i = dc.history.indexOf(q);
      if (i >= 0) { dc.history.splice(i, 1); }
      dc.history.unshift(q);
      if (dc.history.length > 10) { dc.history.length = 10; }
      var opts = [h('option', { value: '' }, '-')];
      for (var k = 0; k < dc.history.length; k++) { opts.push(h('option', { value: dc.history[k] }, dc.history[k])); }
      R.replace.apply(R, [byId('dc-history')].concat(opts));
    }
    function dcSearch() {
      var args = dcTargetArgs(byId('dc-count'));
      if (!args) { return; }
      var q = byId('dc-query').value.trim();
      if (!q) { R.setText(byId('dc-count'), 'Enter something to search for.'); return; }
      var useRegex = byId('dc-regex').getAttribute('aria-pressed') === 'true';
      var caseSensitive = byId('dc-case').getAttribute('aria-pressed') === 'true';
      args.pattern = q; args.regex = useRegex; args.caseSensitive = caseSensitive;
      dc.searchRe = dcBuildRe(q, useRegex, caseSensitive);
      R.setText(byId('dc-count'), 'Searching...');
      byId('dc-results').hidden = true;
      R.replace(byId('dc-results'));
      setDisabled(byId('dc-search-btn'), true);
      sendTicketed('searchCode', args, function (text) {
        setDisabled(byId('dc-search-btn'), false);
        dcShowResults(text, q);
      });
    }
    function dcShowResults(text, q) {
      var data = null;
      try { data = JSON.parse(str(text)); } catch (e) { data = null; }
      if (!Array.isArray(data)) {
        R.setText(byId('dc-count'), str(text).indexOf('Error') === 0 ? str(text) : ('Search failed. ' + str(text)));
        return;
      }
      dc.results = data;
      dcPushHistory(q);
      var methods = {}, rows = [], i;
      for (i = 0; i < data.length; i++) {
        if (!isObj(data[i])) { continue; }
        methods[str(data[i].Type) + '::' + str(data[i].Method)] = 1;
        rows.push(dcResultRow(data[i]));
      }
      var mcount = 0, key;
      for (key in methods) { if (hasOwn.call(methods, key)) { mcount++; } }
      R.setText(byId('dc-count'), data.length + ' match' + (data.length === 1 ? '' : 'es') +
        ' in ' + mcount + ' method' + (mcount === 1 ? '' : 's'));
      var box = byId('dc-results');
      box.hidden = rows.length === 0;
      R.replace.apply(R, [box].concat(rows));
    }
    function dcResultRow(r) {
      var sig = str(r.Type) + '::' + str(r.Method) + '  [' + str(r.Source) + ' line ' + str(r.LineNumber) + ']';
      var btn = h('button', { type: 'button', className: 'dc-result' },
        h('span', { className: 'dc-sig' }, sig),
        h('span', { className: 'dc-line' }, dcMatchChildren(str(r.MatchedLine), dc.searchRe)));
      btn.addEventListener('click', function () { dcOpenResult(r); });
      return btn;
    }
    function dcOpenResult(r) {
      var args = dcTargetArgs(byId('dc-status'));
      if (!args) { return; }
      args.type = str(r.Type);
      R.setText(byId('dc-status'), 'Loading ' + str(r.Type) + '...');
      sendTicketed('decompile', args, function (text) {
        R.setText(byId('dc-status'), '');
        dc.hlPattern = dc.searchRe;
        dcCloseFind();
        dcSetCode(str(text), str(r.Source) === 'CSharp' ? (Number(r.LineNumber) || 0) : 0);
      });
    }
    // --- inline find (Ctrl+F) ------------------------------------------------
    function dcOpenFind() {
      dc.findOn = true; dc.findIdx = 0;
      byId('dc-find-bar').hidden = false;
      byId('dc-find').focus();
      dcPaintCode();
    }
    function dcCloseFind() {
      dc.findOn = false;
      byId('dc-find-bar').hidden = true;
      R.setText(byId('dc-find-count'), '');
      if (dc.codeLines.length) { dcPaintCode(); }
    }
    function dcAfterFindPaint() {
      var n = dc.hlSpans.length;
      if (!n) { R.setText(byId('dc-find-count'), '0 / 0'); return; }
      if (dc.findIdx < 0) { dc.findIdx = n - 1; }
      if (dc.findIdx >= n) { dc.findIdx = 0; }
      var cur = dc.hlSpans[dc.findIdx];
      cur.className = 'hl hl-current';
      if (cur.scrollIntoView) { cur.scrollIntoView({ block: 'center' }); }
      R.setText(byId('dc-find-count'), (dc.findIdx + 1) + ' / ' + n);
    }
    function dcFindStep(d) { dc.findIdx += d; dcPaintCode(); }
    function dcClearHighlights() {
      dc.hlPattern = null;
      byId('dc-clear').hidden = true;
      dcCloseFind();
      if (dc.codeLines.length) { dcPaintCode(); }
    }
    function loadAi() {
      return bridge.request('getAiProviders').then(function (reply) {
        ai.providers = Array.isArray(reply.providers) ? reply.providers.filter(function (p) { return isObj(p) && typeof p.Provider === 'string'; }) : [];
        ai.saved = isObj(reply.saved) ? reply.saved : {};
        R.replace(byId('ai-provider'), ai.providers.map(function (p) {
          return h('option', { value: p.Provider }, p.Provider + (p.Cloud ? '' : ' (local)'));
        }));
        var first = ai.providers.some(function (p) { return p.Provider === ai.saved.provider; }) ? ai.saved.provider : 'ollama';
        byId('ai-provider').value = first;
        aiPick();
      }, function (err) { R.setText(byId('ai-status'), errText(err)); });
    }

    function startScan() {
      // Enter in the path field calls this directly, even when Start is disabled.
      if (byId('btn-start').disabled) { return; }
      clearSuggestions();
      setTargetError('');
      var target = str(byId('target-path').value).trim();
      if (!target) {
        setTargetError('Enter the path of a folder or file, or use Browse.');
        byId('target-path').focus();
        return;
      }
      if (CTRL_RE.test(target)) { setTargetError('The path contains control characters.'); return; }
      if (target.length > 4096) { setTargetError('The path is longer than 4096 characters.'); return; }
      var proc = str(byId('process-name').value).trim();
      if (proc && !PROC_RE.test(proc)) {
        setTargetError('Process name: letters, digits, dot, underscore, space and hyphen only, at most 128.');
        byId('process-name').focus();
        return;
      }
      var profile = str(byId('profile').value);
      if (PROFILES.indexOf(profile) < 0) { profile = 'Standard'; }
      var args = { target: target, profile: profile, onlineCve: !!byId('online-cve').checked };
      if (proc) { args.processName = proc; }
      var pkg = str(byId('package-name').value).trim();
      if (pkg && !PROC_RE.test(pkg)) { setTargetError('Invalid package name. Use letters, digits, dot, underscore, space or hyphen.'); return; }
      if (pkg) { args.packageName = pkg; }
      if (byId('ai-enabled').checked) {
        try { Object.assign(args, aiArgs(), { aiEnabled: true }); } catch (e) { setTargetError(e.message); return; }
      }
      setDisabled(byId('btn-start'), true);
      bridge.request('startScan', args).then(function (d) {
        var run = (d && typeof d.run === 'string') ? d.run : null;
        if (!run || run !== S.scan.run) {
          resetScan(run, d ? d.outDir : null, target);
        }
        S.scan.profile = profile;
        S.scan.online = args.onlineCve;
        if (d && num(d.total) !== null && d.total > 0) { S.scan.total = d.total; }
        if (S.scan.state === 'idle') { S.scan.state = 'starting'; }
        renderScanAll();
        showView('scan');
      }, function (err) {
        setTargetError(errText(err));
      }).then(updateButtons, updateButtons);
    }

    function renderRecent() {
      renderDashboard();
    }

    // ------------------------------------------------------------ scan

    function isActive() { return ACTIVE_STATES.indexOf(S.scan.state) >= 0; }

    function resetScan(run, outDir, target) {
      S.scan = freshScan();
      S.scan.run = typeof run === 'string' ? run : null;
      S.scan.outDir = typeof outDir === 'string' ? outDir : null;
      S.scan.target = typeof target === 'string' ? target : null;
      R.clear(byId('scan-feed'));
      R.clear(byId('scan-log'));
      byId('feed-empty').hidden = false;
      byId('feed-more').hidden = true;
      byId('log-more').hidden = true;
      R.setText(byId('log-count'), '0');
      R.setText(byId('scan-slow'), '-');
      setScanError('');
      byId('scan-done').hidden = true;
      byId('btn-open-triage').hidden = true;
      renderScanAll();
    }

    function setScanError(msg) {
      var e = byId('scan-error');
      R.setText(e, msg || '');
      e.hidden = !msg;
    }

    function renderTiles() {
      renderDashboard();
      for (var i = 0; i < SEVERITIES.length; i++) {
        var s = SEVERITIES[i];
        R.setText(byId('count-' + s.toLowerCase()), String(S.scan.counts[s]));
      }
    }

    function shownElapsed() {
      var sc = S.scan;
      if (sc.elapsed === null) { return null; }
      if (isActive()) {
        return sc.elapsed + Math.max(0, Math.floor((now() - sc.elapsedAt) / 1000));
      }
      return sc.elapsed;
    }

    function renderUsage() {
      var sc = S.scan;
      var live = isActive();
      var elapsed = fmtDuration(shownElapsed());
      var cpu = sc.cpu === null ? '-' : sc.cpu.toFixed(1) + '%';
      function memory(value) { return value === null ? '-' : value >= 1024 ? (value / 1024).toFixed(1) + ' GiB' : Math.round(value) + ' MiB'; }
      var ram = memory(sc.ram);
      R.setText(byId('scan-elapsed'), elapsed);
      R.setText(byId('scan-active'), fmtDuration(sc.active));
      R.setText(byId('worker-label'), live ? 'CPU' : 'Last CPU');
      R.setText(byId('worker-cpu'), cpu);
      R.setText(byId('worker-ram'), ram);
      R.setText(byId('worker-peak'), memory(sc.peak));
      byId('worker-meter').hidden = sc.cpu === null;
      byId('worker-meter').value = sc.cpu || 0;
      byId('live-usage').hidden = !live;
      R.setText(byId('live-usage'), live ? 'Worker CPU ' + cpu + '  |  RAM ' + ram + '  |  Elapsed ' + elapsed : '');
    }

    function renderProgress() {
      var sc = S.scan;
      byId('scan-progress').value = sc.percent;
      var count = sc.done + ' / ' + (sc.total || '?') + ' checks';
      if (sc.state === 'done') {
        var c = sc.coverage;
        count = c ? c.ran + ' of ' + c.total + ' ran' : 'Final coverage unavailable';
        if (c) {
          [['gated','gated'],['needsElevation','elevation required'],['skippedQuick','skipped by profile'],
            ['notImplemented','not implemented'],['failed','failed']].forEach(function (pair) {
            if (c[pair[0]] || pair[0] === 'failed') count += ' / ' + c[pair[0]] + ' ' + pair[1];
          });
        }
      }
      R.setText(byId('scan-count'), count);
      R.setText(byId('scan-percent'), Math.round(sc.percent) + '%' + (sc.phase === 'post' ? ' (reports)' : ''));
      renderUsage();
      R.setText(byId('scan-eta'), sc.eta === null ? '-' : fmtDuration(sc.eta));
      R.setText(byId('scan-current'), sc.currentCheck || '-');
      byId('dashboard-progress').value = sc.percent;
      updateHeader();
    }

    function updateScanStatus() {
      var sc = S.scan;
      byId('scan-empty').hidden = !(sc.state === 'idle' && !sc.run);
      byId('scan-panel').hidden = sc.state === 'idle' && !sc.run;
      renderUsage();
      R.setText(byId('scan-state'), STATE_LABEL[sc.state] || sc.state);
      R.setText(byId('scan-target'), sc.target || '-');
      R.setText(byId('scan-run'), sc.run || '-');
      R.setText(byId('log-source'), sc.run || 'Start a scan to see log messages.');
      renderDashboard();
      updateHeader();
    }

    function renderScanAll() {
      renderTiles();
      renderProgress();
      updateScanStatus();
      updateButtons();
    }

    function updateButtons() {
      var ok = bridge.available;
      var st = S.scan.state;
      setDisabled(byId('btn-start'), !ok || isActive());
      setDisabled(byId('btn-browse-folder'), !ok);
      setDisabled(byId('btn-browse-file'), !ok);
      var pause = byId('btn-pause');
      var label = 'Pause';
      var enabled = false;
      var hint = '';
      if (S.scan.pauseAsk === true) {
        label = 'Pausing...';
      } else if (S.scan.pauseAsk === false) {
        label = 'Resuming...';
      } else if (st === 'paused' || st === 'pausing') {
        label = 'Resume'; enabled = true;
      } else if (st === 'running' && S.scan.phase === 'post') {
        // The audit holds only at a check boundary; after the last check it cannot pause.
        hint = 'The checks are done; the audit cannot pause while it writes the reports.';
      } else if (st === 'running') {
        enabled = true;
      }
      R.setText(pause, label);
      pause.title = hint;
      setDisabled(pause, !ok || !enabled);
      setDisabled(byId('btn-cancel'), !ok || ['starting', 'running', 'pausing', 'paused'].indexOf(st) < 0);
    }

    function updateTicker() {
      var want = isActive();
      if (want && S.ticker === null && typeof win.setInterval === 'function') {
        S.ticker = win.setInterval(function () {
          try {
            renderUsage();
            if (S.view === 'dashboard') overview.showClock(shownElapsed());
          } catch (e) { /* page gone */ }
        }, 1000);
      } else if (!want && S.ticker !== null) {
        win.clearInterval(S.ticker);
        S.ticker = null;
      }
    }

    function togglePause() {
      var st = S.scan.state;
      var want;
      if (S.scan.pauseAsk !== null) { return; }
      if (st === 'running' && S.scan.phase !== 'post') { want = true; } else if (st === 'paused' || st === 'pausing') { want = false; } else { return; }
      S.scan.pauseAsk = want;
      setScanError('');
      updateButtons();
      bridge.request('pauseScan', { paused: want }).then(null, function (err) {
        S.scan.pauseAsk = null;
        setScanError(errText(err));
        updateButtons();
      });
    }

    function openCancelDialog() {
      var dlg = byId('cancel-dialog');
      if (typeof dlg.showModal === 'function') { dlg.showModal(); } else { dlg.setAttribute('open', ''); }
      byId('cancel-no').focus();
    }

    function closeCancelDialog() {
      var dlg = byId('cancel-dialog');
      if (typeof dlg.close === 'function') { dlg.close(); } else { dlg.removeAttribute('open'); }
    }

    function confirmCancel() {
      closeCancelDialog();
      setScanError('');
      bridge.request('cancelScan').then(function () {
        if (isActive()) { S.scan.state = 'cancelling'; }
        updateScanStatus(); updateButtons();
      }, function (err) {
        setScanError(errText(err));
      });
      byId('btn-cancel').focus();
    }

    function addFeed(d) {
      var sc = S.scan;
      var feed = byId('scan-feed');
      feed.insertBefore(renderFeedItem(d), feed.firstChild);
      sc.feedShown += 1;
      while (sc.feedShown > FEED_MAX && feed.lastChild) {
        feed.removeChild(feed.lastChild);
        sc.feedShown -= 1;
        sc.feedHidden += 1;
      }
      byId('feed-empty').hidden = true;
      var more = byId('feed-more');
      more.hidden = sc.feedHidden === 0;
      R.setText(more, sc.feedHidden + ' earlier findings not shown');
    }

    function addLog(line) {
      var sc = S.scan;
      var box = byId('scan-log');
      var stick = (box.scrollHeight - box.scrollTop - box.clientHeight) < 40;
      box.appendChild(renderLogLine(line));
      sc.logLines += 1;
      while (sc.logLines > LOG_MAX && box.firstChild) {
        box.removeChild(box.firstChild);
        sc.logLines -= 1;
        sc.logDropped += 1;
      }
      R.setText(byId('log-count'), String(sc.logLines + sc.logDropped));
      var more = byId('log-more');
      more.hidden = sc.logDropped === 0;
      R.setText(more, sc.logDropped + ' earlier lines not shown, see run.log in the output folder');
      if (stick) { box.scrollTop = box.scrollHeight; }
    }

    function onState(d) {
      var st = str(d.state);
      if (SCAN_STATES.indexOf(st) < 0) { return; }
      var run = (typeof d.run === 'string' && d.run) ? d.run : null;
      if (ACTIVE_STATES.indexOf(st) >= 0 && run && run !== S.scan.run) {
        resetScan(run, d.outDir, d.target);
        if (isObj(d.counts)) {
          SEVERITIES.forEach(function (s) { if (num(d.counts[s]) !== null) { S.scan.counts[s] = d.counts[s]; } });
          renderTiles();
          R.setText(byId('feed-empty'), 'Earlier findings are in the counts above.');
        }
      }
      // Freeze the locally ticked elapsed time at the moment the state changes.
      var shown = shownElapsed();
      S.scan.state = st;
      if (shown !== null) { S.scan.elapsed = shown; S.scan.elapsedAt = now(); }
      if (run) { S.scan.run = run; }
      if (typeof d.outDir === 'string' && d.outDir) { S.scan.outDir = d.outDir; }
      if (typeof d.target === 'string' && d.target) { S.scan.target = d.target; }
      if (st === 'paused' || st === 'pausing' || st === 'running' || ACTIVE_STATES.indexOf(st) < 0) { S.scan.pauseAsk = null; }
      updateScanStatus();
      updateButtons();
      updateTicker();
    }

    function onProgress(d) {
      var sc = S.scan;
      var pct = num(d.percent);
      if (pct !== null) {
        pct = Math.max(0, Math.min(100, pct));
        if (pct > sc.percent) { sc.percent = pct; }
      }
      if (num(d.done) !== null && d.done >= 0) { sc.done = d.done; }
      if (num(d.total) !== null && d.total > 0) { sc.total = d.total; }
      if (d.phase === 'checks' || d.phase === 'post') { sc.phase = d.phase; }
      if (typeof d.currentCheck === 'string' && d.currentCheck) { sc.currentCheck = d.currentCheck; }
      if (num(d.elapsedSec) !== null) { sc.elapsed = d.elapsedSec; sc.elapsedAt = now(); }
      sc.eta = num(d.etaSec);
      sc.cpu = num(d.cpuPercent) !== null && d.cpuPercent >= 0 && d.cpuPercent <= 100 ? d.cpuPercent : null;
      sc.ram = num(d.ramMiB) !== null && d.ramMiB >= 0 ? d.ramMiB : null;
      sc.peak = num(d.peakMiB) !== null && d.peakMiB >= 0 ? d.peakMiB : null;
      sc.active = num(d.activeSec) !== null && d.activeSec >= 0 ? d.activeSec : null;
      overview.sample(sc);
      renderDashboard();
      renderProgress();
      updateButtons();
    }

    function onFinding(d) {
      var s = normSev(d.severity);
      if (s) { S.scan.counts[s] += 1; }
      renderTiles();
      addFeed(d);
    }

    function onDone(d) {
      var sc = S.scan;
      var st = (d.state === 'done' || d.state === 'failed' || d.state === 'cancelled') ? d.state : 'done';
      var shown = shownElapsed();
      sc.state = st;
      sc.coverage = d.coverage || null;
      sc.currentCheck = '';
      R.setText(byId('scan-slow'), '-');
      if (shown !== null) { sc.elapsed = shown; sc.elapsedAt = now(); }
      sc.pauseAsk = null;
      if (typeof d.run === 'string' && d.run) { sc.run = d.run; }
      if (typeof d.outDir === 'string' && d.outDir) { sc.outDir = d.outDir; }
      if (isObj(d.counts)) {
        for (var i = 0; i < SEVERITIES.length; i++) {
          var n = num(d.counts[SEVERITIES[i]]);
          if (n !== null && n >= 0) { sc.counts[SEVERITIES[i]] = n; }
        }
      }
      if (st === 'done') { sc.percent = 100; sc.phase = 'post'; }
      sc.eta = null;
      var total = num(d.findingsCount);
      var text;
      if (st === 'done') {
        text = 'Scan finished' + (total !== null ? ': ' + total + ' findings.' : '.');
      } else if (st === 'failed') {
        text = 'Scan failed.';
      } else {
        text = 'Scan cancelled.';
      }
      R.setText(byId('scan-done-text'), text);
      byId('scan-done').hidden = false;
      setScanError(str(d.error) ? 'Error: ' + str(d.error) : '');
      renderScanAll();
      updateTicker();
      var doneRun = sc.run;
      if (doneRun) {
        // Offer Triage only when it now holds the run that just ended; if loading it failed,
        // Triage still shows an older run and the button would open the wrong one.
        loadRun(doneRun, false, setScanError).then(function () {
          byId('btn-open-triage').hidden = S.tri.run !== doneRun || (st !== 'done' && !S.tri.complete);
        });
      }
    }

    // ------------------------------------------------------------ findings / triage

    function loadRun(run, switchToTriage, onError) {
      var args = {};
      if (typeof run === 'string' && run) { args.run = run; }
      S.loads += 1;
      return bridge.request('getFindings', args).then(function (d) {
        S.loads -= 1;
        applyFindings(d);
        if (switchToTriage) { showView('triage'); }
        flushLateEnrich();
      }, function (err) {
        S.loads -= 1;
        if (typeof onError === 'function') { onError(errText(err)); }
        flushLateEnrich();
      });
    }

    function flushLateEnrich() {
      while (S.loads === 0 && S.lateEnrich.length) { onEnriched(S.lateEnrich.shift()); }
    }

    function enrichStateOf(d) {
      var e = isObj(d.enrichment) ? d.enrichment : null;
      var st = e ? str(e.state) : '';
      return (ENRICH_STATES.indexOf(st) >= 0 && st !== 'cancelled') ? st : 'off';
    }

    function applyFindings(d) {
      var t = S.tri;
      var run = (typeof d.run === 'string' && d.run) ? d.run : null;
      var enrich = enrichStateOf(d);
      // Same run, but category and CVSS changed state (pending -> ready or failed): the
      // cached details carry the old values, so they are dropped and the selected one is
      // asked for again below.
      var refetch = run !== null && run === t.run && enrich !== t.enrich;
      if (run !== t.run) {
        t.details = Object.create(null);
        t.pending = Object.create(null);
        t.selected = null;
        t.detailError = '';
        t.ai = Object.create(null);
        renderQuery();
        renderSummary();
        t.sev = []; t.cat = []; t.conf = [];
        t.search = '';
        byId('search').value = '';
        S.reportStatus = Object.create(null);
      } else if (refetch) {
        t.details = Object.create(null);
        t.pending = Object.create(null);
        t.detailError = '';
      }
      t.enrich = enrich;
      t.enrichError = enrich === 'failed' ? str(d.enrichment.error) : '';
      t.enrichVersion = enrich === 'pending' ? str(d.enrichment.version) : '';
      t.run = run;
      t.outDir = (typeof d.outDir === 'string') ? d.outDir : null;
      t.complete = d.complete === true;
      t.findings = Array.isArray(d.findings) ? d.findings.filter(isObj) : [];
      t.reports = isObj(d.reports) ? d.reports : null;
      // Drop chips whose value is gone from the data.
      var present = collectFacets(t.findings);
      t.cat = t.cat.filter(function (c) { return present.cat.indexOf(c) >= 0; });
      t.conf = t.conf.filter(function (c) { return present.conf.indexOf(c) >= 0; });
      if (t.selected !== null && !findByIndex(t.selected)) { t.selected = null; }
      R.setText(byId('triage-run'), t.run || '-');
      renderSavedView(S.view);
      renderRecent();
      renderChips();
      renderTable();
      renderEnrichStatus();
      renderDetailPane();
      renderProveView();
      renderReportView();
      if (refetch && t.selected !== null) { openDetail(t.selected); }
    }

    function enrichText() {
      var t = S.tri;
      if (!t.run || !t.findings.length) { return ''; }
      if (t.enrich === 'pending') {
        return 'Category and CVSS are still being worked out; they fill in when ready. The list can be used meanwhile.';
      }
      if (t.enrich === 'failed') {
        return 'Category and CVSS could not be worked out: ' + (t.enrichError || 'no reason given');
      }
      if (t.enrich === 'cancelled') {
        return 'Category and CVSS were not worked out: that stopped when a new scan started. Open the run again from Target to work them out.';
      }
      return '';
    }

    // A line under the run name; an error look for failed, a plain note otherwise.
    function showEnrichStatus(msg, isError) {
      var e = byId('enrich-status');
      R.setText(e, msg || '');
      e.className = isError ? 'error' : 'muted';
      e.hidden = !msg;
    }

    function renderEnrichStatus() {
      showEnrichStatus(enrichText(), S.tri.enrich === 'failed');
    }

    // Puts the category and score of an 'enriched' event into the findings list in place.
    // false (nothing changed) when the event does not fit the list.
    function patchFindings(d) {
      var t = S.tri;
      var count = num(d.count);
      if (count === null || count < 1 || Math.floor(count) !== count) { return false; }
      var p = decodeEnrichPatch(d, count);
      if (!p) { return false; }
      var i, idx;
      for (i = 0; i < t.findings.length; i++) {
        idx = toIndex(t.findings[i].index);
        if (idx === null || idx >= count) { return false; }
      }
      for (i = 0; i < t.findings.length; i++) {
        idx = toIndex(t.findings[i].index);
        t.findings[i].category = p.cat[idx];
        t.findings[i].cvss = p.cvss[idx];
      }
      return true;
    }

    // The host finished, failed or stopped working out category and CVSS for a run. Only
    // the run on screen while it is still pending matters, and only the enrichment whose
    // version the last getFindings reply named. ready: patch the list in place (or read the
    // run again if the event does not fit); failed / cancelled: say so; reread: the host
    // read findings.json again while the work ran, so read the run again for the new list
    // and the version of the new work.
    function onEnriched(d) {
      var t = S.tri;
      if (S.loads > 0) {
        S.lateEnrich.push(d);
        if (S.lateEnrich.length > LATE_MAX) { S.lateEnrich.shift(); }
        return;
      }
      var run = (typeof d.run === 'string' && d.run) ? d.run : null;
      if (!run || run !== t.run || t.enrich !== 'pending') { return; }
      var st = str(d.state);
      var same = !!t.enrichVersion && str(d.version) === t.enrichVersion;
      if (st === 'reread') {
        if (!same) { return; }
        // Details loaded so far may be of the old file.
        t.enrichVersion = '';
        t.details = Object.create(null);
        t.pending = Object.create(null);
        t.detailError = '';
        loadRun(run, false, function (msg) {
          if (S.tri.run !== run) { return; }
          showEnrichStatus('The findings changed and could not be read again: ' + msg, true);
        }).then(function () {
          if (S.tri.run === run && S.tri.selected !== null) { openDetail(S.tri.selected); }
        });
        return;
      }
      if (st === 'failed' || st === 'cancelled') {
        if (!same) { return; }
        t.enrich = st;
        t.enrichError = st === 'failed' ? (str(d.error) || 'no reason given') : '';
        renderChips();
        renderEnrichStatus();
        renderDetailPane();
        return;
      }
      if (st !== 'ready') { return; }
      if (!same || !patchFindings(d)) {
        loadRun(run, false, function (msg) {
          if (S.tri.run !== run) { return; }
          showEnrichStatus('Category and CVSS are done, but the findings could not be read again: ' + msg, true);
        });
        return;
      }
      t.enrich = 'ready';
      if (S.view === 'graph') renderSavedView('graph');
      t.enrichError = '';
      t.enrichVersion = '';
      // Loaded details still say pending: drop them and ask again for the selected one.
      t.details = Object.create(null);
      t.pending = Object.create(null);
      t.detailError = '';
      var present = collectFacets(t.findings);
      t.cat = t.cat.filter(function (c) { return present.cat.indexOf(c) >= 0; });
      renderChips();
      renderTable();
      renderEnrichStatus();
      renderDetailPane();
      renderProveView();
      if (t.selected !== null) { openDetail(t.selected); }
    }

    function findByIndex(idx) {
      var list = S.tri.findings;
      for (var i = 0; i < list.length; i++) {
        if (toIndex(list[i].index) === idx) { return list[i]; }
      }
      return null;
    }

    function collectFacets(list) {
      var cat = [], conf = [];
      for (var i = 0; i < list.length; i++) {
        var cs = asArray(list[i].category);
        for (var j = 0; j < cs.length; j++) {
          var c = str(cs[j]);
          if (c && cat.indexOf(c) < 0) { cat.push(c); }
        }
        var g = str(list[i].confidence);
        if (g && conf.indexOf(g) < 0) { conf.push(g); }
      }
      cat.sort(function (a, b) { return a.toLowerCase().localeCompare(b.toLowerCase(), undefined, { numeric: true }); });
      conf.sort(function (a, b) { return confRank(b) - confRank(a) || a.localeCompare(b); });
      return { cat: cat, conf: conf };
    }

    function toggleIn(list, value) {
      var i = list.indexOf(value);
      if (i >= 0) { list.splice(i, 1); } else { list.push(value); }
    }

    // A filter toggle changes the chip in place. Counts and the chip set come from all
    // findings of the run and do not change, and keeping the node keeps keyboard focus on it.
    function toggleChip(list, value, btn) {
      toggleIn(list, value);
      btn.setAttribute('aria-pressed', list.indexOf(value) >= 0 ? 'true' : 'false');
      showCatCount();
      renderTable();
    }

    function showCatCount() {
      var n = S.tri.cat.length;
      R.setText(byId('cat-summary'), n ? 'Category (' + n + ' selected)' : 'Category');
    }

    // While category is pending (or did not come) the empty filter says so, not 'none'.
    function catEmptyText() {
      var st = S.tri.enrich;
      if (!S.tri.findings.length) { return 'none'; }
      if (st === 'pending') { return 'pending'; }
      if (st === 'failed' || st === 'cancelled') { return 'not available'; }
      return 'none';
    }

    function renderChips() {
      var t = S.tri;
      var counts = countBySeverity(t.findings);
      var facets = collectFacets(t.findings);
      var sevBox = byId('chips-sev');
      R.clear(sevBox);
      SEVERITIES.forEach(function (s) {
        var b = renderChip(s, counts[s], t.sev.indexOf(s) >= 0, function () {
          toggleChip(t.sev, s, b);
        }, 'chip-' + s.toLowerCase());
        sevBox.appendChild(b);
      });
      var catBox = byId('chips-cat');
      R.clear(catBox);
      facets.cat.forEach(function (c) {
        var b = renderChip(c, null, t.cat.indexOf(c) >= 0, function () {
          toggleChip(t.cat, c, b);
        });
        catBox.appendChild(b);
      });
      showCatCount();
      if (!facets.cat.length) { catBox.appendChild(h('span', { className: 'muted' }, catEmptyText())); }
      var confBox = byId('chips-conf');
      R.clear(confBox);
      facets.conf.forEach(function (c) {
        var b = renderChip(c, null, t.conf.indexOf(c) >= 0, function () {
          toggleChip(t.conf, c, b);
        });
        confBox.appendChild(b);
      });
      if (!facets.conf.length) { confBox.appendChild(h('span', { className: 'muted' }, 'none')); }
    }

    function detailEvidence(f) {
      var idx = toIndex(f.index);
      var d = idx === null ? null : S.tri.details[idx];
      return d ? str(d.evidence) : '';
    }

    function renderTable() {
      var t = S.tri;
      var needle = t.search.trim().toLowerCase();
      var rows = [];
      for (var i = 0; i < t.findings.length; i++) {
        var f = t.findings[i];
        if (matchesFilters(f, t, needle, needle ? detailEvidence(f) : '')) { rows.push(f); }
      }
      rows = sortFindings(rows, t.sortKey, t.sortDir);
      var limit = Math.min(rows.length, TABLE_MAX);
      t.displayed = [];
      var body = byId('findings-body');
      R.clear(body);
      var selectedShown = false;
      for (var r = 0; r < limit; r++) {
        var idx = toIndex(rows[r].index);
        if (idx === null) { continue; }
        t.displayed.push(idx);
        var sel = idx === t.selected;
        if (sel) { selectedShown = true; }
        body.appendChild(renderFindingRow(rows[r], { selected: sel, onClick: onRowClick, onKeyDown: onRowKey }));
      }
      if (!selectedShown && body.firstChild) { body.firstChild.tabIndex = 0; }
      var more = byId('table-more');
      more.hidden = rows.length <= TABLE_MAX;
      R.setText(more, 'Showing the first ' + TABLE_MAX + ' of ' + rows.length + ' matching findings. Narrow the filters to see the rest.');
      var status = byId('triage-status');
      var msg = '';
      if (!t.run) {
        msg = 'No run loaded. Start a scan, or open a recent run from Target.';
      } else if (!t.findings.length) {
        msg = t.complete ? 'This run has no findings.' : (isActive() ? 'Findings appear here when the scan finishes.' : 'This scan did not finish, so it has no saved findings.');
      } else if (!rows.length) {
        msg = 'Nothing matches the filters.';
      }
      R.setText(status, msg);
      status.hidden = !msg;
      byId('triage-main').hidden = !t.run || !t.findings.length;
      byId('ai-query-row').hidden = !t.run || !t.findings.length;
      R.setText(byId('triage-count'), t.findings.length ? rows.length + ' of ' + t.findings.length + ' shown' : '');
      Object.keys(SORT_KEYS).forEach(function (k) {
        var th = byId('th-' + k);
        th.setAttribute('aria-sort', k === t.sortKey ? (t.sortDir === 'desc' ? 'descending' : 'ascending') : 'none');
      });
    }

    function rowFor(idx) {
      var rows = byId('findings-body').children;
      for (var i = 0; i < rows.length; i++) {
        if (rows[i].getAttribute('data-index') === String(idx)) { return rows[i]; }
      }
      return null;
    }

    function markSelected(idx, focus) {
      S.tri.selected = idx;
      var rows = byId('findings-body').children;
      for (var i = 0; i < rows.length; i++) {
        var on = rows[i].getAttribute('data-index') === String(idx);
        rows[i].setAttribute('aria-selected', on ? 'true' : 'false');
        rows[i].tabIndex = on ? 0 : -1;
        rows[i].className = on ? 'frow selected' : 'frow';
      }
      var row = rowFor(idx);
      if (row && focus) {
        row.focus();
        if (typeof row.scrollIntoView === 'function') { row.scrollIntoView({ block: 'nearest' }); }
      }
    }

    function onRowClick(idx) {
      if (idx === null) { return; }
      markSelected(idx, true);
      openDetail(idx);
    }

    function onRowKey(e, idx) {
      var list = S.tri.displayed;
      var pos = list.indexOf(idx);
      var k = e.key;
      var next = -1;
      if (k === 'ArrowDown') { next = Math.min(list.length - 1, pos + 1); }
      else if (k === 'ArrowUp') { next = Math.max(0, pos - 1); }
      else if (k === 'Home') { next = 0; }
      else if (k === 'End') { next = list.length - 1; }
      else if (k === 'Enter') {
        e.preventDefault();
        markSelected(idx, true);
        openDetail(idx);
        return;
      } else {
        return;
      }
      e.preventDefault();
      if (next >= 0 && next < list.length) {
        var moved = list[next] !== idx;
        markSelected(list[next], true);
        // The detail pane and Prove follow the selection.
        if (moved) { openDetail(list[next]); }
      }
    }

    // Shows the detail of finding idx, asking the host once per finding. A reply is drawn
    // only while its finding is still the selected one of the same run.
    function openDetail(idx) {
      var t = S.tri;
      t.selected = idx;
      t.detailError = '';
      if (!t.details[idx] && !t.pending[idx]) {
        var run = t.run;
        var pend = t.pending;
        pend[idx] = true;
        var args = { index: idx };
        if (run) { args.run = run; }
        bridge.request('getFinding', args).then(function (d) {
          if (t.run !== run) { return; }
          if (!d || !isObj(d.finding)) { throw new Error('The host returned no finding.'); }
          t.details[idx] = d.finding;
        }).then(function () {
          delete pend[idx];
          if (t.run === run && t.selected === idx) { renderDetailPane(); renderProveView(); }
        }, function (err) {
          delete pend[idx];
          if (t.run === run && t.selected === idx) { t.detailError = errText(err); renderDetailPane(); renderProveView(); }
        });
      }
      renderDetailPane();
      renderProveView();
    }

    function renderQuery() {
      var q = S.tri.ai.query || {};
      byId('ai-query-btn').disabled = !!q.busy;
      byId('ai-query-btn').textContent = q.busy ? 'Working...' : 'Ask';
      byId('ai-query-answer').hidden = !q.text;
      R.setText(byId('ai-query-answer'), q.text || '');
    }
    function submitQuery() {
      var store = S.tri.ai;
      var q = byId('ai-query').value.trim();
      if (!q || (store.query && store.query.busy)) { return; }
      store.query = { busy: true, text: '' };
      renderQuery();
      var args = { question: q };
      if (S.tri.run) { args.run = S.tri.run; }
      askAi('queryFindings', args, function (text) {
        store.query = { busy: false, text: text };
        if (S.tri.ai === store) { renderQuery(); }
      });
    }
    function renderSummary() {
      var s = S.tri.ai.summary || {};
      byId('ai-summary-btn').disabled = !!s.busy;
      byId('ai-summary-btn').textContent = s.busy ? 'Working...' : 'Summary';
      byId('ai-summary-answer').hidden = !s.text;
      R.setText(byId('ai-summary-answer'), s.text || '');
    }
    function submitSummary() {
      var store = S.tri.ai;
      if (store.summary && store.summary.busy) { return; }
      store.summary = { busy: true, text: '' };
      renderSummary();
      var args = {};
      if (S.tri.run) { args.run = S.tri.run; }
      askAi('aiSummary', args, function (text) {
        store.summary = { busy: false, text: text };
        if (S.tri.ai === store) { renderSummary(); }
      });
    }

    function renderDetailPane() {
      var t = S.tri;
      var empty = byId('detail-empty');
      var body = byId('detail-body');
      if (t.selected === null) {
        R.setText(empty, 'Select a finding to see its details. Up and Down move, Enter opens.');
        empty.hidden = false;
        body.hidden = true;
        R.clear(body);
        return;
      }
      var d = t.details[t.selected];
      if (!d) {
        R.setText(empty, t.detailError ? 'Could not load the finding: ' + t.detailError : 'Loading...');
        empty.hidden = false;
        body.hidden = true;
        R.clear(body);
        return;
      }
      empty.hidden = true;
      var key = t.selected;
      var state = t.ai[key] || (t.ai[key] = {});
      R.replace(body, renderDetail(d, { enrich: t.enrich, onProve: function () { showView('prove'); }, ai: state,
        onAi: function (cmd, btn) {
          state[cmd] = { busy: true, text: '' };
          btn.disabled = true;
          btn.textContent = 'Working...';
          var args = { index: key };
          if (t.run) { args.run = t.run; }
          askAi(cmd, args, function (text) {
            state[cmd] = { busy: false, text: text };
            if (t.ai[key] === state && t.selected === key) { renderDetailPane(); }
          });
        } }));
      body.hidden = false;
    }

    // ------------------------------------------------------------ prove

    function copyText(text, statusEl, preEl) {
      var clip = win.navigator ? win.navigator.clipboard : null;
      var fallback = function (why) {
        var sel = (typeof win.getSelection === 'function') ? win.getSelection() : null;
        if (sel && preEl && typeof sel.selectAllChildren === 'function') {
          sel.selectAllChildren(preEl);
          R.setText(statusEl, why + ' Press Ctrl+C to copy the selected text.');
        } else {
          R.setText(statusEl, why);
        }
      };
      if (!clip || typeof clip.writeText !== 'function') { fallback('Clipboard is not available.'); return; }
      clip.writeText(text).then(function () {
        R.setText(statusEl, 'Copied.');
      }, function (err) {
        fallback('Copy failed: ' + errText(err) + '.');
      });
    }

    function renderProveView() {
      var t = S.tri;
      var d = t.selected === null ? null : t.details[t.selected];
      var empty = byId('prove-empty');
      var body = byId('prove-body');
      if (!d) {
        R.setText(empty, t.selected === null ? 'Select a finding in Triage first.' :
          (t.detailError ? 'Could not load the finding: ' + t.detailError : 'The selected finding is still loading.'));
        empty.hidden = false;
        body.hidden = true;
        R.clear(body);
        return;
      }
      empty.hidden = true;
      R.replace(body, renderProve(d, { onCopy: copyText }));
      body.hidden = false;
    }

    // ------------------------------------------------------------ report

    function availability(fmt) {
      if (S.reportStatus[fmt]) { return S.reportStatus[fmt]; }
      var r = S.tri.reports;
      if (r && typeof r[fmt] === 'boolean') { return r[fmt] ? 'Generated' : 'Not generated'; }
      if (fmt === 'json') { return S.tri.complete ? 'Generated' : 'Not written yet'; }
      return S.tri.complete ? 'Checked when you export' : 'Run not complete';
    }

    function setReportStatus(msg) {
      var e = byId('report-status');
      R.setText(e, msg || '');
      e.hidden = !msg;
    }

    function exportFormat(fmt) {
      var args = { format: fmt };
      if (S.tri.run) { args.run = S.tri.run; }
      var run = S.tri.run;
      S.reportStatus[fmt] = 'Waiting for the save dialog...';
      updateFormatStatus(fmt);
      bridge.request('exportReport', args).then(function (d) {
        if (S.tri.run !== run) { return; }
        S.reportStatus[fmt] = (d && typeof d.saved === 'string' && d.saved) ? 'Saved to ' + d.saved : 'Export cancelled.';
        updateFormatStatus(fmt);
      }, function (err) {
        if (S.tri.run !== run) { return; }
        S.reportStatus[fmt] = errText(err);
        updateFormatStatus(fmt);
      });
    }

    // Only the availability cell changes, so the Export button keeps its node and focus.
    function updateFormatStatus(fmt) {
      var rows = byId('report-formats').children;
      for (var i = 0; i < rows.length; i++) {
        if (rows[i].getAttribute('data-fmt') === fmt) {
          R.setText(rows[i].children[2], availability(fmt));
          return;
        }
      }
      renderReportView();
    }

    function openFolder() {
      setReportStatus('');
      var args = {};
      if (S.tri.run) { args.run = S.tri.run; }
      bridge.request('openOutputFolder', args).then(null, function (err) {
        setReportStatus(errText(err));
      });
    }

    function renderReportView() {
      var t = S.tri;
      byId('report-empty').hidden = !!t.run;
      byId('report-body').hidden = !t.run;
      if (!t.run) { return; }
      R.setText(byId('report-run'), t.run);
      R.setText(byId('report-outdir'), t.outDir || '-');
      byId('report-partial').hidden = t.complete || isActive();
      R.replace(byId('report-counts'), renderCountTiles(loadedCounts()));
      var body = byId('report-formats');
      R.clear(body);
      FORMATS.forEach(function (spec) {
        var row = renderFormatRow(spec, availability(spec.fmt), exportFormat);
        setDisabled(row.lastChild.firstChild, !!t.reports && t.reports[spec.fmt] === false);
        body.appendChild(row);
      });
    }

    // ------------------------------------------------------------ wiring

    // ---------------------------------------------------------------- agent
    // The interactive Agent tab. One turn = agentConverse off the UI thread on the aiReply
    // ticket (via askAi, so the AI model settings are carried). The host returns a JSON array
    // whose single object is the turn result: Reply, Steps, History, Pending. ag.view is the
    // clean transcript the page shows; ag.history is the opaque context blob handed straight
    // back as the next turn's history. Read tools run on their own; an action tool comes back
    // as Pending for the analyst to confirm, and the confirmed action is re-sent in 'confirm'.
    var ag = { view: [], history: '', busy: false, pending: null, inited: false };
    function agRun() { return (S.scan && S.scan.run) ? S.scan.run : ''; }
    function agInit() {
      if (ag.inited) { return; }
      ag.inited = true;
      agRender();
    }
    function agBubble(role, text) {
      return h('div', { className: 'ag-msg ag-' + (role === 'user' ? 'user' : 'bot') },
        h('div', { className: 'ag-role' }, role === 'user' ? 'You' : 'Agent'),
        h('div', { className: 'ag-text wrap-any' }, str(text)));
    }
    function agSteps(steps) {
      if (!steps || !steps.length) { return null; }
      var items = steps.map(function (s) {
        var kids = [h('span', { className: 'ag-tool' }, str(s.tool) + (s.confirmed ? ' (ran, confirmed)' : ''))];
        if (s.thought) { kids.push(h('span', { className: 'muted' }, '  ' + str(s.thought))); }
        return h('li', {}, kids);
      });
      return h('details', { className: 'ag-stepbox' },
        h('summary', {}, steps.length + ' tool step' + (steps.length === 1 ? '' : 's')),
        h('ul', { className: 'ag-steplist' }, items));
    }
    function agRender() {
      var box = byId('ag-transcript');
      var kids = [];
      if (!ag.view.length) {
        kids.push(h('p', { className: 'muted' }, 'No messages yet. Load a run on the Triage tab, then ask about a finding.'));
      }
      ag.view.forEach(function (m) {
        kids.push(agBubble(m.role, m.content));
        if (m.role === 'bot' && m.steps) { var sl = agSteps(m.steps); if (sl) { kids.push(sl); } }
      });
      R.replace.apply(R, [box].concat(kids));
      box.scrollTop = box.scrollHeight;
    }
    function agBusy(on) {
      ag.busy = on;
      setDisabled(byId('ag-send'), on);
      setDisabled(byId('ag-input'), on);
    }
    function agResult(text) {
      var arr; try { arr = JSON.parse(text); } catch (e) { return null; }
      if (Object.prototype.toString.call(arr) === '[object Array]') { return arr.length ? arr[0] : null; }
      return arr;
    }
    function agShowPending(p) {
      ag.pending = p;
      var bar = byId('ag-pending');
      var run = h('button', { type: 'button', className: 'btn primary' }, 'Run this');
      run.addEventListener('click', function () { var act = ag.pending; ag.pending = null; bar.hidden = true; agSend(act); });
      var skip = h('button', { type: 'button', className: 'btn' }, 'Not now');
      skip.addEventListener('click', function () { ag.pending = null; bar.hidden = true; R.setText(byId('ag-status'), 'Action dismissed.'); });
      R.replace(bar,
        h('p', {}, h('strong', {}, 'The agent wants to run an action that touches the target:')),
        h('pre', { className: 'ag-cmd wrap-any' }, str(p.preview)),
        h('p', { className: 'muted' }, 'This probes or launches the target. Run it only in a lab you control.'),
        h('div', { className: 'row' }, run, skip));
      bar.hidden = false;
    }
    function agSend(confirmAct) {
      if (ag.busy) { return; }
      var msg;
      if (confirmAct) {
        msg = 'I approve running ' + str(confirmAct.tool) + '. Continue.';
      } else {
        msg = byId('ag-input').value.trim();
        if (!msg) { R.setText(byId('ag-status'), 'Type a message first.'); return; }
        ag.view.push({ role: 'user', content: msg });
        byId('ag-input').value = '';
        agRender();
      }
      byId('ag-pending').hidden = true;
      agBusy(true);
      R.setText(byId('ag-status'), 'Thinking...');
      var args = { message: msg, history: ag.history || '' };
      var run = agRun(); if (run) { args.run = run; }
      if (confirmAct) { args.confirm = JSON.stringify(confirmAct); }
      askAi('agentConverse', args, function (text) {
        agBusy(false);
        if (str(text).indexOf('Error: ') === 0) { R.setText(byId('ag-status'), str(text)); return; }
        var res = agResult(text);
        if (!res) { R.setText(byId('ag-status'), 'The agent returned no usable reply.'); return; }
        if (typeof res.History === 'string') { ag.history = res.History; }
        if (res.Reply) { ag.view.push({ role: 'bot', content: res.Reply, steps: res.Steps || null }); agRender(); }
        else if (res.Steps && res.Steps.length) { ag.view.push({ role: 'bot', content: '(worked through ' + res.Steps.length + ' step(s))', steps: res.Steps }); agRender(); }
        if (res.Pending) { agShowPending(res.Pending); R.setText(byId('ag-status'), ''); }
        else { ag.pending = null; R.setText(byId('ag-status'), ''); }
      });
    }
    function agClear() {
      ag.view = []; ag.history = ''; ag.pending = null;
      byId('ag-pending').hidden = true;
      R.setText(byId('ag-status'), '');
      agRender();
    }

    // ---------------------------------------------------------------- toolbox
    // Standalone offline utilities. Each sends one request and shows text in its own pre.
    function tbShow(outId, text) { var el = byId(outId); el.hidden = false; R.setText(el, str(text)); }
    function tbErr(outId, err) { tbShow(outId, errText(err)); }
    function tbRun(cmd, args, outId) {
      bridge.request(cmd, args).then(function (r) {
        tbShow(outId, (r && typeof r.text === 'string') ? r.text : '(no output)');
      }, function (err) { tbErr(outId, err); });
    }
    function tbDecode() {
      var token = byId('tb-dec-token').value.trim();
      if (!token) { tbShow('tb-dec-out', 'Paste a JWT token first.'); return; }
      tbRun('toolJwtDecode', { token: token }, 'tb-dec-out');
    }
    function tbCrack() {
      var token = byId('tb-crack-token').value.trim();
      if (!token) { tbShow('tb-crack-out', 'Paste a JWT token first.'); return; }
      tbShow('tb-crack-out', 'Cracking (offline wordlist)...');
      setDisabled(byId('tb-crack-run'), true);
      bridge.request('toolJwtCrack', { token: token }).then(function (r) {
        setDisabled(byId('tb-crack-run'), false);
        tbShow('tb-crack-out', (r && typeof r.text === 'string') ? r.text : '(no output)');
      }, function (err) { setDisabled(byId('tb-crack-run'), false); tbErr('tb-crack-out', err); });
    }
    function tbHashText() {
      var text = byId('tb-hash-text').value;
      if (!text) { tbShow('tb-hash-out', 'Enter text to hash, or pick a file.'); return; }
      tbRun('toolHash', { text: text }, 'tb-hash-out');
    }
    function tbHashFile() {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (!d || !d.path) { return; }
        byId('tb-hash-text').value = '';
        tbShow('tb-hash-out', 'Hashing ' + d.path + '...');
        tbRun('toolHash', { path: d.path }, 'tb-hash-out');
      }, function (err) { tbErr('tb-hash-out', err); });
    }
    function tbEncode() {
      tbRun('toolEncode', { text: byId('tb-enc-in').value, op: byId('tb-enc-op').value }, 'tb-enc-out');
    }
    function tbCertBrowse() {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (d && d.path) { byId('tb-cert-path').value = d.path; }
      }, function (err) { tbErr('tb-cert-out', err); });
    }
    function tbCertInspect() {
      var path = byId('tb-cert-path').value.trim();
      if (!path) { tbShow('tb-cert-out', 'Browse to a certificate file first.'); return; }
      tbRun('toolCert', { path: path }, 'tb-cert-out');
    }

    // ------------------------------------------------------------ procmon
    // Read-only live process monitor. The client polls procSnapshot on a timer; capture-mode
    // diffing is client-side. Stop just clears the timer -- the bridge holds no monitor state.
    var pm = { timer: 0, mode: 'live', running: false, pid: 0, req: 0, end: 0, baselined: false, procs: [], log: [], seen: null };
    function pmStatus(t) { R.setText(byId('pm-status'), t); }
    function renderProcmon() { if (!pm.procs.length) { pmRefresh(); } }
    function pmSetMode(m) {
      if (pm.running) { return; }
      pm.mode = m;
      byId('pm-live').setAttribute('aria-pressed', m === 'live' ? 'true' : 'false');
      byId('pm-cap').setAttribute('aria-pressed', m === 'capture' ? 'true' : 'false');
      R.setText(byId('pm-interval-label'), m === 'live' ? 'Refresh interval (s)' : 'Capture duration (s, 0 = until Stop)');
      byId('pm-interval').value = m === 'live' ? '2' : '20';
    }
    function pmRefresh() {
      bridge.request('procList', {}).then(function (reply) {
        pm.procs = (reply && reply.processes) || [];
        var sel = byId('pm-proc');
        var cur = sel.value;
        var opts = pm.procs.map(function (p) { return h('option', { value: String(p.pid) }, str(p.name) + '  (pid ' + str(p.pid) + ')'); });
        R.replace.apply(R, [sel].concat(opts));
        if (cur) { sel.value = cur; }
        if (!pm.running) { pmStatus(pm.procs.length + ' process' + (pm.procs.length === 1 ? '' : 'es') + ' listed. Pick one or type a PID, choose a mode, then Start.'); }
      }, function (err) { pmStatus('Could not list processes. ' + errText(err)); });
    }
    function pmResolvePid() {
      var typed = byId('pm-pid').value.trim();
      if (typed) { var n = parseInt(typed, 10); return (n > 0 && String(n) === typed) ? n : 0; }
      var n2 = parseInt(byId('pm-proc').value, 10);
      return n2 > 0 ? n2 : 0;
    }
    function pmDelay() {
      if (pm.mode === 'capture') { return 1000; }
      var n = parseInt(byId('pm-interval').value, 10);
      return Math.max(1, isNaN(n) ? 2 : n) * 1000;
    }
    function pmStart() {
      if (pm.running) { return; }
      var pid = pmResolvePid();
      if (!pid) { pmStatus('No process selected. Refresh and pick one, or type a PID.'); return; }
      pm.pid = pid; pm.running = true; pm.req++; pm.log = []; pm.baselined = false;
      pm.seen = { mod: {}, conn: {}, listen: {}, pipe: {}, child: {} };
      if (pm.mode === 'capture') {
        var dur = parseInt(byId('pm-interval').value, 10);
        pm.end = (dur > 0) ? now() + dur * 1000 : 0;
      } else { pm.end = 0; }
      R.setText(byId('pm-out'), 'Starting...');
      setDisabled(byId('pm-start'), true); setDisabled(byId('pm-stop'), false);
      setDisabled(byId('pm-live'), true); setDisabled(byId('pm-cap'), true);
      pmStatus((pm.mode === 'live' ? 'Live watch' : 'Activity capture') + ' on pid ' + pid + '.');
      pmPoll();
    }
    function pmStop(msg) {
      if (pm.timer) { win.clearTimeout(pm.timer); pm.timer = 0; }
      pm.running = false; pm.req++;
      setDisabled(byId('pm-start'), false); setDisabled(byId('pm-stop'), true);
      setDisabled(byId('pm-live'), false); setDisabled(byId('pm-cap'), false);
      if (msg) { pmStatus(msg); }
    }
    function pmPoll() {
      if (!pm.running) { return; }
      var token = pm.req;
      bridge.request('procSnapshot', { pid: pm.pid, modFilter: byId('pm-filter').value.trim() }).then(function (snap) {
        if (token !== pm.req || !pm.running) { return; }
        if (snap && snap.exited) {
          if (pm.mode === 'capture') { pm.log.push('[' + str(snap.ts) + '] process exited'); R.setText(byId('pm-out'), pm.log.join('\n')); }
          else { R.setText(byId('pm-out'), 'Process exited.'); }
          pmStop('Process exited.'); return;
        }
        if (pm.mode === 'live') { pmRenderLive(snap); } else { pmDiffCapture(snap); }
        if (pm.mode === 'capture' && pm.end && now() >= pm.end) {
          pm.log.push('-- capture complete --'); R.setText(byId('pm-out'), pm.log.join('\n')); pmStop('Capture complete.'); return;
        }
        pm.timer = win.setTimeout(pmPoll, pmDelay());
      }, function (err) {
        if (token !== pm.req || !pm.running) { return; }
        pmStop('Snapshot failed: ' + errText(err));
      });
    }
    function pmLine(label, pad, val) { return '  ' + (label + '             ').slice(0, 13) + str(val); }
    function pmRenderLive(s) {
      if (!s || !s.process) { R.setText(byId('pm-out'), 'No data.'); return; }
      var p = s.process, m = s.memory || {};
      var L = [];
      L.push('monitoring -- ' + str(s.ts)); L.push('');
      L.push('PROCESS');
      L.push(pmLine('Name / PID', 0, str(p.name) + '  (' + str(p.pid) + ')' + (p.ppid ? '    parent ' + str(p.ppid) : '')));
      L.push(pmLine('Path', 0, p.path));
      if (p.description) { L.push(pmLine('Description', 0, p.description)); }
      if (p.company) { L.push(pmLine('Company', 0, p.company)); }
      if (p.product || p.version) { L.push(pmLine('Product', 0, str(p.product) + (p.version ? '  (v' + str(p.version) + ')' : ''))); }
      if (p.user) { L.push(pmLine('User', 0, p.user)); }
      L.push(pmLine('Started', 0, p.started));
      L.push(pmLine('Priority', 0, str(p.priority) + '    session ' + str(p.session)));
      if (p.command) { L.push(pmLine('Command', 0, p.command)); }
      L.push(''); L.push('MEMORY');
      L.push(pmLine('Working set', 0, str(m.workingSetMB) + ' MB'));
      L.push(pmLine('Private', 0, str(m.privateMB) + ' MB'));
      L.push(pmLine('Peak WS', 0, str(m.peakWsMB) + ' MB'));
      L.push(pmLine('Virtual', 0, str(m.virtualMB) + ' MB'));
      L.push(pmLine('Handles', 0, str(m.handles) + '    threads ' + str(m.threads) + '    cpu ' + str(m.cpu) + 's'));
      var mods = s.modules || [];
      var wp = mods.filter(function (x) { return x.writablePath; }).length;
      var mh = mods.length + (s.moduleTotal > mods.length ? ' of ' + s.moduleTotal : '');
      if (wp) { mh += '  !! ' + wp + ' WRITABLE PATH'; }
      L.push(''); L.push('MODULES (' + mh + ')');
      mods.forEach(function (x) { L.push((x.writablePath ? '  !! ' : '     ') + str(x.name) + '   ' + str(x.path)); });
      var est = s.tcpEstablished || [];
      L.push(''); L.push('TCP ESTABLISHED (' + est.length + ')');
      if (!est.length) { L.push('     (none)'); } else { est.forEach(function (c) { L.push('     ' + str(c.local) + ' -> ' + str(c.remote) + '    ' + str(c.state)); }); }
      var lis = s.tcpListen || [];
      L.push(''); L.push('LISTENING TCP (' + lis.length + ')');
      if (!lis.length) { L.push('     (none)'); } else { lis.forEach(function (x) { L.push('     ' + str(x)); }); }
      var udp = s.udp || [];
      L.push(''); L.push('UDP ENDPOINTS (' + udp.length + ')');
      if (!udp.length) { L.push('     (none)'); } else { udp.forEach(function (x) { L.push('     ' + str(x)); }); }
      var pipes = s.pipes || [];
      L.push(''); L.push('NAMED PIPES -- process match (' + pipes.length + ')');
      if (!pipes.length) { L.push('     (none matching process name)'); } else { pipes.forEach(function (x) { L.push('     ' + str(x)); }); }
      var kids = s.children || [];
      L.push(''); L.push('CHILD PROCESSES (' + kids.length + ')');
      if (!kids.length) { L.push('     (none)'); } else { kids.forEach(function (k) { L.push('     ' + str(k.name) + '  (pid ' + str(k.pid) + ')'); }); }
      var out = byId('pm-out'); var top = out.scrollTop;
      R.setText(out, L.join('\n')); out.scrollTop = top;
    }
    function pmDiffCapture(s) {
      var ts = str(s.ts);
      var baseline = !pm.baselined;
      var added = [];
      (s.modules || []).forEach(function (x) {
        if (x.path && !pm.seen.mod[x.path]) { pm.seen.mod[x.path] = 1; if (!baseline) { added.push('[' + ts + '] MODULE  ' + str(x.path)); if (x.writablePath) { added.push('  !! WRITABLE PATH  loaded from a user-writable dir'); } } }
      });
      (s.tcpEstablished || []).forEach(function (c) {
        var k = c.local + '->' + c.remote;
        if (!pm.seen.conn[k]) { pm.seen.conn[k] = 1; if (!baseline) { added.push('[' + ts + '] TCP     ' + str(c.local) + ' -> ' + str(c.remote) + ' [' + str(c.state) + ']'); } }
      });
      (s.tcpListen || []).forEach(function (x) {
        var k = 'L:' + x;
        if (!pm.seen.listen[k]) { pm.seen.listen[k] = 1; if (!baseline) { added.push('[' + ts + '] LISTEN  TCP ' + str(x) + ' (new listening port)'); } }
      });
      (s.udp || []).forEach(function (x) {
        var k = 'U:' + x;
        if (!pm.seen.listen[k]) { pm.seen.listen[k] = 1; if (!baseline) { added.push('[' + ts + '] LISTEN  UDP ' + str(x) + ' (new UDP endpoint)'); } }
      });
      (s.pipes || []).forEach(function (x) {
        if (!pm.seen.pipe[x]) { pm.seen.pipe[x] = 1; if (!baseline) { added.push('[' + ts + '] PIPE    ' + str(x)); } }
      });
      (s.children || []).forEach(function (k) {
        var key = String(k.pid);
        if (!pm.seen.child[key]) { pm.seen.child[key] = 1; if (!baseline) { added.push('[' + ts + '] CHILD   ' + str(k.name) + ' (pid ' + str(k.pid) + ')'); } }
      });
      if (baseline) {
        pm.baselined = true;
        pm.log.push('[' + ts + '] baseline captured (' + (s.modules || []).length + ' modules, ' + (s.tcpEstablished || []).length + ' connections). Exercise the app now.');
        R.setText(byId('pm-out'), pm.log.join('\n'));
        return;
      }
      if (added.length) {
        pm.log = pm.log.concat(added);
        if (pm.log.length > 5000) { pm.log = pm.log.slice(pm.log.length - 5000); }
        var out = byId('pm-out');
        R.setText(out, pm.log.join('\n')); out.scrollTop = out.scrollHeight;
      }
    }

    // ------------------------------------------------------------ pcap analysis
    // Full capture analysis via the operator's installed tshark. The header-only preview above
    // stays client-side; this path sends the chosen file's PATH to the host, which runs the TCPK
    // pcap functions off the UI thread and answers on the aiReply channel (sendTicketed).
    var pc = { path: '', data: null, req: 0, sreq: 0, tab: 'findings', keylog: '', rsa: '' };
    var PC_TABS = ['findings', 'vuln', 'conv', 'tls', 'search', 'bt', 'graph'];
    var PC_SEV_VULN = { CRITICAL: 1, HIGH: 1, MEDIUM: 1 };
    function pcTab(name) {
      pc.tab = name;
      PC_TABS.forEach(function (n) {
        byId('pc-tab-' + n).setAttribute('aria-pressed', n === name ? 'true' : 'false');
        byId('pc-' + n).hidden = n !== name;
      });
    }
    function pcTable(headers, rows) {
      return h('table', { className: 'pc-table' },
        h('thead', {}, h('tr', {}, headers.map(function (x) { return h('th', {}, x); }))),
        h('tbody', {}, rows.map(function (r) { return h('tr', {}, r.map(function (c) { return h('td', {}, str(c)); })); })));
    }
    function pcFindingTable(list) {
      if (!list.length) { return h('p', { className: 'muted' }, 'None.'); }
      return pcTable(['Severity', 'Rule', 'Title', 'Evidence', 'Fix'],
        list.map(function (f) { return [str(f.Severity), str(f.RuleId), str(f.Title), str(f.Evidence), str(f.Fix)]; }));
    }
    function pcRenderFindings() {
      var list = (pc.data && pc.data.findings) || [];
      R.replace(byId('pc-findings'), h('p', { className: 'muted' }, list.length + ' finding' + (list.length === 1 ? '' : 's') + '.'), pcFindingTable(list));
    }
    function pcRenderVuln() {
      var v = ((pc.data && pc.data.findings) || []).filter(function (f) { return PC_SEV_VULN[String(f.Severity).toUpperCase()]; });
      R.replace(byId('pc-vuln'), h('p', { className: 'muted' }, v.length + ' actionable (CRITICAL / HIGH / MEDIUM).'), pcFindingTable(v));
    }
    function pcRenderConv() {
      var cs = (pc.data && pc.data.conversations) || [];
      if (!cs.length) { R.replace(byId('pc-conv'), h('p', { className: 'muted' }, 'No conversations.')); return; }
      var rows = cs.map(function (c) { return [str(c.Time), str(c.SrcIP) + ':' + str(c.SrcPort), str(c.DstIP) + ':' + str(c.DstPort), str(c.Protocol), str(c.Packets), str(c.Bytes), str(c.FirstInfo)]; });
      R.replace(byId('pc-conv'), h('p', { className: 'muted' }, cs.length + ' conversation' + (cs.length === 1 ? '' : 's') + '.'), pcTable(['Time', 'Source', 'Destination', 'Protocol', 'Packets', 'Bytes', 'Info'], rows));
    }
    function pcRenderTls() {
      var ts = ((pc.data && pc.data.tls) || []).filter(function (t) { return t && typeof t === 'object' && Object.keys(t).length; });
      if (!ts.length) { R.replace(byId('pc-tls'), h('p', { className: 'muted' }, 'No TLS handshakes decoded.')); return; }
      var lines = ts.map(function (t) { return Object.keys(t).map(function (k) { return k + ': ' + str(t[k]); }).join('   '); });
      R.replace(byId('pc-tls'), h('p', { className: 'muted' }, ts.length + ' TLS record' + (ts.length === 1 ? '' : 's') + '.'), h('pre', { className: 'pre' }, lines.join('\n')));
    }
    function pcRenderBt() {
      var list = ((pc.data && pc.data.bt) || []).concat((pc.data && pc.data.zigbee) || []);
      if (!list.length) { R.replace(byId('pc-bt'), h('p', { className: 'muted' }, 'No Bluetooth or Zigbee findings.')); return; }
      R.replace(byId('pc-bt'), pcFindingTable(list));
    }
    function pcRenderGraph() {
      var cs = (pc.data && pc.data.conversations) || [];
      if (!cs.length) { R.replace(byId('pc-graph'), h('p', { className: 'muted' }, 'No network activity to map.')); return; }
      var ep = Object.create(null);
      cs.forEach(function (c) {
        var s = str(c.SrcIP), d = str(c.DstIP), pk = (+c.Packets || 0), by = (+c.Bytes || 0);
        [s, d].forEach(function (ip) { if (ip && !ep[ip]) { ep[ip] = { pkts: 0, bytes: 0, peers: Object.create(null) }; } });
        if (ep[s]) { ep[s].pkts += pk; ep[s].bytes += by; if (d) { ep[s].peers[d] = 1; } }
        if (ep[d]) { ep[d].pkts += pk; ep[d].bytes += by; if (s) { ep[d].peers[s] = 1; } }
      });
      var ips = Object.keys(ep).sort();
      var epRows = ips.map(function (ip) { return [ip, String(Object.keys(ep[ip].peers).length), String(ep[ip].pkts), String(ep[ip].bytes)]; });
      var edgeRows = cs.map(function (c) { return [str(c.SrcIP), str(c.DstIP), str(c.Protocol), str(c.Packets), str(c.Bytes)]; });
      R.replace(byId('pc-graph'),
        h('h3', {}, 'Endpoints (' + ips.length + ')'),
        pcTable(['Host', 'Peers', 'Packets', 'Bytes'], epRows),
        h('h3', {}, 'Conversations (' + cs.length + ')'),
        pcTable(['Source', 'Destination', 'Protocol', 'Packets', 'Bytes'], edgeRows));
    }
    function pcPickKey(which) {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (!d || typeof d.path !== 'string' || !d.path) { return; }
        if (which === 'keylog') { pc.keylog = d.path; R.setText(byId('pc-keylog'), d.path); byId('pc-keylog-clear').hidden = false; }
        else { pc.rsa = d.path; R.setText(byId('pc-rsa'), d.path); byId('pc-rsa-clear').hidden = false; }
      }, function (err) { R.setText(byId('pc-status'), 'Could not choose. ' + errText(err)); });
    }
    function pcClearKey(which) {
      if (which === 'keylog') { pc.keylog = ''; R.setText(byId('pc-keylog'), 'No keylog (decrypts all TLS, SSLKEYLOGFILE format).'); byId('pc-keylog-clear').hidden = true; }
      else { pc.rsa = ''; R.setText(byId('pc-rsa'), 'No RSA key (decrypts RSA-kx TLS only).'); byId('pc-rsa-clear').hidden = true; }
    }
    function pcBrowse() {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) {
          pc.path = d.path;
          R.setText(byId('pc-path'), d.path);
          setDisabled(byId('pc-analyze'), false);
          setDisabled(byId('pc-search-btn'), false);
          R.setText(byId('pc-status'), 'Ready. Click Analyse capture.');
        }
      }, function (err) { R.setText(byId('pc-status'), 'Could not choose a file. ' + errText(err)); });
    }
    function pcAnalyze() {
      if (!pc.path) { R.setText(byId('pc-status'), 'Choose a capture file first.'); return; }
      R.setText(byId('pc-status'), 'Analysing (tshark)...');
      var mine = ++pc.req;
      sendTicketed('pcapAnalyze', { path: pc.path, keylog: pc.keylog, rsa: pc.rsa }, function (text) {
        if (mine !== pc.req) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('pc-status'), text); return; }
        var d; try { d = JSON.parse(text); } catch (e) { R.setText(byId('pc-status'), 'Could not parse analysis output.'); return; }
        pc.data = d;
        pcRenderFindings(); pcRenderVuln(); pcRenderConv(); pcRenderTls(); pcRenderBt(); pcRenderGraph();
        byId('pc-tabs').hidden = false;
        pcTab('findings');
        var nf = (d.findings || []).length, nc = (d.conversations || []).length;
        R.setText(byId('pc-status'), 'Done. ' + nf + ' finding' + (nf === 1 ? '' : 's') + ', ' + nc + ' conversation' + (nc === 1 ? '' : 's') + '.');
      });
    }
    function pcSearch() {
      if (!pc.path) { R.setText(byId('pc-search-status'), 'Choose a capture file first.'); return; }
      var q = byId('pc-q').value.trim();
      if (!q) { R.setText(byId('pc-search-status'), 'Enter a string or regex.'); return; }
      R.setText(byId('pc-search-status'), 'Searching...');
      R.clear(byId('pc-search-out'));
      var mine = ++pc.sreq;
      sendTicketed('pcapSearch', { path: pc.path, query: q, regex: byId('pc-rx').checked, protocol: byId('pc-proto').value, keylog: pc.keylog, rsa: pc.rsa }, function (text) {
        if (mine !== pc.sreq) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('pc-search-status'), text); return; }
        var d; try { d = JSON.parse(text); } catch (e) { R.setText(byId('pc-search-status'), 'Could not parse results.'); return; }
        var hits = (d && d.search) || [];
        R.setText(byId('pc-search-status'), hits.length + ' match' + (hits.length === 1 ? '' : 'es') + (hits.length >= 500 ? ' (capped at 500)' : '') + '.');
        if (!hits.length) { return; }
        var rows = hits.map(function (x) { return [str(x['frame.number']), str(x['frame.time_relative']), str(x['ip.src']), str(x['ip.dst']), str(x['_ws.col.Protocol']), str(x['_ws.col.Info'])]; });
        R.replace(byId('pc-search-out'), pcTable(['#', 'Time', 'Source', 'Dest', 'Protocol', 'Info'], rows));
      });
    }

    // ------------------------------------------------------------ asar archive
    // Full archive analysis: extract (server-side, into the tool work folder), then browse / view
    // / hex / search the extracted files and run an npm/OSV audit. Heavy ops (analyze, search,
    // audit) answer on the aiReply ticket channel; readFile and hex are plain request/reply.
    var as = { path: '', dir: '', data: null, files: [], curRel: '', tab: 'files', areq: 0, sreq: 0, aureq: 0 };
    var AS_TABS = ['files', 'findings', 'search', 'audit'];
    function asTab(name) {
      as.tab = name;
      AS_TABS.forEach(function (n) {
        byId('as-tab-' + n).setAttribute('aria-pressed', n === name ? 'true' : 'false');
        byId('as-' + n).hidden = n !== name;
      });
    }
    function asKvTable(list) {
      var keys = [];
      list.forEach(function (o) { if (o && typeof o === 'object') { Object.keys(o).forEach(function (k) { if (keys.indexOf(k) < 0) { keys.push(k); } }); } });
      if (!keys.length) { return h('p', { className: 'muted' }, 'None.'); }
      return pcTable(keys, list.map(function (o) { return keys.map(function (k) { return str(o[k]); }); }));
    }
    function asBrowse(kind) {
      bridge.request('pickTarget', { kind: kind }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) {
          as.path = d.path; R.setText(byId('as-path'), d.path);
          setDisabled(byId('as-analyze'), false);
          R.setText(byId('as-status'), 'Ready. Click Analyse.');
        }
      }, function (err) { R.setText(byId('as-status'), 'Could not choose. ' + errText(err)); });
    }
    function asAnalyze() {
      if (!as.path) { R.setText(byId('as-status'), 'Choose an archive or folder first.'); return; }
      R.setText(byId('as-status'), 'Extracting and analysing...');
      var mine = ++as.areq;
      sendTicketed('asarAnalyze', { path: as.path }, function (text) {
        if (mine !== as.areq) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('as-status'), text); return; }
        var d; try { d = JSON.parse(text); } catch (e) { R.setText(byId('as-status'), 'Could not parse analysis output.'); return; }
        as.data = d; as.dir = str(d.dir); as.files = d.files || [];
        var fnd = d.findings || [];
        asFillList('');
        R.replace(byId('as-findings'), h('p', { className: 'muted' }, fnd.length + ' finding' + (fnd.length === 1 ? '' : 's') + '.'), pcFindingTable(fnd));
        R.clear(byId('as-content')); byId('as-content').hidden = true;
        R.setText(byId('as-file-name'), ''); byId('as-hex').hidden = true; byId('as-text').hidden = true;
        byId('as-tabs').hidden = false;
        asTab('files');
        R.setText(byId('as-status'), 'Extracted ' + d.count + ' file' + (d.count === 1 ? '' : 's') + (d.truncated ? ' (list capped)' : '') + ', ' + fnd.length + ' finding' + (fnd.length === 1 ? '' : 's') + '.');
      });
    }
    function asFillList(filter) {
      var q = String(filter || '').toLowerCase();
      var shown = as.files.filter(function (f) { return !q || str(f.rel).toLowerCase().indexOf(q) >= 0; });
      var cap = 500;
      var rows = shown.slice(0, cap).map(function (f) {
        var btn = h('button', { type: 'button', className: 'dc-result' },
          h('span', { className: 'dc-sig' }, str(f.rel)),
          h('span', { className: 'dc-line' }, str(f.size) + ' bytes'));
        btn.addEventListener('click', function () { asOpenFile(str(f.rel)); });
        return btn;
      });
      var box = byId('as-list');
      if (!shown.length) { R.replace(box, h('p', { className: 'muted' }, as.files.length ? 'No files match.' : 'No files.')); return; }
      R.replace.apply(R, [box].concat(rows));
      if (shown.length > cap) { box.appendChild(h('p', { className: 'muted' }, '... ' + (shown.length - cap) + ' more (refine the filter)')); }
    }
    function asOpenFile(rel) {
      as.curRel = rel;
      R.setText(byId('as-file-name'), rel);
      R.setText(byId('as-content'), 'Loading...'); byId('as-content').hidden = false;
      byId('as-hex').hidden = false; byId('as-text').hidden = true;
      bridge.request('asarReadFile', { dir: as.dir, rel: rel }).then(function (d) {
        if (as.curRel !== rel) { return; }
        if (d.binary) { R.setText(byId('as-content'), '(binary file -- ' + str(d.bytes) + ' bytes. Use Hex to inspect.)'); }
        else { R.setText(byId('as-content'), str(d.text) + (d.truncated ? '\n... (truncated at 256 KB)' : '')); }
      }, function (err) { if (as.curRel === rel) { R.setText(byId('as-content'), errText(err)); } });
    }
    function asHex() {
      if (!as.curRel) { return; }
      bridge.request('asarHex', { dir: as.dir, rel: as.curRel, offset: 0, length: 2048 }).then(function (d) {
        R.setText(byId('as-content'), str(d.hex) + (d.total > d.length ? '\n... (' + (d.total - d.length) + ' more bytes not shown)' : ''));
        byId('as-hex').hidden = true; byId('as-text').hidden = false;
      }, function (err) { R.setText(byId('as-content'), errText(err)); });
    }
    function asTextView() { if (as.curRel) { asOpenFile(as.curRel); } }
    function asSearch() {
      if (!as.dir) { R.setText(byId('as-search-status'), 'Analyse an archive first.'); return; }
      var q = byId('as-q').value.trim();
      if (!q) { R.setText(byId('as-search-status'), 'Enter a string or regex.'); return; }
      R.setText(byId('as-search-status'), 'Searching...'); R.clear(byId('as-search-out'));
      var mine = ++as.sreq;
      sendTicketed('asarSearch', { dir: as.dir, query: q, regex: byId('as-rx').checked }, function (text) {
        if (mine !== as.sreq) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('as-search-status'), text); return; }
        var d; try { d = JSON.parse(text); } catch (e) { R.setText(byId('as-search-status'), 'Could not parse results.'); return; }
        var m = (d && d.matches) || [];
        R.setText(byId('as-search-status'), m.length + ' match' + (m.length === 1 ? '' : 'es') + (d.capped ? ' (capped at 500)' : '') + '.');
        if (!m.length) { return; }
        var tbl = h('table', { className: 'pc-table' },
          h('thead', {}, h('tr', {}, h('th', {}, 'File'), h('th', {}, 'Line'), h('th', {}, 'Text'))),
          h('tbody', {}, m.map(function (x) {
            var open = h('button', { type: 'button', className: 'preview-link' }, str(x.rel));
            open.addEventListener('click', function () { asTab('files'); asOpenFile(str(x.rel)); });
            return h('tr', {}, h('td', {}, open), h('td', {}, str(x.line)), h('td', {}, str(x.text)));
          })));
        R.replace(byId('as-search-out'), tbl);
      });
    }
    function asAudit() {
      if (!as.path) { R.setText(byId('as-audit-status'), 'Choose an archive first.'); return; }
      R.setText(byId('as-audit-status'), 'Auditing (OSV)...'); R.clear(byId('as-audit-out'));
      var mine = ++as.aureq;
      sendTicketed('asarNpmAudit', { path: as.path }, function (text) {
        if (mine !== as.aureq) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('as-audit-status'), text); return; }
        var d; try { d = JSON.parse(text); } catch (e) { R.setText(byId('as-audit-status'), 'Could not parse audit output.'); return; }
        var a = (d && d.audit) || {};
        var vulns = a.vulns || [], dep = a.deprecated || [];
        R.setText(byId('as-audit-status'), str(a.packages) + ' package' + (a.packages === 1 ? '' : 's') + ', ' + vulns.length + ' vuln' + (vulns.length === 1 ? '' : 's') + ', ' + dep.length + ' deprecated.');
        var kids = [];
        if (a.note) { kids.push(h('p', { className: 'muted' }, str(a.note))); }
        if (vulns.length) { kids.push(h('h3', {}, 'Vulnerabilities (' + vulns.length + ')')); kids.push(asKvTable(vulns)); }
        if (dep.length) { kids.push(h('h3', {}, 'Deprecated (' + dep.length + ')')); kids.push(asKvTable(dep)); }
        if (!kids.length) { kids.push(h('p', { className: 'muted' }, 'No packages or issues found.')); }
        R.replace.apply(R, [byId('as-audit-out')].concat(kids));
      });
    }

    // ------------------------------------------------------------ live runtime checks
    // Read-only runtime checks against a live process / the system / a target folder. The check
    // catalog and the id -> cmdlet map are server-authoritative (runtimeCatalog); the page sends
    // only an id. Each check runs in a background runspace and streams findings to the console
    // on the aiReply ticket. Gated active tools are not on the bridge. Windows only.
    var rt = { proc: '', target: '', catalog: [], inited: false, running: false };
    function rtInit() {
      if (rt.inited) { return; }
      rt.inited = true;
      rtRefresh();
      bridge.request('runtimeCatalog', {}).then(function (d) {
        rt.catalog = (d && d.checks) || [];
        rtBuildButtons();
      }, function (err) { R.setText(byId('rt-status'), 'Could not load checks. ' + errText(err)); });
    }
    function rtBuildButtons() {
      var box = byId('rt-buttons');
      if (!rt.catalog.length) { R.replace(box, h('p', { className: 'muted' }, 'No checks available.')); return; }
      var btns = rt.catalog.map(function (c) {
        var b = h('button', { type: 'button', className: 'btn rt-k-' + str(c.kind), title: str(c.kind) + (c.timed ? ' (timed)' : '') }, str(c.title));
        b.addEventListener('click', function () { rtRunOne(c, true, null); });
        return b;
      });
      R.replace.apply(R, [box].concat(btns));
    }
    function rtRefresh() {
      R.setText(byId('rt-status'), 'Listing processes...');
      bridge.request('procList', {}).then(function (d) {
        var procs = (d && d.processes) || [];
        var sel = byId('rt-proc');
        var cur = rt.proc;
        R.replace(sel, h('option', { value: '' }, '(pick a process -- ' + procs.length + ')'));
        procs.forEach(function (p) {
          var name = str(p.name);
          sel.appendChild(h('option', { value: name }, name + ' (' + str(p.pid) + ')'));
        });
        if (cur) { sel.value = cur; }
        R.setText(byId('rt-status'), procs.length + ' process(es). Pick one, then click a check.');
      }, function (err) { R.setText(byId('rt-status'), errText(err)); });
    }
    function rtSec() { return Math.max(5, Math.min(300, parseInt(byId('rt-sec').value, 10) || 30)); }
    function rtAppend(title, summary, findings) {
      var kids = [h('h4', {}, title + '  '), h('span', { className: 'muted' }, now_() + '  --  ' + summary)];
      var sec = h('section', { className: 'rt-block' }, kids);
      if (findings && findings.length) { sec.appendChild(pcFindingTable(findings)); }
      byId('rt-out').appendChild(sec);
    }
    function now_() { var d = new Date(); return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2) + ':' + ('0' + d.getSeconds()).slice(-2); }
    function rtRunOne(c, allowClear, onDone) {
      if (c.needsProcess && !rt.proc) { R.setText(byId('rt-status'), c.title + ': pick a process first.'); if (allowClear) { rtAppend(str(c.title), 'Skipped: no process selected.', null); } if (onDone) { onDone(); } return; }
      if (c.needsPath && !rt.target) { R.setText(byId('rt-status'), c.title + ': choose a target folder first.'); if (allowClear) { rtAppend(str(c.title), 'Skipped: no target folder.', null); } if (onDone) { onDone(); } return; }
      if (allowClear && byId('rt-clear').checked) { R.clear(byId('rt-out')); }
      var target = c.needsPath ? rt.target : (c.needsProcess ? rt.proc : '');
      var sec = rtSec();
      R.setText(byId('rt-status'), 'Running ' + str(c.title) + (c.timed ? ' (' + sec + 's -- exercise the app now)' : '') + '...');
      sendTicketed('runtimeCheck', { check: str(c.id), target: target, seconds: sec }, function (text) {
        if (/^Error:/.test(text)) { rtAppend(str(c.title), text, null); R.setText(byId('rt-status'), str(c.title) + ': ' + text); if (onDone) { onDone(); } return; }
        var d; try { d = JSON.parse(text); } catch (e) { rtAppend(str(c.title), 'Could not parse output.', null); if (onDone) { onDone(); } return; }
        var fnd = (d && d.findings) || [];
        rtAppend(str(c.title), fnd.length + ' finding' + (fnd.length === 1 ? '' : 's'), fnd);
        R.setText(byId('rt-status'), str(c.title) + ': ' + fnd.length + ' finding' + (fnd.length === 1 ? '' : 's') + '.');
        if (onDone) { onDone(); }
      });
    }
    function rtRunAll() {
      if (rt.running) { return; }
      var queue = rt.catalog.filter(function (c) { return !c.timed && (c.kind === 'sys' || (c.needsProcess && rt.proc) || (c.needsPath && rt.target)); });
      if (!queue.length) { R.setText(byId('rt-status'), 'Nothing to run. Pick a process and/or a target folder first.'); return; }
      if (byId('rt-clear').checked) { R.clear(byId('rt-out')); }
      rt.running = true;
      var i = 0;
      function next() {
        if (i >= queue.length) { rt.running = false; R.setText(byId('rt-status'), 'Run all complete (' + queue.length + ' checks).'); return; }
        var c = queue[i++];
        rtRunOne(c, false, next);
      }
      R.setText(byId('rt-status'), 'Running ' + queue.length + ' read-only checks in sequence...');
      next();
    }
    function rtBrowse() {
      bridge.request('pickTarget', { kind: 'folder' }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) { rt.target = d.path; R.setText(byId('rt-target'), d.path); }
      }, function (err) { R.setText(byId('rt-status'), 'Could not choose. ' + errText(err)); });
    }

    // ------------------------------------------------------------ DLL dependency walker
    // Interactive, independent of any run: pick a PE (or scan a folder for one), build the
    // recursive import tree via Get-TcpkDependencyTree, and flag hijack risk. Lives beside the
    // SBOM dependency graph in this view. Windows only -- the loader search order and the
    // writability check are a no-op elsewhere.
    var dep = { path: '', filter: 'all', nodes: [], req: 0 };
    function depSetPath(p) {
      dep.path = p || '';
      R.setText(byId('dep-path'), dep.path || 'No file chosen.');
      setDisabled(byId('dep-build'), !dep.path);
    }
    function depBrowse() {
      bridge.request('pickTarget', { kind: 'file' }).then(function (d) {
        if (d && typeof d.path === 'string' && d.path) { byId('dep-file').hidden = true; depSetPath(d.path); R.setText(byId('dep-status'), 'Ready. Click Build tree.'); }
      }, function (err) { R.setText(byId('dep-status'), 'Could not choose. ' + errText(err)); });
    }
    function depScanDir() {
      bridge.request('pickTarget', { kind: 'folder' }).then(function (d) {
        if (!d || !d.path) { return; }
        R.setText(byId('dep-status'), 'Scanning folder for EXE/DLL files...');
        bridge.request('depScanDir', { path: d.path }).then(function (r) {
          var files = (r && r.files) || [];
          var sel = byId('dep-file');
          if (!files.length) { sel.hidden = true; R.setText(byId('dep-status'), 'No EXE/DLL files found in that folder.'); return; }
          R.replace(sel, h('option', { value: '' }, 'Pick a file (' + files.length + (r.capped ? '+' : '') + ')'));
          files.forEach(function (f) { sel.appendChild(h('option', { value: str(f.path) }, str(f.name))); });
          sel.hidden = false;
          depSetPath('');
          R.setText(byId('dep-status'), 'Found ' + files.length + (r.capped ? '+ (capped)' : '') + ' file(s). Pick one, then Build tree.');
        }, function (err) { R.setText(byId('dep-status'), errText(err)); });
      }, function (err) { R.setText(byId('dep-status'), 'Could not choose. ' + errText(err)); });
    }
    function depBuild() {
      if (!dep.path) { R.setText(byId('dep-status'), 'Choose a PE file first.'); return; }
      var depth = Math.max(1, Math.min(6, parseInt(byId('dep-depth').value, 10) || 3));
      R.setText(byId('dep-status'), 'Building dependency tree (depth ' + depth + ')...');
      R.clear(byId('dep-out')); byId('dep-filters').hidden = true;
      var mine = ++dep.req;
      sendTicketed('depTree', { path: dep.path, depth: depth }, function (text) {
        if (mine !== dep.req) { return; }
        if (/^Error:/.test(text)) { R.setText(byId('dep-status'), text); return; }
        var nodes; try { nodes = JSON.parse(text); } catch (e) { R.setText(byId('dep-status'), 'Could not parse the tree output.'); return; }
        if (!Array.isArray(nodes)) { nodes = []; }
        dep.nodes = nodes;
        var miss = nodes.filter(function (n) { return str(n.Status) === 'MISSING'; }).length;
        var hi = nodes.filter(function (n) { return str(n.HijackRisk) === 'HIGH'; }).length;
        var med = nodes.filter(function (n) { return str(n.HijackRisk) === 'MEDIUM'; }).length;
        R.setText(byId('dep-summary'), 'Total ' + nodes.length + '  |  MISSING ' + miss + '  |  HIGH ' + hi + '  |  MEDIUM ' + med);
        R.setText(byId('dep-status'), nodes.length ? 'Done. ' + nodes.length + ' node(s) at depth ' + depth + '.' : 'No dependency nodes (Windows PE required).');
        byId('dep-filters').hidden = !nodes.length;
        depRender();
      });
    }
    function depSetFilter(f) {
      dep.filter = f;
      byId('dep-all').setAttribute('aria-pressed', f === 'all' ? 'true' : 'false');
      byId('dep-risk').setAttribute('aria-pressed', f === 'risk' ? 'true' : 'false');
      depRender();
    }
    function depRender() {
      var rows = dep.nodes.filter(function (n) { return dep.filter !== 'risk' || str(n.HijackRisk) === 'HIGH' || str(n.HijackRisk) === 'MEDIUM'; });
      if (!rows.length) { R.replace(byId('dep-out'), h('p', { className: 'muted' }, dep.nodes.length ? 'No nodes match the filter.' : 'No nodes.')); return; }
      var body = rows.map(function (n) {
        var depth = parseInt(n.Depth, 10) || 0;
        var pad = ''; for (var i = 1; i < depth; i++) { pad += '\u00a0\u00a0'; }
        var risk = str(n.HijackRisk);
        var cls = risk === 'HIGH' ? 'dep-high' : risk === 'MEDIUM' ? 'dep-med' : '';
        return h('tr', cls ? { className: cls } : {},
          h('td', {}, pad + str(n.DllName) + (n.Circular ? ' (circular)' : '')),
          h('td', {}, str(n.ParentDll)),
          h('td', {}, str(n.Depth)),
          h('td', {}, str(n.Status)),
          h('td', {}, risk),
          h('td', {}, n.IsDelayLoad ? 'YES' : ''),
          h('td', {}, str(n.ResolvedPath)));
      });
      var tbl = h('table', { className: 'pc-table' },
        h('thead', {}, h('tr', {}, ['DLL', 'Parent', 'Depth', 'Status', 'Hijack', 'Delay', 'Resolved path'].map(function (c) { return h('th', {}, c); }))),
        h('tbody', {}, body));
      R.replace(byId('dep-out'), tbl);
    }

    var localFiles = wireLocalFiles(doc, copyText);
    wireWorkspace();
    function onlineStatus() {
      R.setText(byId('online-status'), byId('online-cve').checked ? 'Online CVE enabled' : 'Online CVE disabled');
      byId('online-status').setAttribute('data-on', String(byId('online-cve').checked));
    }
    byId('online-cve').addEventListener('change', onlineStatus);
    onlineStatus();
    displaySetting('ui-density', ['normal','compact','roomy']);
    displaySetting('ui-accent', ['mint','sky','iris']);
    byId('detect-name').addEventListener('click', suggestNames);
    applyTheme(loadTheme());
    displaySetting('ui-font', ['system', 'cascadia', 'consolas', 'arial', 'tahoma', 'mono']);
    displaySetting('ui-size', ['14', '12', '13', '15', '16', '17', '18']);
    byId('display-reset').addEventListener('click', function () {
      displayDefaults.forEach(function (reset) { reset(); });
      applyTheme('dark');
      saveTheme('dark');
    });
    byId('dashboard-action').addEventListener('click', function () { showView(isActive() ? 'scan' : 'target'); });
    byId('open-logs').addEventListener('click', function () { showView('logs'); });
    byId('back-scan').addEventListener('click', function () { showView('scan'); });
    byId('theme-toggle').addEventListener('click', function () {
      var next = doc.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      saveTheme(next);
    });

    doc.addEventListener('click', function (e) {
      var menu = byId('display-menu');
      if (menu.open && !menu.contains(e.target)) { menu.open = false; }
    });

    wireNav();
    doc.addEventListener('keydown', onGlobalKey);

    byId('target-path').addEventListener('input', clearSuggestions);
    byId('target-path').addEventListener('change', function () { clearSuggestions(); rememberPath(this.value); });
    byId('target-search').addEventListener('click', function () {
      byId('path-query').value = '';
      loadInstalled();
      showPathResults();
      byId('path-dialog').showModal();
      byId('path-query').focus();
    });
    byId('path-query').addEventListener('input', showPathResults);
    byId('path-close').addEventListener('click', closePathSearch);
    byId('btn-browse-folder').addEventListener('click', function () { pick('folder'); });
    byId('btn-browse-file').addEventListener('click', function () { pick('file'); });
    byId('ai-enabled').addEventListener('change', function () {
      byId('ai-settings').hidden = !byId('ai-enabled').checked;
      if (byId('ai-enabled').checked && !ai.providers.length) { loadAi(); }
    });
    byId('ai-provider').addEventListener('change', aiPick);
    ['ai-model', 'ai-key'].forEach(function (id) { byId(id).addEventListener('input', aiChanged); });
    // Consent is for one endpoint: a new URL asks again.
    byId('ai-url').addEventListener('input', function () { byId('ai-consent').checked = false; aiChanged(); });
    byId('ai-test').addEventListener('click', aiTest);
    bridge.on('aiTest', onAiTest);
    bridge.on('aiReply', onAiReply);
    byId('dc-run').addEventListener('click', runDecompile);
    byId('dc-browse').addEventListener('click', dcBrowse);
    byId('ag-send').addEventListener('click', function () { agSend(null); });
    byId('ag-clear').addEventListener('click', agClear);
    byId('ag-input').addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); agSend(null); } });
    byId('tb-crack-run').addEventListener('click', tbCrack);
    byId('tb-dec-run').addEventListener('click', tbDecode);
    byId('tb-hash-run').addEventListener('click', tbHashText);
    byId('tb-hash-file').addEventListener('click', tbHashFile);
    byId('tb-enc-run').addEventListener('click', tbEncode);
    byId('tb-cert-browse').addEventListener('click', tbCertBrowse);
    byId('tb-cert-run').addEventListener('click', tbCertInspect);
    byId('pm-live').addEventListener('click', function () { pmSetMode('live'); });
    byId('pm-cap').addEventListener('click', function () { pmSetMode('capture'); });
    byId('pm-refresh').addEventListener('click', pmRefresh);
    byId('pm-start').addEventListener('click', pmStart);
    byId('pm-stop').addEventListener('click', function () { pmStop('Stopped.'); });
    byId('pm-copy').addEventListener('click', function () { copyText(byId('pm-out').textContent || '', byId('pm-status'), byId('pm-out')); });
    byId('pc-browse').addEventListener('click', pcBrowse);
    byId('pc-keylog-btn').addEventListener('click', function () { pcPickKey('keylog'); });
    byId('pc-keylog-clear').addEventListener('click', function () { pcClearKey('keylog'); });
    byId('pc-rsa-btn').addEventListener('click', function () { pcPickKey('rsa'); });
    byId('pc-rsa-clear').addEventListener('click', function () { pcClearKey('rsa'); });
    byId('pc-analyze').addEventListener('click', pcAnalyze);
    byId('pc-search-btn').addEventListener('click', pcSearch);
    byId('pc-q').addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); pcSearch(); } });
    PC_TABS.forEach(function (n) { byId('pc-tab-' + n).addEventListener('click', function () { pcTab(n); }); });
    byId('as-browse-file').addEventListener('click', function () { asBrowse('file'); });
    byId('as-browse-folder').addEventListener('click', function () { asBrowse('folder'); });
    byId('as-analyze').addEventListener('click', asAnalyze);
    byId('as-filter').addEventListener('input', function () { asFillList(byId('as-filter').value); });
    byId('as-hex').addEventListener('click', asHex);
    byId('as-text').addEventListener('click', asTextView);
    byId('as-search-btn').addEventListener('click', asSearch);
    byId('as-q').addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); asSearch(); } });
    byId('as-audit-btn').addEventListener('click', asAudit);
    AS_TABS.forEach(function (n) { byId('as-tab-' + n).addEventListener('click', function () { asTab(n); }); });
    byId('dep-browse').addEventListener('click', depBrowse);
    byId('dep-scandir').addEventListener('click', depScanDir);
    byId('dep-file').addEventListener('change', function () { depSetPath(byId('dep-file').value); });
    byId('dep-build').addEventListener('click', depBuild);
    byId('dep-all').addEventListener('click', function () { depSetFilter('all'); });
    byId('dep-risk').addEventListener('click', function () { depSetFilter('risk'); });
    byId('rt-refresh').addEventListener('click', rtRefresh);
    byId('rt-browse').addEventListener('click', rtBrowse);
    byId('rt-proc').addEventListener('change', function () { rt.proc = byId('rt-proc').value; });
    byId('rt-runall').addEventListener('click', rtRunAll);
    byId('rt-copy').addEventListener('click', function () { copyText(byId('rt-out').textContent || '', byId('rt-status')); });
    byId('dc-type-filter').addEventListener('input', function () { dcFillTypes(byId('dc-type-filter').value); });
    byId('dc-type-list').addEventListener('change', dcLoadMethods);
    byId('dc-il').addEventListener('click', dcViewIl);
    byId('dc-pe').addEventListener('click', dcViewPe);
    byId('dc-search-btn').addEventListener('click', dcSearch);
    byId('dc-query').addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); dcSearch(); } });
    byId('dc-regex').addEventListener('click', function () { dcToggle(byId('dc-regex')); });
    byId('dc-case').addEventListener('click', function () { dcToggle(byId('dc-case')); });
    byId('dc-history').addEventListener('change', function () {
      var v = byId('dc-history').value;
      if (v) { byId('dc-query').value = v; dcSearch(); }
    });
    byId('dc-clear').addEventListener('click', dcClearHighlights);
    byId('dc-find').addEventListener('input', function () { dc.findIdx = 0; dcPaintCode(); });
    byId('dc-find').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); dcFindStep(e.shiftKey ? -1 : 1); }
      else if (e.key === 'Escape') { e.preventDefault(); dcCloseFind(); byId('dc-output').focus(); }
    });
    byId('dc-find-next').addEventListener('click', function () { dcFindStep(1); });
    byId('dc-find-prev').addEventListener('click', function () { dcFindStep(-1); });
    byId('dc-find-close').addEventListener('click', dcCloseFind);
    byId('view-decompile').addEventListener('keydown', function (e) {
      var k = String(e.key).toLowerCase();
      if ((e.ctrlKey || e.metaKey) && k === 'f') {
        if (e.shiftKey) {
          e.preventDefault(); e.stopPropagation();
          byId('dc-query').focus();
          if (byId('dc-query').select) { byId('dc-query').select(); }
        } else if (dc.codeLines.length) {
          e.preventDefault(); e.stopPropagation();
          dcOpenFind();
        }
      } else if (k === 'escape' && !dc.findOn && dc.hlPattern) {
        e.preventDefault(); e.stopPropagation();
        dcClearHighlights();
      }
    });
    byId('btn-start').addEventListener('click', startScan);
    byId('target-path').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); startScan(); }
    });

    byId('btn-pause').addEventListener('click', togglePause);
    byId('btn-cancel').addEventListener('click', openCancelDialog);
    byId('cancel-no').addEventListener('click', function () { closeCancelDialog(); byId('btn-cancel').focus(); });
    byId('cancel-yes').addEventListener('click', confirmCancel);
    byId('btn-open-triage').addEventListener('click', function () { showView('triage'); });

    var search = byId('search');
    search.addEventListener('input', function () { S.tri.search = str(search.value); renderTable(); });
    search.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        search.value = '';
        S.tri.search = '';
        renderTable();
      }
    });
    Object.keys(SORT_KEYS).forEach(function (k) {
      byId('sort-' + k).addEventListener('click', function () {
        var t = S.tri;
        if (t.sortKey === k) { t.sortDir = t.sortDir === 'asc' ? 'desc' : 'asc'; } else { t.sortKey = k; t.sortDir = SORT_KEYS[k].dir; }
        renderTable();
      });
    });

    byId('ai-query-btn').addEventListener('click', submitQuery);
    byId('ai-summary-btn').addEventListener('click', submitSummary);
    byId('ai-query').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); submitQuery(); }
    });

    byId('btn-open-folder').addEventListener('click', openFolder);

    bridge.on('identity', showIdentity);
    bridge.on('state', onState);
    bridge.on('progress', onProgress);
    bridge.on('finding', onFinding);
    bridge.on('log', function (d) { addLog(d.line); });
    bridge.on('slow', function (d) { R.setText(byId('scan-slow'), slowText(d)); });
    bridge.on('done', onDone);
    bridge.on('enriched', onEnriched);

    renderScanAll();
    renderRecent();
    renderChips();
    renderTable();
    renderDetailPane();
    renderProveView();
    renderReportView();
    showView('target', true);

    if (bridge.available) {
      loadRun(null, false, setTargetError);
    }

    return {
      state: S,
      showView: showView,
      loadRun: loadRun
    };
  }

  return {
    start: start,
    renderFindingRow: renderFindingRow,
    renderDetail: renderDetail,
    renderProve: renderProve,
    renderFeedItem: renderFeedItem,
    renderLogLine: renderLogLine,
    renderChip: renderChip,
    previewBytes: previewBytes,
    reportTable: reportTable,
    outdatedTable: outdatedTable,
    renderCountTiles: renderCountTiles,
    renderFormatRow: renderFormatRow,
    matchesFilters: matchesFilters,
    sortFindings: sortFindings,
    confidenceMeaning: confidenceMeaning,
    fmtDuration: fmtDuration,
    slowText: slowText,
    normSev: normSev,
    sevClass: sevClass,
    cvssScore: cvssScore,
    decodeEnrichPatch: decodeEnrichPatch,
    SEVERITIES: SEVERITIES,
    VIEWS: VIEWS
  };
}));
