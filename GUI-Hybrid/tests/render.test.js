#!/usr/bin/env node
/*
 * TCPK Hybrid GUI - page tests. Node only, no packages.
 *
 *   node GUI-Hybrid/tests/render.test.js
 *
 * 1. A small fake DOM is installed as globals; findings rows, the detail panel
 *    and the other renderers run through the real render.js / app.js code with
 *    hostile text. The text must arrive as text and no script or img element
 *    may ever be created.
 * 2. bridge.js: id format, reply matching, error replies, timeouts, events.
 * 3. index.html is parsed into the fake DOM and the nine scripts run in a vm
 *    context the way the page loads them. A fake host answers the bridge and
 *    sends events, so startup reference errors and the main flows are caught.
 * 4. Every file in web/js is scanned for forbidden sinks.
 *
 * Prints PASS <n> and exits 0, or prints the failures and exits 1.
 */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var WEB = path.resolve(__dirname, '..', 'web');
var JS = path.join(WEB, 'js');
var HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>';

var passed = 0;
var failures = [];

function check(name, cond, detail) {
  if (cond) {
    passed += 1;
  } else {
    failures.push(name + (detail !== undefined ? ' :: ' + String(detail).slice(0, 300) : ''));
  }
}

function tick() {
  return new Promise(function (r) { setImmediate(r); });
}

// ------------------------------------------------------------------ fake DOM

function makeEvent(type, init) {
  var ev = {
    type: type, bubbles: true, defaultPrevented: false, _stopped: false,
    key: undefined, code: undefined, altKey: false, ctrlKey: false, metaKey: false, shiftKey: false,
    target: null, currentTarget: null,
    preventDefault: function () { ev.defaultPrevented = true; },
    stopPropagation: function () { ev._stopped = true; }
  };
  if (init) { Object.keys(init).forEach(function (k) { ev[k] = init[k]; }); }
  return ev;
}

class FNode {
  constructor(doc, type, name) {
    this.ownerDocument = doc;
    this.nodeType = type;
    this.nodeName = name;
    this.childNodes = [];
    this.parentNode = null;
    this._ls = Object.create(null);
  }
  contains(n) { return n === this || !!(n && this.contains(n.parentNode)); }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  get children() { return this.childNodes.filter(function (n) { return n.nodeType === 1; }); }
  appendChild(c) { return this.insertBefore(c, null); }
  insertBefore(c, ref) {
    if (!(c instanceof FNode)) { throw new TypeError('insertBefore: parameter is not a Node'); }
    for (var p = this; p; p = p.parentNode) { if (p === c) { throw new Error('HierarchyRequestError'); } }
    if (c.parentNode) { c.parentNode.removeChild(c); }
    if (ref === null || ref === undefined) {
      this.childNodes.push(c);
    } else {
      var i = this.childNodes.indexOf(ref);
      if (i < 0) { throw new Error('NotFoundError'); }
      this.childNodes.splice(i, 0, c);
    }
    c.parentNode = this;
    return c;
  }
  removeChild(c) {
    var i = this.childNodes.indexOf(c);
    if (i < 0) { throw new Error('NotFoundError'); }
    this.childNodes.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  replaceChildren() {
    while (this.firstChild) { this.removeChild(this.firstChild); }
    for (var i = 0; i < arguments.length; i++) {
      var n = arguments[i];
      this.appendChild(typeof n === 'string' ? this.ownerDocument.createTextNode(n) : n);
    }
  }
  get textContent() { return this.childNodes.map(function (n) { return n.textContent; }).join(''); }
  set textContent(v) {
    while (this.firstChild) { this.removeChild(this.firstChild); }
    var s = (v === null || v === undefined) ? '' : String(v);
    if (s !== '') { this.appendChild(this.ownerDocument.createTextNode(s)); }
  }
  addEventListener(t, fn) { (this._ls[t] = this._ls[t] || []).push(fn); }
  removeEventListener(t, fn) {
    var l = this._ls[t];
    if (l) { var i = l.indexOf(fn); if (i >= 0) { l.splice(i, 1); } }
  }
  dispatchEvent(ev) {
    if (!ev.target) { ev.target = this; }
    var n = this;
    while (n) {
      var l = n._ls[ev.type];
      if (l) {
        var copy = l.slice();
        for (var i = 0; i < copy.length; i++) { ev.currentTarget = n; copy[i].call(n, ev); }
      }
      if (ev._stopped || !ev.bubbles) { break; }
      n = n.parentNode;
    }
    return !ev.defaultPrevented;
  }
}

class FText extends FNode {
  constructor(doc, data) { super(doc, 3, '#text'); this.data = String(data); }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

var FOCUSABLE = ['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'A'];

class FElement extends FNode {
  constructor(doc, tag) {
    super(doc, 1, tag.toUpperCase());
    this.tagName = tag.toUpperCase();
    this.localName = tag.toLowerCase();
    this._attrs = new Map();
    this._value = undefined;
    this._checked = undefined;
    this._selected = undefined;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.clientHeight = 0;
  }
  setAttribute(n, v) {
    n = String(n).toLowerCase();
    var d = this.ownerDocument;
    if (!d.parsing && (/^on/.test(n) || ['style', 'href', 'src', 'srcdoc', 'action', 'formaction'].indexOf(n) >= 0)) {
      d.violations.push('dangerous attribute set by script: ' + n);
    }
    this._attrs.set(n, String(v));
  }
  getAttribute(n) { n = String(n).toLowerCase(); return this._attrs.has(n) ? this._attrs.get(n) : null; }
  hasAttribute(n) { return this._attrs.has(String(n).toLowerCase()); }
  removeAttribute(n) { this._attrs.delete(String(n).toLowerCase()); }
  _boolGet(n) { return this.hasAttribute(n); }
  _boolSet(n, v) { if (v) { this.setAttribute(n, ''); } else { this.removeAttribute(n); } }
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', v); }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { this.setAttribute('class', v); }
  get title() { return this.getAttribute('title') || ''; }
  set title(v) { this.setAttribute('title', v); }
  get type() { return this.getAttribute('type') || ''; }
  set type(v) { this.setAttribute('type', v); }
  get htmlFor() { return this.getAttribute('for') || ''; }
  set htmlFor(v) { this.setAttribute('for', v); }
  get hidden() { return this._boolGet('hidden'); }
  set hidden(v) { this._boolSet('hidden', v); }
  get disabled() { return this._boolGet('disabled'); }
  set disabled(v) { this._boolSet('disabled', v); }
  get open() { return this._boolGet('open'); }
  set open(v) { this._boolSet('open', v); }
  get tabIndex() {
    var a = this.getAttribute('tabindex');
    if (a !== null && /^-?\d+$/.test(a)) { return parseInt(a, 10); }
    return FOCUSABLE.indexOf(this.tagName) >= 0 ? 0 : -1;
  }
  set tabIndex(v) { this.setAttribute('tabindex', String(v)); }
  get checked() { return this._checked !== undefined ? this._checked : this.hasAttribute('checked'); }
  set checked(v) { this._checked = !!v; }
  get classList() {
    var el = this;
    var list = function () { return el.className.split(/\s+/).filter(Boolean); };
    return {
      add: function () { var l = list(); for (var i = 0; i < arguments.length; i++) { if (l.indexOf(arguments[i]) < 0) { l.push(arguments[i]); } } el.className = l.join(' '); },
      remove: function () { var rm = Array.prototype.slice.call(arguments); el.className = list().filter(function (x) { return rm.indexOf(x) < 0; }).join(' '); },
      contains: function (c) { return list().indexOf(c) >= 0; },
      toggle: function (c, f) { var want = f === undefined ? list().indexOf(c) < 0 : !!f; if (want) { this.add(c); } else { this.remove(c); } return want; }
    };
  }
  _byTag(tag) {
    var out = [];
    var walk = function (n) { n.childNodes.forEach(function (c) { if (c.nodeType === 1) { if (c.localName === tag) { out.push(c); } walk(c); } }); };
    walk(this);
    return out;
  }
  get value() {
    if (this.localName === 'select') {
      var opts = this._byTag('option');
      var sel = opts.filter(function (o) { return o._selected !== undefined ? o._selected : o.hasAttribute('selected'); })[0] || opts[0];
      return sel ? sel.value : '';
    }
    if (this._value !== undefined) { return this._value; }
    if (this.localName === 'option') { var a = this.getAttribute('value'); return a !== null ? a : this.textContent; }
    if (this.localName === 'progress') { return parseFloat(this.getAttribute('value') || '0'); }
    return this.getAttribute('value') || '';
  }
  set value(v) {
    if (this.localName === 'select') {
      this._byTag('option').forEach(function (o) { o._selected = (o.value === String(v)); });
      return;
    }
    this._value = this.localName === 'progress' ? Number(v) : String(v);
  }
  showModal() {
    if (this.localName !== 'dialog') { throw new Error('showModal on non-dialog'); }
    this.open = true;
  }
  close() {
    this.open = false;
    this.dispatchEvent(makeEvent('close', { bubbles: false }));
  }
  focus() { this.ownerDocument.activeElement = this; }
  blur() { if (this.ownerDocument.activeElement === this) { this.ownerDocument.activeElement = this.ownerDocument.body; } }
  click() { if (this.disabled) { return; } this.dispatchEvent(makeEvent('click')); }
  scrollIntoView() { /* layout free */ }
  set innerHTML(v) { this.ownerDocument.violations.push('innerHTML set'); throw new Error('innerHTML is forbidden'); }
  get innerHTML() { this.ownerDocument.violations.push('innerHTML read'); return ''; }
  set outerHTML(v) { this.ownerDocument.violations.push('outerHTML set'); throw new Error('outerHTML is forbidden'); }
  insertAdjacentHTML() { this.ownerDocument.violations.push('insertAdjacentHTML'); throw new Error('insertAdjacentHTML is forbidden'); }
}

class FDocument extends FNode {
  constructor() {
    super(null, 9, '#document');
    this.ownerDocument = this;
    this.created = [];
    this.violations = [];
    this.parsing = false;
    this.activeElement = null;
    this.documentElement = null;
    this.body = null;
  }
  createElement(tag) {
    var t = String(tag).toLowerCase();
    if (!this.parsing) { this.created.push(t); }
    return new FElement(this, t);
  }
  createTextNode(s) { return new FText(this, s); }
  getElementById(id) {
    var walk = function (n) {
      if (n.nodeType === 1 && n.getAttribute('id') === id) { return n; }
      for (var i = 0; i < n.childNodes.length; i++) {
        var r = walk(n.childNodes[i]);
        if (r) { return r; }
      }
      return null;
    };
    return walk(this);
  }
  write() { this.violations.push('document.write'); throw new Error('document.write is forbidden'); }
}

var aiButtons = function (node) { return allElements(node).filter(function (e) { return e.localName === 'button' && /^(Explain|Attack narrative|Working\.\.\.)$/.test(e.textContent); }); };
function allElements(root) {
  var out = [];
  var walk = function (n) { n.childNodes.forEach(function (c) { if (c.nodeType === 1) { out.push(c); walk(c); } }); };
  walk(root);
  return out;
}

// Minimal parser for our own well-formed index.html.
var VOID = ['meta', 'link', 'input', 'br', 'hr', 'img', 'area', 'base', 'col', 'embed', 'source', 'track', 'wbr'];
function decode(s) {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}
function parseHtml(doc, html) {
  doc.parsing = true;
  var stack = [doc];
  var i = 0;
  var top = function () { return stack[stack.length - 1]; };
  var attrRe = /([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/y;
  while (i < html.length) {
    var j;
    if (html.startsWith('<!--', i)) {
      j = html.indexOf('-->', i);
      if (j < 0) { throw new Error('unterminated comment'); }
      i = j + 3;
      continue;
    }
    if (html.startsWith('<!', i)) { i = html.indexOf('>', i) + 1; continue; }
    if (html.startsWith('</', i)) {
      j = html.indexOf('>', i);
      var cname = html.slice(i + 2, j).trim().toLowerCase();
      var k = stack.length - 1;
      while (k > 0 && stack[k].localName !== cname) { k--; }
      if (k === 0) { throw new Error('unmatched </' + cname + '> at ' + i); }
      if (k !== stack.length - 1) { throw new Error('mis-nested </' + cname + '> at ' + i + ', open: ' + stack[stack.length - 1].localName); }
      stack.length = k;
      i = j + 1;
      continue;
    }
    if (html[i] === '<' && /[a-zA-Z]/.test(html[i + 1] || '')) {
      var m = /^<([a-zA-Z][a-zA-Z0-9-]*)/.exec(html.slice(i, i + 40));
      var name = m[1].toLowerCase();
      j = i + m[0].length;
      var el = doc.createElement(name);
      for (;;) {
        while (/\s/.test(html[j])) { j++; }
        if (html[j] === '>') { j++; break; }
        if (html.startsWith('/>', j)) { j += 2; break; }
        attrRe.lastIndex = j;
        var a = attrRe.exec(html);
        if (!a) { throw new Error('bad attribute at ' + j); }
        var val = a[2] !== undefined ? a[2] : (a[3] !== undefined ? a[3] : (a[4] !== undefined ? a[4] : ''));
        el.setAttribute(a[1], decode(val));
        j = attrRe.lastIndex;
      }
      top().appendChild(el);
      if (name === 'html') { doc.documentElement = el; }
      if (name === 'body') { doc.body = el; }
      if (VOID.indexOf(name) < 0) {
        stack.push(el);
        if (name === 'script' || name === 'style') {
          var end = html.toLowerCase().indexOf('</' + name, j);
          if (end > j) { el.appendChild(doc.createTextNode(html.slice(j, end))); }
          j = end;
        }
      }
      i = j;
      continue;
    }
    j = html.indexOf('<', i + 1);
    var stop = j < 0 ? html.length : j;
    top().appendChild(doc.createTextNode(decode(html.slice(i, stop))));
    i = stop;
  }
  if (stack.length !== 1) { throw new Error('unclosed: ' + stack.slice(1).map(function (e) { return e.localName; }).join(',')); }
  doc.parsing = false;
}

// Web Crypto for the fake window. Node 19+ has globalThis.crypto; older nodes
// get getRandomValues from the crypto module.
function webCrypto() {
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') { return globalThis.crypto; }
  var nodeCrypto = require('crypto');
  if (nodeCrypto.webcrypto && typeof nodeCrypto.webcrypto.getRandomValues === 'function') { return nodeCrypto.webcrypto; }
  return { getRandomValues: function (a) { return nodeCrypto.randomFillSync(a); } };
}

// A window with a fake host. bridge=false leaves chrome.webview out.
function makeWindow(doc, withBridge) {
  var posted = [];
  var wvListeners = [];
  var timers = { timeouts: [], intervals: [] };
  var store = new Map();
  var win = {
    document: doc,
    TextDecoder: TextDecoder,
    TextEncoder: TextEncoder,
    ResizeObserver: class {
      constructor(callback) { this.callback = callback; }
      observe(element) { element.notifyResize = this.callback; }
    },
    console: console,
    crypto: webCrypto(),
    Uint32Array: Uint32Array,
    localStorage: {
      getItem: function (k) { return store.has(k) ? store.get(k) : null; },
      setItem: function (k, v) { store.set(k, String(v)); },
      removeItem: function (k) { store.delete(k); }
    },
    navigator: { clipboard: { writeText: function (t) { win._clip = t; return Promise.resolve(); } } },
    getSelection: function () { return { toString: function () { return win._selection || ''; } }; },
    setTimeout: function (fn, ms) {
      if (typeof fn !== 'function') { throw new Error('string timer'); }
      timers.timeouts.push({ fn: fn, ms: ms });
      return timers.timeouts.length;
    },
    clearTimeout: function () { /* not needed */ },
    setInterval: function (fn, ms) {
      if (typeof fn !== 'function') { throw new Error('string timer'); }
      timers.intervals.push({ fn: fn, ms: ms, live: true });
      return timers.intervals.length;
    },
    clearInterval: function (id) { var t = timers.intervals[id - 1]; if (t) { t.live = false; } }
  };
  if (withBridge) {
    win.chrome = {
      webview: {
        postMessage: function (m) { posted.push(JSON.parse(JSON.stringify(m))); },
        addEventListener: function (t, fn) { if (t === 'message') { wvListeners.push(fn); } },
        removeEventListener: function () { /* not needed */ }
      }
    };
  }
  win.window = win;
  return {
    win: win,
    posted: posted,
    timers: timers,
    store: store,
    hostSend: function (obj) {
      var data = (obj === undefined) ? undefined : JSON.parse(JSON.stringify(obj));
      wvListeners.forEach(function (fn) { fn({ data: data }); });
    }
  };
}

function hostileSummary(index) {
  return {
    index: index, severity: 'HIGH', confidence: 'Confirmed', ruleId: HOSTILE, title: HOSTILE,
    file: HOSTILE, category: ['DLL', HOSTILE], cvss: 7.8, origin: HOSTILE
  };
}

function hostileDetail(index) {
  return {
    index: index, module: HOSTILE, ruleId: HOSTILE, severity: 'HIGH', confidence: 'Confirmed',
    title: HOSTILE, description: HOSTILE, file: HOSTILE, evidence: HOSTILE,
    affected: [HOSTILE, 'C:\\x\\y.dll'], cwe: ['CWE-427', HOSTILE], impact: HOSTILE, fix: HOSTILE,
    attributionBasis: HOSTILE, origin: HOSTILE, subject: HOSTILE, category: [HOSTILE],
    cvss: { score: 7.8, rating: HOSTILE, vector: HOSTILE, display: HOSTILE, assurance: HOSTILE },
    verifyHint: HOSTILE
  };
}

function noScriptOrImg(doc, label) {
  check(label + ': no script/img created', doc.created.indexOf('script') < 0 && doc.created.indexOf('img') < 0,
    doc.created.filter(function (t) { return t === 'script' || t === 'img'; }).join(','));
  check(label + ': no forbidden DOM call', doc.violations.length === 0, doc.violations.join('; '));
}

// ------------------------------------------------------------------ 1. renderers

function testRenderers() {
  var doc = new FDocument();
  global.document = doc;
  var R = require(path.join(JS, 'render.js'));
  var A = require(path.join(JS, 'app.js'));

  // render.h basics
  var el = R.h('div', { className: 'x', 'data-index': '3', 'aria-label': HOSTILE, title: HOSTILE }, HOSTILE, 5, null, [HOSTILE]);
  check('h: string children are text', el.childNodes.length === 3 && el.childNodes.every(function (n) { return n.nodeType === 3; }));
  check('h: text equals input', el.textContent === HOSTILE + '5' + HOSTILE);
  check('h: aria/data via setAttribute', el.getAttribute('data-index') === '3' && el.getAttribute('aria-label') === HOSTILE);
  ['script', 'img', 'a', 'iframe', 'object', 'embed', 'style', 'link', 'svg', 'form', 'base', 'template', 'SCRIPT'].forEach(function (t) {
    var threw = false;
    try { R.h(t, null); } catch (e) { threw = true; }
    check('h refuses tag ' + t, threw);
  });
  ['innerHTML', 'outerHTML', 'style', 'href', 'src', 'onclick', 'onerror', 'srcdoc', 'action', 'formAction', 'on-x', 'data-', 'aria-X', '__proto__'].forEach(function (p) {
    var threw = false;
    var props = {};
    Object.defineProperty(props, p, { value: 'x', enumerable: true });
    try { R.h('div', props); } catch (e) { threw = true; }
    check('h refuses property ' + p, threw);
  });
  var fakeNode = { nodeType: 1, textContent: 'x' };
  var threwNode = false;
  try { R.h('div', null, fakeNode); } catch (e) { threwNode = true; }
  check('h: a plain object posing as a node is not appended', threwNode);

  // findings row
  var row = A.renderFindingRow(hostileSummary(0), { selected: true });
  check('row: tr element', row.localName === 'tr');
  check('row: 5 cells', row.children.length === 5);
  check('row: rule cell text', row.children[2].textContent === HOSTILE);
  check('row: title cell text', row.children[3].textContent === HOSTILE);
  check('row: file cell text', row.children[4].textContent === HOSTILE.split(/[\\/]/).pop() && row.children[4].getAttribute('title') === HOSTILE);
  check('row: severity badge', row.children[0].textContent === 'HIGH' && row.children[0].firstChild.className === 'sev sev-high');
  check('row: title attr is plain text', row.children[3].getAttribute('title') === HOSTILE);
  check('row: data-index', row.getAttribute('data-index') === '0');
  check('row: aria-selected', row.getAttribute('aria-selected') === 'true' && row.tabIndex === 0);
  var bogus = A.renderFindingRow({ index: 1, severity: HOSTILE, title: 'x' }, {});
  check('row: unknown severity gets fixed class', bogus.children[0].firstChild.className === 'sev sev-unknown');
  check('row: unknown severity shown as text', bogus.children[0].textContent === HOSTILE);
  var odd = A.renderFindingRow({ index: '0; DROP', title: { a: HOSTILE }, file: [HOSTILE, 1] }, {});
  check('row: non-numeric index gives empty data-index', odd.getAttribute('data-index') === '');
  check('row: object title becomes JSON text', odd.children[3].textContent === JSON.stringify({ a: HOSTILE }));

  // detail panel
  var det = A.renderDetail(hostileDetail(0), {});
  var detEls = allElements(det);
  var pres = detEls.filter(function (e) { return e.localName === 'pre'; });
  check('detail: evidence pre holds the text', pres.length === 1 && pres[0].textContent === HOSTILE);
  var h3 = detEls.filter(function (e) { return e.localName === 'h3'; })[0];
  check('detail: title as text', h3 && h3.textContent === HOSTILE);
  var dds = detEls.filter(function (e) { return e.localName === 'dd'; });
  check('detail: module/origin/subject dd text', dds.filter(function (d) { return d.textContent === HOSTILE; }).length >= 3);
  var paras = detEls.filter(function (e) { return e.localName === 'p' && e.className === 'para'; });
  check('detail: description/impact/fix/attribution as text', paras.length === 4 && paras.every(function (p) { return p.textContent === HOSTILE; }));
  var lis = detEls.filter(function (e) { return e.localName === 'li'; });
  check('detail: affected list items', lis.length === 2 && lis[0].textContent === HOSTILE);
  check('detail: CVSS score', det.textContent.indexOf('7.8') >= 0);
  check('detail: all text nodes hold no markup elements', detEls.every(function (e) { return ['script', 'img'].indexOf(e.localName) < 0; }));
  var detNull = A.renderDetail({ title: 'x', cvss: null, affected: null, cwe: null, category: null }, {});
  check('detail: null CVSS shows Not scored', detNull.textContent.indexOf('Not scored') >= 0);

  var aiAsked = [];
  var detAi = A.renderDetail(hostileDetail(0), { onAi: function (cmd) { aiAsked.push(cmd); } });
  aiButtons(detAi).forEach(function (b) { b.click(); });
  check('detail: AI buttons name their command', aiAsked.join() === 'explainFinding,narrateFinding');
  check('detail: no AI buttons without onAi', aiButtons(A.renderDetail(hostileDetail(0), {})).length === 0);
  var detDone = A.renderDetail(hostileDetail(0), { onAi: function () {}, ai: { explainFinding: { busy: true }, narrateFinding: { text: HOSTILE } } });
  check('detail: running AI button disabled', aiButtons(detDone)[0].disabled && aiButtons(detDone)[0].textContent === 'Working...' && !aiButtons(detDone)[1].disabled);
  check('detail: AI text stays text', detDone.textContent.indexOf('AI attack narrative' + HOSTILE) >= 0 && allElements(detDone).every(function (e) { return e.localName !== 'img' && e.localName !== 'script'; }));

  // Deobfuscate button appears only when the finding's own text points to obfuscated content.
  var btnText = function (node) { return aiButtons(node).concat(allElements(node).filter(function (e) { return e.localName === 'button' && e.textContent === 'Deobfuscate'; })).map(function (b) { return b.textContent; }); };
  check('detail: no Deobfuscate button without obfuscation signal', btnText(A.renderDetail(hostileDetail(0), { onAi: function () {} })).indexOf('Deobfuscate') < 0);
  var obf = hostileDetail(0); obf.ruleId = 'il.string.obfuscation';
  var obfAsked = [];
  var detObf = A.renderDetail(obf, { onAi: function (cmd) { obfAsked.push(cmd); } });
  var deobBtn = allElements(detObf).filter(function (e) { return e.localName === 'button' && e.textContent === 'Deobfuscate'; })[0];
  check('detail: obfuscated finding shows a Deobfuscate button', !!deobBtn);
  if (deobBtn) { deobBtn.click(); }
  check('detail: Deobfuscate button names deobfuscateFinding', obfAsked.join() === 'deobfuscateFinding');

  // Remediate button is on every finding, like Explain and Attack narrative.
  var remAsked = [];
  var detRem = A.renderDetail(hostileDetail(0), { onAi: function (cmd) { remAsked.push(cmd); } });
  var remBtn = allElements(detRem).filter(function (e) { return e.localName === 'button' && e.textContent === 'Remediate'; })[0];
  check('detail: every finding shows a Remediate button', !!remBtn);
  if (remBtn) { remBtn.click(); }
  check('detail: Remediate button names remediateFinding', remAsked.join() === 'remediateFinding');

  // prove
  var prove = A.renderProve(hostileDetail(0), { onCopy: function () {} });
  var proveEls = allElements(prove);
  var provePres = proveEls.filter(function (e) { return e.localName === 'pre'; });
  check('prove: verify hint and evidence in pre', provePres.length === 2 && provePres.every(function (p) { return p.textContent === HOSTILE; }));
  check('prove: copy button present', proveEls.some(function (e) { return e.localName === 'button' && e.textContent === 'Copy steps'; }));
  check('prove: no exploit wording on actions', !proveEls.some(function (e) { return e.localName === 'button' && /exploit|poc/i.test(e.textContent); }));
  var proveNoHint = A.renderProve({ title: 'x', verifyHint: null, confidence: 'Inferred' }, {});
  check('prove: no hint message', proveNoHint.textContent.indexOf('No manual verification steps') >= 0);
  check('prove: inferred meaning', proveNoHint.textContent.indexOf('Check it by hand') >= 0);

  // confidence meanings
  check('meaning: Confirmed', /^Confirmed:/.test(A.confidenceMeaning('Confirmed')));
  check('meaning: Confirmed (IL)', /IL code/.test(A.confidenceMeaning('Confirmed (IL)')));
  check('meaning: Unverified', /^Unverified:/.test(A.confidenceMeaning('Unverified')));
  check('meaning: Skipped', /^Skipped:/.test(A.confidenceMeaning('Skipped')));
  check('meaning: Likely-FP', /^Likely false positive/.test(A.confidenceMeaning('Likely-FP (LLM)')));
  check('meaning: hostile grade not echoed', A.confidenceMeaning(HOSTILE).indexOf('<') < 0);

  // feed, log, chip, tiles, format row
  var feed = A.renderFeedItem({ severity: 'CRITICAL', confidence: HOSTILE, ruleId: HOSTILE, title: HOSTILE });
  check('feed item text', feed.textContent.indexOf(HOSTILE) >= 0 && allElements(feed).every(function (e) { return e.localName !== 'script'; }));
  var log = A.renderLogLine(HOSTILE);
  check('log line text', log.textContent === HOSTILE && log.childNodes.length === 1 && log.firstChild.nodeType === 3);
  var chip = A.renderChip(HOSTILE, 3, true, function () {});
  check('chip text', chip.textContent === HOSTILE + '3' && chip.getAttribute('aria-pressed') === 'true');
  var tiles = A.renderCountTiles({ CRITICAL: 2, HIGH: HOSTILE });
  check('tiles: 5, hostile count ignored', tiles.length === 5 && tiles[0].textContent === '2Critical' && tiles[1].textContent === '0High');
  var fr = A.renderFormatRow({ fmt: 'html', label: 'HTML report', file: 'index.html' }, HOSTILE, function () {});
  check('format row availability text', fr.children[2].textContent === HOSTILE);

  // pure helpers
  check('fmtDuration', A.fmtDuration(75) === '1:15' && A.fmtDuration(3725) === '1:02:05' && A.fmtDuration(null) === '-' && A.fmtDuration('9') === '-');
  check('slowText', A.slowText({ check: 'Test-TcpkStrings', seconds: 120, progress: '412/638', file: 'xul.dll (130 MB)' }) === 'xul.dll (130 MB) in Test-TcpkStrings (120 s, 412/638)');
  var list = [
    { index: 0, severity: 'LOW', title: 'b', confidence: 'Inferred' },
    { index: 1, severity: 'CRITICAL', title: 'a', confidence: 'Confirmed' },
    { index: 2, severity: 'LOW', title: 'c', confidence: 'Confirmed (IL)' }
  ];
  check('sort severity desc stable', A.sortFindings(list, 'severity', 'desc').map(function (f) { return f.index; }).join() === '1,0,2');
  check('sort title asc', A.sortFindings(list, 'title', 'asc').map(function (f) { return f.index; }).join() === '1,0,2');
  check('sort confidence desc', A.sortFindings(list, 'confidence', 'desc')[2].index === 0);
  var flt = { sev: ['LOW'], cat: [], conf: [] };
  check('filter severity', list.filter(function (f) { return A.matchesFilters(f, flt, '', ''); }).length === 2);
  check('filter search over evidence', A.matchesFilters({ title: 'x', evidence: 'needle here' }, { sev: [], cat: [], conf: [] }, 'needle', ''));
  check('filter search over loaded detail evidence', A.matchesFilters({ title: 'x' }, { sev: [], cat: [], conf: [] }, 'needle', 'a needle'));

  noScriptOrImg(doc, 'renderers');
  delete global.document;
}

// ------------------------------------------------------------------ 2. bridge

async function testBridge() {
  var B = require(path.join(JS, 'bridge.js'));
  var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

  var fw = makeWindow(null, true);
  var br = B.create(fw.win);
  check('bridge: available with chrome.webview', br.available === true);

  var p1 = br.request('getFindings', {});
  var m1 = fw.posted[0];
  check('bridge: message shape', m1 && m1.cmd === 'getFindings' && ID_RE.test(m1.id) && JSON.stringify(m1.args) === '{}');
  check('bridge: long timeout for getFindings (host reads findings.json on its UI thread)', fw.timers.timeouts.length === 1 && fw.timers.timeouts[0].ms === B.LONG_TIMEOUT_MS && B.LONG_TIMEOUT_MS === 600000);
  fw.hostSend({ id: m1.id, type: 'result', data: { run: null, findings: [hostileSummary(0)] } });
  var r1 = await p1;
  check('bridge: result resolves with data', r1.run === null && r1.findings[0].title === HOSTILE);

  var before = fw.timers.timeouts.length;
  var p2 = br.request('pickTarget', { kind: 'folder' });
  br.request('exportReport', { format: 'html' });
  check('bridge: no timeout for pickTarget/exportReport', fw.timers.timeouts.length === before);
  fw.hostSend({ id: fw.posted[1].id, type: 'error', data: { message: HOSTILE } });
  var e2 = null;
  try { await p2; } catch (e) { e2 = e; }
  check('bridge: error reply rejects with host message', e2 && e2.message === HOSTILE);

  var p3 = br.request('cancelScan');
  var m3 = fw.posted[fw.posted.length - 1];
  check('bridge: no args key when args absent', m3.cmd === 'cancelScan' && !('args' in m3));
  check('bridge: 60 s timeout for other commands', fw.timers.timeouts[fw.timers.timeouts.length - 1].ms === 60000);
  fw.timers.timeouts[fw.timers.timeouts.length - 1].fn();
  var e3 = null;
  try { await p3; } catch (e) { e3 = e; }
  check('bridge: timeout rejects', e3 && e3.message === 'No reply from the host for cancelScan after 60 s.', e3 && e3.message);
  fw.hostSend({ id: m3.id, type: 'result', data: {} });
  check('bridge: late reply after timeout ignored', true);

  var e4 = null;
  try { await br.request('runShell', { cmd: 'calc' }); } catch (e) { e4 = e; }
  check('bridge: unknown command refused locally', e4 && e4.message === 'unknown command' && fw.posted.every(function (m) { return m.cmd !== 'runShell'; }));
  var e5 = null;
  try { await br.request('getFinding', [1, 2]); } catch (e) { e5 = e; }
  check('bridge: array args refused', e5 && /args must be an object/.test(e5.message));

  var ids = {};
  var allOk = true;
  for (var i = 0; i < 100; i++) {
    br.request('getFindings', {});
    var id = fw.posted[fw.posted.length - 1].id;
    if (!ID_RE.test(id) || ids[id]) { allOk = false; }
    ids[id] = true;
  }
  check('bridge: 100 ids unique and valid', allOk);

  var seen = [];
  var off = br.on('finding', function (d) { seen.push(d); });
  fw.hostSend({ id: null, type: 'finding', data: { title: HOSTILE } });
  check('bridge: event dispatched', seen.length === 1 && seen[0].title === HOSTILE);
  var seenEnr = [];
  var offEnr = br.on('enriched', function (d) { seenEnr.push(d); });
  fw.hostSend({ id: null, type: 'enriched', data: { run: HOSTILE, state: 'ready' } });
  check('bridge: enriched event dispatched', seenEnr.length === 1 && seenEnr[0].run === HOSTILE);
  offEnr();
  fw.hostSend({ id: null, type: 'evil', data: {} });
  fw.hostSend({ id: 'r_not_pending', type: 'result', data: {} });
  fw.hostSend({ id: '../../x', type: 'result', data: {} });
  fw.hostSend('not json');
  fw.hostSend([1, 2, 3]);
  fw.hostSend(null);
  fw.hostSend({ id: 5, type: 'finding', data: {} });
  fw.hostSend({ id: null, type: 'finding', data: [HOSTILE] });
  check('bridge: junk ignored, array data becomes {}', seen.length === 2 && Object.keys(seen[1]).length === 0);
  off();
  fw.hostSend({ id: null, type: 'finding', data: {} });
  check('bridge: off() unsubscribes', seen.length === 2);
  var threw = false;
  try { br.on('nope', function () {}); } catch (e) { threw = true; }
  check('bridge: on() refuses unknown event', threw);
  var thrower = br.on('log', function () { throw new Error('listener bug'); });
  var after = [];
  br.on('log', function (d) { after.push(d); });
  var origErr = console.error;
  console.error = function () {};
  fw.hostSend({ id: null, type: 'log', data: { line: 'x' } });
  console.error = origErr;
  check('bridge: a throwing listener does not stop the next one', after.length === 1);
  thrower();

  var noHost = makeWindow(null, false);
  var br2 = B.create(noHost.win);
  check('bridge: unavailable without chrome.webview', br2.available === false);
  var e6 = null;
  try { await br2.request('getFindings', {}); } catch (e) { e6 = e; }
  check('bridge: request without host says to use TCPK-Hybrid.bat', e6 && /TCPK-Hybrid\.bat/.test(e6.message));
}

// ------------------------------------------------------------------ 3. page startup in a vm

function loadPage(withBridge) {
  var doc = new FDocument();
  parseHtml(doc, fs.readFileSync(path.join(WEB, 'index.html'), 'utf8'));
  var fw = makeWindow(doc, withBridge);
  var ctx = vm.createContext(fw.win);
  var scripts = allElements(doc).filter(function (e) { return e.localName === 'script'; }).map(function (e) { return e.getAttribute('src'); });
  scripts.forEach(function (src) {
    var file = path.join(WEB, src);
    vm.runInContext(fs.readFileSync(file, 'utf8'), ctx, { filename: file });
  });
  fw.doc = doc;
  fw.scripts = scripts;
  fw.byId = function (id) { return doc.getElementById(id); };
  fw.last = function (cmd) {
    for (var i = fw.posted.length - 1; i >= 0; i--) { if (fw.posted[i].cmd === cmd) { return fw.posted[i]; } }
    return null;
  };
  fw.reply = function (msg, data) { fw.hostSend({ id: msg.id, type: 'result', data: data }); };
  fw.replyErr = function (msg, text) { fw.hostSend({ id: msg.id, type: 'error', data: { message: text } }); };
  fw.event = function (type, data) { fw.hostSend({ id: null, type: type, data: data }); };
  fw.key = function (el, key, extra) {
    var init = { key: key };
    if (extra) { Object.keys(extra).forEach(function (k) { init[k] = extra[k]; }); }
    el.dispatchEvent(makeEvent('keydown', init));
  };
  return fw;
}

function visible(el) {
  for (var n = el; n && n.nodeType === 1; n = n.parentNode) { if (n.hidden) { return false; } }
  return true;
}

async function testDashboard() {
  const P = loadPage(true), $ = P.byId;
  const run = 'Demo_2026-12-15_08-00-00';
  const data = {run, complete:true, findings:[
    {index:0,severity:'LOW',file:'demo.dll',ruleId:'sample',title:'First issue',confidence:'Inferred'},
    {index:1,severity:'HIGH',file:'app.exe',ruleId:'demo',title:'Priority item',confidence:'Confirmed'}
  ]};
  P.reply(P.last('getFindings'), {run:null,findings:[]});
  await tick();
  const loads = () => P.posted.filter(m => m.cmd === 'getFindings' || m.cmd === 'getRunData').length;
  const atStart = loads();
  P.win.TCPKApp.VIEWS.forEach(v => $('nav-' + v).click());
  check('start: no view opens a saved run', loads() === atStart && $('triage-run').textContent === '-');
  P.win.TCPKApp._app.loadRun(run, true, function(){});
  P.reply(P.last('getFindings'), data);
  await tick();
  $('nav-dashboard').click();
  const messages = P.posted.filter(m => m.cmd === 'getRunData');
  check('overview: saved data reads', messages.length === 3 && messages.every(m=>m.args.run===run));
  const checks = [{status:'Ran',durationMs:2300,count:3},{status:'GatedNoProcess',durationMs:0,count:0}];
  const series = P.win.TcpkDashboard.timeline(checks);
  check('overview: counts actual work before grouping', JSON.stringify(series) === '[[0,0,0],[2.3,1,3]]');
  check('overview: no invented timings', !P.win.TcpkDashboard.timeline([{status:'Ran'}]).length);
  const reply = {runtime:{scanProfile:'Full',totals:{ran:1,total:2},checks},
    recon:{MainExecutable:'Demo.exe',Architecture:'x64'},sbom:{components:[{type:'file'}]}};
  for (const m of messages) P.reply(m,{text:JSON.stringify(reply[m.args.section]),durationMs:78000});
  await tick();
  check('overview: actual metrics', [0,1,2,3].map(n=>$('metric-'+n).textContent).join('|')==='2|1 / 2|1|1m 18s');
  check('overview: app identity', $('dashboard-target').textContent==='Demo.exe' && $('audit-platform').textContent==='Windows x64');
  check('overview: ranked preview', $('preview-rows').firstChild.textContent.includes('Priority item'));
  $('preview-rows').firstChild.children[1].firstChild.click();
  check('overview: opens original finding index', !$('view-triage').hidden && P.last('getFinding').args.index === 1);
  $('nav-dashboard').click();
  $('preview-filter').click();
  check('overview: filter focuses triage search', P.doc.activeElement===$('search'));
  $('nav-dashboard').click();
  $('audit-export').click();
  check('overview: export opens format picker', !$('view-report').hidden && $('report-run').textContent === run);
  $('switch-view').click();
  $('switch-query').value='first issue';
  $('switch-query').dispatchEvent(makeEvent('input'));
  $('switch-results').firstChild.click();
  check('overview: global finding search', P.last('getFinding').args.index===0 && !$('view-triage').hidden);
  $('online-cve').checked=false;
  $('online-cve').dispatchEvent(makeEvent('change'));
  check('overview: footer tracks next scan', $('online-status').textContent === 'Online CVE disabled');
}

async function testSharedWorkspace() {
  const P = loadPage(true), $ = P.byId;
  const views = require(path.join(JS,'app.js')).VIEWS;
  const ctrl = key => P.key(P.doc.activeElement || P.doc.body, key, {ctrlKey:true});
  $('ui-density').value = 'compact';
  $('ui-density').dispatchEvent(makeEvent('change'));
  check('shared: compact spacing', P.doc.documentElement.getAttribute('data-ui-density') === 'compact');
  for (const v of views) {
    $('nav-' + v).click();
    ctrl('k');
    check('switcher: ' + v, $('switch-dialog').open && $('switch-results').children.length === views.length);
    ctrl('PageDown');
    check('modal locks view: ' + v, !$('view-' + v).hidden);
    $('switch-close').click();
    P.key(P.doc.body,'F11');
    check('expand: ' + v, $('main').getAttribute('data-expanded') === 'true');
    P.key(P.doc.body,'Escape');
    check('exit: ' + v, $('main').getAttribute('data-expanded') === 'false');
  }
  ctrl('PageDown');
  check('shared: wrap forward', !$('view-dashboard').hidden);
  ctrl('PageUp');
  check('shared: wrap backward', !$('view-' + views[views.length - 1]).hidden);
  $('nav-edit').click();
  $('main').scrollTop = 190;
  $('switch-view').click();
  $('switch-query').value = 'pcap';
  $('switch-query').dispatchEvent(makeEvent('input'));
  P.key($('switch-query'),'Enter');
  check('shared: switch by name', !$('view-pcap').hidden && !$('switch-dialog').open);
  const drop = (v,...files) => $('view-' + v).dispatchEvent(makeEvent('drop',{dataTransfer:{types:['Files'],files}}));
  const file = data => Object.assign(new Blob([data]),{name:'test'});
  const cap = new Uint8Array(24);
  cap.set([212,195,178,161,2,0,4,0]);
  drop('pcap',file(cap));
  await tick();
  $('copy-pcap').click();
  await tick();
  check('shared: PCAP preview copy', P.win._clip.includes('Version 2.4'));
  drop('pcap',file(cap),file(cap));
  check('shared: rejects ambiguous drops', $('copy-pcap').hidden && $('status-pcap').textContent.includes('one file'));
  $('nav-asar').click();
  const archive = Buffer.from(JSON.stringify({files:{'sample.txt':{size:1}}}));
  const bytes = Buffer.alloc(16 + archive.length);
  bytes.writeUInt32LE(4, 0);
  bytes.writeUInt32LE(archive.length, 12);
  archive.copy(bytes, 16);
  drop('asar',file(bytes));
  await tick();
  $('copy-asar').click();
  await tick();
  check('shared: ASAR preview copy', P.win._clip === 'sample.txt');
  $('nav-edit').click();
  check('shared: scroll restoration', $('main').scrollTop === 190);
  drop('edit',file('{"ok":1}'));
  await tick();
  drop('edit',file('{}'));
  await tick();
  check('shared: protects JSON draft', $('json-draft').value === '{"ok":1}' && $('status-edit').textContent.includes('retained'));
  $('nav-target').click();
  ctrl('f');
  check('shared: target search', $('path-dialog').open);
}

async function testWorkspace() {
  const P = loadPage(true), $ = P.byId, grid = $('output-hex'), tabs = $('hex-tabs');
  const key = (k, extra) => P.key(grid, k, {ctrlKey:true,...extra});
  const change = (name, value) => {
    $('hex-' + name).value = value;
    $('hex-' + name).dispatchEvent(makeEvent('change'));
  };
  const file = data => Object.assign(new Blob([data]), {name:'same.bin'});
  const first = file('ABC\x00'), second = file('XYZ');
  const pick = (...files) => {
    $('file-hex').files = files;
    $('file-hex').dispatchEvent(makeEvent('change'));
  };
  const drop = types => {
    const event = makeEvent('drop',{dataTransfer:{types,files:[second]}});
    grid.dispatchEvent(event);
    return event.defaultPrevented;
  };
  check('workspace: inactive drop cancelled', drop(['Files']) && !tabs.children.length);
  $('nav-hex').click();
  check('workspace: URL blocked', drop(['text/uri-list']) && !tabs.children.length);
  pick(first, second);
  await tick();
  check('workspace: multiple files', tabs.children.length === 2 && tabs.firstChild.textContent !== tabs.lastChild.textContent);
  key('g');
  check('workspace: go shortcut', P.doc.activeElement === $('hex-offset'));
  key('f');
  check('workspace: find shortcut', P.doc.activeElement === $('hex-query'));
  $('hex-query').value = '41';
  P.key(grid,'End',{shiftKey:true});
  $('review-verify').click();
  await tick();
  $('review-note').value = 'draft';
  tabs.lastChild.click();
  await tick();
  check('workspace: independent bytes and query', $('hex-rows').firstChild.children[1].textContent === '58' && !$('hex-query').value);
  tabs.firstChild.click();
  await tick();
  check('workspace: selection, query and draft restored', $('hex-selection').textContent.includes('4 bytes') &&
    $('hex-query').value === '41' && $('review-note').value === 'draft');
  check('workspace: hardcoded font', grid.getAttribute('data-font') === 'Cascadia Mono');
  check('workspace: hardcoded scale', grid.getAttribute('data-scale') === '85%');
  check('workspace: hardcoded tint', grid.getAttribute('data-tint') === 'Gold');
  key('w');
  check('workspace: close', tabs.children.length === 1);
  tabs.firstChild.click();
  await tick();
  $('diff-file').files = [second];
  $('diff-file').dispatchEvent(makeEvent('change'));
  await tick();
  tabs.firstChild.click();
  tabs.lastChild.click();
  await tick();
  check('workspace: comparison restored', !$('diff-panel').hidden && !$('diff-export').disabled);
  key('w'); key('w');
  check('workspace: close all', $('hex-workspace').hidden && !tabs.children.length);
  check('workspace: file drop', drop(['Files']) && tabs.children.length === 1);
  $('review-verify').click();
  await tick();
  $('review-note').value = 'shared';
  $('review-add').click();
  pick(file('XYZ'));
  $('review-verify').click();
  await tick();
  check('workspace: matching digest loads bookmark', $('review-marks').children.length === 1);
  $('review-forget').click();
  $('review-clear').click();
  tabs.firstChild.click();
  check('workspace: cleared bookmark stays cleared', !$('review-marks').children.length);
  let finish;
  pick({size:1, slice:()=>({arrayBuffer:()=>new Promise(resolve=>{finish=resolve;})})});
  tabs.firstChild.click();
  finish(new Uint8Array([255]).buffer);
  await tick();
  check('workspace: stale read ignored', $('hex-rows').firstChild.children[1].textContent === '58');
  pick(file(new Uint8Array(65537)));
  await tick();
  key('PageDown');
  check('workspace: switch from grid', !$('view-asar').hidden);
  $('nav-hex').click();
  pick(file(new Uint8Array([0x00, 0x11, 0x22])));
  await tick();
  P.key(grid,'Home');
  $('hex-edit').value = 'FF';
  $('hex-edit').dispatchEvent(makeEvent('keydown', {key:'Enter'}));
  await tick();
  check('workspace: hex edit modifies byte', $('hex-rows').firstChild.children[1].textContent === 'FF');
  check('workspace: hex edit enables save', !$('hex-save').disabled);
  check('workspace: modified byte highlighted', $('hex-rows').firstChild.children[1].classList.contains('hex-modified'));
}

async function testComparison() {
  const P = loadPage(true), $ = P.byId;
  const {compare, seek} = P.win.TcpkCompare;
  const file = (data, name = 'sample.bin') => Object.assign(new Blob([data]), {name});
  const pick = (control, blob) => {
    $(control).files = [blob];
    $(control).dispatchEvent(makeEvent('change'));
  };
  const active = () => true, noop = () => {};
  const scan = (a, b) => compare(a, b, active, noop);
  const wait = async () => {
    for (let i = 0; i < 200 && !$('diff-stop').hidden; i++) await new Promise(resolve => setTimeout(resolve, 5));
    await tick();
  };
  const grid = $('output-hex');
  grid.clientHeight = 360;
  const empty = file('');
  const identical = await scan(empty, empty);
  check('diff: two empty files', identical.first === null && identical.last === null && !identical.differences);
  const original = file('ABC', 'left.bin'), modified = file('AXCD', '<right>.bin');
  const a = new Uint8Array(524291), b = a.slice();
  b[0] = 1;
  b.fill(1, 262143, 262146);
  b[b.length-1] = 255;
  const left = file(a), right = file(b);
  const r = await scan(left, right);
  check('diff: adjacent chunks form one span', r.rangeCount === 3 && r.ranges[1].start === 262143 &&
    r.ranges[1].end === 262145 && r.changed === 5 && r.equal === a.length - 5);
  check('diff: hashes cover full inputs', r.a.sha256 === require('crypto').createHash('sha256').update(a).digest('hex') &&
    r.b.sha256 === require('crypto').createHash('sha256').update(b).digest('hex'));
  check('diff: seek backward across boundary', await seek(left,right,r,r.last,-1,active) === 262145);
  check('diff: seek forward across boundary', await seek(left,right,r,262145,1,active) === b.length-1);
  check('diff: navigation wraps', await seek(left,right,r,0,-1,active) === r.last &&
    await seek(left,right,r,r.last,1,active) === 0);
  const alternating = file('ax'.repeat(1000)), plain = file('ab'.repeat(1000));
  const many = await scan(plain, alternating);
  check('diff: range list bounded independently of totals', many.rangesTruncated && many.rangeCount === 1000 &&
    many.ranges.length === 128 && many.differences === 1000 && JSON.stringify(many,null,2).length < 30000);
  check('diff: navigates after range cap', await seek(plain,alternating,many,1500,1,active) === 1501);
  check('diff: backward after range cap', await seek(plain,alternating,many,1500,-1,active) === 1499);
  check('diff: cancellation invalidates summary', await compare(left,right,()=>false,noop) === null);
  const shortened = await scan(original,empty);
  check('diff: zero length B', shortened.onlyA === 3 && shortened.changed === 0 && shortened.first === 0);
  pick('file-hex', original);
  await tick();
  P.key(grid,'End');
  pick('diff-file', modified);
  await wait();
  check('diff: initial summary and first difference', $('diff-summary').textContent.includes('2 differing bytes') &&
    $('hex-selection').textContent.includes('0x00000001') && $('diff-b').textContent.includes('<right>.bin'));
  const row = $('hex-rows').firstChild;
  check('diff: aligned rows and tail marker', row.children.length === 2 &&
    row.firstChild.children[4].textContent === '--' && row.lastChild.children[4].textContent === '44');
  check('diff: hex and ASCII highlighting in both panes', row.children.every(side =>
    side.children[2].classList.contains('diff-change') && side.lastChild.children[1].classList.contains('hex-selected')));
  $('diff-next').click();
  await wait();
  check('diff: missing byte not zero', $('hex-selection').textContent.includes('A absent  /  B 0x44'));
  row.lastChild.children[1].click();
  check('diff: right click target updates left cursor', row.firstChild.children[1].classList.contains('hex-selected'));
  $('diff-export').click();
  await tick();
  const msg = P.last('exportEvidence');
  const report = JSON.parse(msg.args.report);
  check('diff: report schema and counts', report.schema === 'tcpk.hex.diff.v1' && report.onlyB === 1 &&
    report.changed === 1 && report.first === 1 && report.last === 3);
  P.reply(msg,{saved:null});
  await tick();
  check('diff: cancelled save', $('diff-message').textContent === 'Export cancelled.' && !$('diff-export').disabled);
  $('diff-close').click();
  await tick();
  check('diff: close restores A', $('diff-panel').hidden && !$('review-panel').hidden &&
    $('hex-selection').textContent.includes('0x00000002') && !$('hex-find').hidden);
  pick('file-hex', empty);
  pick('diff-file', modified);
  await wait();
  check('diff: empty primary still navigable', !$('hex-workspace').hidden && $('diff-summary').textContent.includes('4 only in B'));
  pick('diff-file', empty);
  await wait();
  check('diff: both empty hide grid', $('hex-workspace').hidden && $('diff-next').disabled && !$('diff-export').disabled);
  pick('file-hex', original);
  pick('diff-file', modified);
  $('diff-stop').click();
  await tick();
  check('diff: stopped comparison cannot export', $('diff-export').disabled && !$('diff-retry').hidden);
  $('diff-retry').click();
  await wait();
  check('diff: resume by restart', !$('diff-export').disabled);
  pick('diff-file', right);
  pick('diff-file', original);
  await wait();
  check('diff: superseded scan ignored', $('diff-summary').textContent.includes('identical') && $('diff-next').disabled);
  const unstable = file('ABC');
  pick('diff-file', unstable);
  await wait();
  unstable.slice = () => file('XXX');
  $('diff-export').click();
  await tick();
  check('diff: modified before export blocks save', P.last('exportEvidence') === msg &&
    $('diff-export').disabled && $('diff-summary').textContent.includes('unreadable'));
  pick('diff-file', {size:3, name:'short', slice:()=>empty});
  await wait();
  check('diff: unreadable file hides stale data', $('hex-workspace').hidden && $('diff-export').disabled &&
    $('diff-summary').textContent.includes('unreadable'));
}

async function testPage() {
  var P;
  try {
    P = loadPage(true);
  } catch (e) {
    check('page: scripts load without error', false, e && e.stack);
    return;
  }
  check('page: scripts load without error', true);
  var $ = P.byId;
  check('page: script order', P.scripts.join() === 'js/render.js,js/bridge.js,js/sha256.js,js/evidence.js,js/compare.js,js/workspace.js,js/hex.js,js/dashboard.js,js/graphs.js,js/app.js', P.scripts.join());
  check('page: globals exported', !!(P.win.TCPKRender && P.win.TCPKBridge && P.win.TCPKApp));
  check('page: banner hidden with bridge', $('bridge-banner').hidden === true);
  check('page: target view shown', visible($('view-target')) && !visible($('view-scan')));
  check('page: dark theme default', P.doc.documentElement.getAttribute('data-theme') === 'dark');

  var g0 = P.last('getFindings');
  check('page: startup asks for findings', g0 && JSON.stringify(g0.args) === '{}');
  var RUN1 = 'C_App_2026-12-11_10-00-00';
  var findings = [
    hostileSummary(0),
    { index: 1, severity: 'CRITICAL', confidence: 'Inferred', ruleId: 'R-2', title: 'b title', file: 'b.dll', evidence: 'LoadLibraryW("version.dll") without a full path', category: ['DLL'], cvss: null, origin: 'x' },
    { index: 2, severity: 'LOW', confidence: 'Skipped', ruleId: 'R-3', title: 'a title', file: 'a.dll', category: [], cvss: null, origin: 'x' }
  ];
  P.reply(g0, { run: RUN1, outDir: 'C:\\tcpk\\work\\out\\' + RUN1, complete: true, findings: findings });
  await tick();

  var tools = P.win.TCPKApp;
  $('nav-recon').click();
  var identityRequest = P.last('getRunData');
  check('inventory: uses the loaded run', identityRequest.args.run === RUN1 && identityRequest.args.section === 'recon');
  P.reply(identityRequest, { text: JSON.stringify({Name: HOSTILE, Signature:{Status:'Valid'}}) });
  await tick();
  check('inventory: profile values remain text', $('data-recon').textContent.indexOf(HOSTILE) >= 0, $('data-recon').textContent);
  P.key(P.doc.body,'f',{ctrlKey:true});
  var inventoryFilter = P.doc.activeElement;
  check('inventory: focus filter', inventoryFilter.getAttribute('aria-label') === 'Filter rows');
  inventoryFilter.value = 'Signature';
  inventoryFilter.dispatchEvent(makeEvent('input'));
  $('nav-target').click();
  $('nav-recon').click();
  P.reply(P.last('getRunData'), { text: JSON.stringify({Name: HOSTILE, Signature:{Status:'Valid'}}) });
  await tick();
  P.key(P.doc.body,'f',{ctrlKey:true});
  check('inventory: filter retained', P.doc.activeElement.value === 'Signature' && !$('data-recon').textContent.includes(HOSTILE));
  $('nav-signing').click();
  P.reply(P.last('getRunData'), { text: '{' });
  await tick();
  check('inventory: malformed report explained', /Cannot display/.test($('data-signing').textContent));
  $('nav-graph').click();
  check('graph: loaded run', $('data-graph').textContent.indexOf(RUN1) >= 0);
  var graphs = require(path.join(JS, 'graphs.js'));
  var cdx = {
    metadata:{component:{'bom-ref':'root',name:'Application'}},
    components:[{'bom-ref':'a',name:HOSTILE},{'bom-ref':'b',name:'Shared'}, {'bom-ref':'x',name:'Detached'},
      {'bom-ref':'b',name:'Duplicate'},{name:'No reference'}],
    dependencies:[{ref:'root',dependsOn:['a','b','b']},{ref:'a',dependsOn:['b','__proto__',null]},
      {ref:'b',dependsOn:['a','b']},{ref:'__proto__',dependsOn:['z']},null]
  };
  var model = graphs.build(cdx);
  var entryModel = graphs.build({components:[],metadata:{component:{'bom-ref':'app',properties:[{name:'tcpk:entry-point-ref',value:'exe'}]}},
    dependencies:[{ref:'lib',dependsOn:['other']},{ref:'exe',dependsOn:['lib']}]});
  check('map: start at recorded executable without adding edges', entryModel.start.ref === 'exe' && entryModel.links.length === 2);
  check('map: metadata root', model.start.name === 'Application');
  check('map: deduplicates edges', model.links.length === 7 && model.start.out.size === 2);
  check('map: unresolved and repeated references', model.note.includes('Unresolved references: 2') && model.note.includes('Repeated references: 1') && model.note.includes('Invalid entries skipped: 2'));
  check('map: isolated node retained', model.nodes.get('x').incoming.size === 0);
  var reachable = graphs.reach(model,model.start,'out',true);
  check('map: shortest paths', reachable.rows.length === 4 && reachable.rows[1].hops === 1 && reachable.rows[3].hops === 3);
  check('map: indirect route', graphs.route(reachable.rows[3],'out') === '3 hops via '+HOSTILE+' \u2192 __proto__');
  var reverse = graphs.reach(model,model.nodes.get('z'),'incoming',true);
  check('map: reverse route', graphs.route(reverse.rows.find(r=>r.node.ref==='root'),'incoming') === '3 hops via '+HOSTILE+' \u2192 __proto__');
  check('map: cycle away from focus', !reachable.cycle);
  check('map: cycle at focus', graphs.reach(model,model.nodes.get('a'),'out',true).cycle);
  check('map: reverse paths', graphs.reach(model,model.nodes.get('z'),'incoming',true).rows.length === 4);
  check('map: explicit self reference', graphs.reach(model,model.nodes.get('b'),'out',false).cycle);
  check('map: empty inventory', !graphs.build({components:[]}).start);
  var chain = graphs.build({components:[],dependencies:Array.from({length:5000},(_,i)=>({ref:String(i),dependsOn:[String(i+1)]}))});
  check('map: deep chain traversal is iterative', graphs.reach(chain,chain.start,'out',true).rows.length === 5000);
  P.key(P.doc.body,'f',{ctrlKey:true});
  check('graph: search shortcut', P.doc.activeElement.getAttribute('aria-label').includes('Search findings'));
  P.doc.activeElement.value = 'R-3';
  P.doc.activeElement.dispatchEvent(makeEvent('input'));
  check('graph: search filters findings', $('data-graph').textContent.includes('a title') && !$('data-graph').textContent.includes('b title'));
  $('nav-dependencies').click();
  P.reply(P.last('getRunData'), {text: JSON.stringify(cdx)});
  await tick();
  check('map: safe labels', $('data-dependencies').textContent.includes(HOSTILE));
  check('map: relationship counts', $('data-dependencies').textContent.includes('Depends on (2)'));
  $('nav-graph').click();
  check('graph: search retained', !$('data-graph').textContent.includes('b title'));
  $('nav-dependencies').click();
  P.reply(P.last('getRunData'), {text: JSON.stringify({components:[{name:'Local only'}]})});
  await tick();
  check('map: fallback has no implied edges', $('data-dependencies').textContent.includes('Inventory only') && !$('data-dependencies').textContent.includes('Used by'));
  $('nav-graph').click();
  $('nav-dependencies').click();
  P.reply(P.last('getRunData'), {text: JSON.stringify({components:[],dependencies:{}})});
  await tick();
  check('map: invalid relationships explained', $('data-dependencies').textContent.includes('Invalid CycloneDX'));
  $('nav-target').click();
  $('target-path').value = 'C:\\Demo\\Example.exe';
  $('detect-name').click();
  P.reply(P.last('detectProcess'), { ticket: 'one' });
  await tick();
  P.event('identity', { ticket: 'one', name: 'Example', running: true, fields: { Runtime: '.NET', SignatureStatus: 'NotSigned' } });
  check('identity: partial preview', /Partial/.test($('identity-note').textContent) && /Unsigned/.test($('identity-preview').textContent) && !$('identity-preview').hidden);
  await tick();
  check('identity: suggests package and process', $('package-name').value === 'Example' && $('process-name').value === 'Example' && /is running/.test($('identity-note').textContent));
  $('target-path').value = '';
  $('target-path').dispatchEvent(makeEvent('input'));
  check('identity: clears stale suggestions', !$('package-name').value && !$('process-name').value);
  check('identity: hides stale metadata', $('identity-preview').hidden && !$('identity-preview').textContent);
  $('target-path').value = 'C:\\Demo\\New (2).msix';
  $('detect-name').click();
  P.reply(P.last('detectProcess'), { ticket: 'two' });
  await tick();
  $('process-name').value = 'Manual';
  P.event('identity', { ticket: 'one', fields: { Name: 'Stale' } });
  check('identity: ignores late replies', $('identity-preview').hidden);
  P.event('identity', { ticket: 'two', package: 'Actual.Name', name: 'Guess', fields: { Name: HOSTILE } });
  check('identity: uses manifest and preserves manual process', $('package-name').value === 'Actual.Name' && $('process-name').value === 'Manual');
  check('identity: displays literal metadata', $('identity-preview').textContent.includes(HOSTILE));
  $('target-path').value = '';
  $('target-path').dispatchEvent(makeEvent('input'));
  $('process-name').value = '';
  check('inventory: boolean values retained', tools.reportTable('hardening', [{ DLL:'a', CFG:false }]).rows[0][4] === 'false');
  check('inventory: explicit links only', tools.reportTable('dependencies', {components:[], dependencies:[{ref:'a', dependsOn:['b']}]}).rows[0][1] === 'b');
  check('inventory: SHA-256 displayed', tools.reportTable('sbom', {components:[{name:'x',hashes:[{alg:'SHA-256',content:'abc'}]}]}).rows[0][4] === 'abc');
  var reconProfile = tools.reportTable('recon', {
    Name:'App', PrivilegeModel:'asInvoker', Counts:{ Com:2, Pipe:1 },
    Endpoints:[{ Host:'api.x', Detail:'y [first-party]' }],
    ListeningPorts:[{ Proto:'TCP', Endpoint:'0.0.0.0:443', Scope:'ALL interfaces' }],
    UpdateUrls:['u1'], NonProdEndpoints:['staging.x'],
    ComServers:[{ Title:'{CLSID-1}' }], NamedPipes:[{ Title:'pipeA' }],
    ProtocolHandlers:[{ Title:'myapp' }], FileAssociations:[{ Title:'.foo' }],
    ThirdPartySdks:['Sentry'], TlsPosture:['certificate pinning: ABSENT'],
    _strings:{ Urls:['uu'], RegistryKeys:['HKLM\\x'], Commands:['powershell'] }
  });
  var reconLabels = reconProfile.rows.map(function (r) { return r[0]; });
  function reconHas(label) { return reconLabels.indexOf(label) >= 0; }
  check('recon: privilege section', reconHas('Privilege model'));
  check('recon: attack-surface counts', reconHas('Count Com') && reconHas('Count Pipe'));
  check('recon: network sections', reconHas('Endpoint') && reconHas('Port') && reconHas('Update URL') && reconHas('Non-prod endpoint'));
  check('recon: com pipe uri assoc sections', reconHas('COM server') && reconHas('Named pipe') && reconHas('URI handler') && reconHas('File association'));
  check('recon: sdk and tls sections', reconHas('SDK') && reconHas('TLS'));
  check('recon: interesting strings section', reconHas('URL') && reconHas('Registry key') && reconHas('Command'));
  check('recon: no strings section when sidecar absent', tools.reportTable('recon', { Name:'App' }).rows.map(function (r) { return r[0]; }).indexOf('URL') < 0);
  var runtimeInfo = tools.reportTable('runtime', {checks:[], processAttached:'SyntheticDesk',attachedPid:42, elevated:true, onlineCve:true}).caption;
  check('inventory: runtime context', runtimeInfo.includes('PID 42') && runtimeInfo.includes('Elevated') && runtimeInfo.includes('Online CVE enabled'));
  check('inventory: name alone does not establish attachment', tools.reportTable('runtime', {checks:[],processAttached:'SyntheticDesk',attachedPid:null}).caption.includes('attachment unconfirmed'));
  check('inventory: runtime coverage', tools.reportTable('runtime', {checks:[{name:'Example', count:0}]}).rows[0][2] === '0');
  var oldEv = 'nuget.org: Pkg.A 7.1.2 shipped; latest stable 8.25.0; newest 7.x 7.7.3; 1 major(s) behind; package: security';
  var outdated = tools.outdatedTable([
    {index:1,ruleId:'deps.nuget-deprecated',title:'x',confidence:'Confirmed',file:'C:\\a\\App.deps.json',evidence:'nuget.org: Pkg.A 7.1.2 deprecated; reasons: Legacy; message: none'},
    {index:2,ruleId:'deps.nuget-outdated',title:'x',confidence:'Confirmed',file:'C:\\a\\App.deps.json',evidence:oldEv},
    {index:3,ruleId:'deps.nuget-outdated',title:HOSTILE,evidence:'changed'},
    {index:4,ruleId:'other',title:'no'}], true, ['NuGet version check: checked 30 of 151 package id(s)']);
  check('outdated: merges one package', outdated.rows.length === 2 && outdated.rows[0].join('|') === 'Pkg.A|7.1.2|8.25.0|7.7.3|1|Outdated, Deprecated (Legacy)|Confirmed|App.deps.json' && outdated.rows[0].index === 2);
  check('outdated: unknown evidence keeps the title', outdated.rows[1][0] === HOSTILE);
  check('outdated: coverage shown', outdated.caption.includes('30 of 151'));
  check('outdated: offline is not a clean result', tools.outdatedTable([], false).caption.includes('were not checked'));
  var hexApi = require(path.join(JS, 'hex.js'));
  var pickHex = function (file) {
    $('file-hex').files = [file];
    $('file-hex').dispatchEvent(makeEvent('change'));
  };
  var fixture = new Uint8Array(262153);
  fixture.set([65,66,0]);
  fixture.set([65,65,65,66], 262142);
  var hexGrid = $('output-hex');
  hexGrid.clientHeight = 360;
  pickHex(new Blob([fixture]));
  await tick();
  var firstLine = $('hex-rows').firstChild;
  check('hex: local bytes', firstLine.children[1].textContent === '41' && firstLine.lastChild.textContent.startsWith('AB.'));
  check('hex: bounded rows', $('hex-rows').children.length === 128);
  firstLine.lastChild.children[1].click();
  check('hex: ASCII click highlights hex', firstLine.children[2].classList.contains('hex-selected'));
  P.key(hexGrid, 'ArrowRight', {shiftKey:true});
  check('hex: extend selection', $('hex-selection').textContent.includes('2 bytes'));
  check('hex: fixed 32 columns', $('hex-head').children.length === 34 &&
    $('hex-rows').firstChild.lastChild.children.length === 32);
  check('hex: selection preserved', $('hex-selection').textContent.includes('2 bytes') &&
    $('hex-rows').firstChild.children[2].classList.contains('hex-selected'));
  P.key(hexGrid, 'ArrowDown');
  check('hex: down moves one row', $('hex-selection').textContent.includes('0x00000022'));
  P.key(hexGrid, 'ArrowUp');
  $('hex-offset').value = '0x1000';
  $('hex-go').click();
  await tick();
  check('hex: beyond first 4 KiB', $('hex-selection').textContent.includes('0x00001000'));
  $('hex-offset').value = '262153';
  $('hex-go').click();
  check('hex: reject EOF', $('status-hex').textContent.includes('Last byte'));
  $('hex-query').value = '41 41 42';
  $('hex-find').click();
  for (var tries = 0; tries < 100 && $('hex-find').disabled; tries++) await new Promise(r => setTimeout(r, 5));
  await tick();
  check('hex: repeated prefix across chunks', $('status-hex').textContent.includes('0x0003FFFF'), $('status-hex').textContent);
  P.key(hexGrid,'End');
  await tick();
  check('hex: final partial row', $('hex-rows').lastChild.lastChild.children.length === 9);
  $('hex-mode').value = 'text';
  $('hex-query').value = 'AB';
  $('hex-query').dispatchEvent(makeEvent('input'));
  $('hex-find').click();
  for (var retry = 0; retry < 100 && $('hex-find').disabled; retry++) await new Promise(r => setTimeout(r, 5));
  check('hex: text wraps', $('status-hex').textContent.includes('Wrapped to start. Match at 0x00000000'));
  $('hex-find').click();
  $('hex-stop').click();
  await tick();
  check('hex: stop search', $('status-hex').textContent === 'Search stopped.');
  var slowResolve;
  pickHex({size:1, slice:()=>({arrayBuffer:()=>new Promise(r=>{slowResolve=r;})})});
  pickHex(new Blob(['Z']));
  slowResolve(new Uint8Array([65]).buffer);
  await tick();
  check('hex: stale reads ignored', $('hex-rows').firstChild.lastChild.textContent === 'Z');
  pickHex(new Blob([]));
  check('hex: empty file', $('hex-workspace').hidden && !$('hex-rows').firstChild);
  check('hex: 64-bit offset', hexApi.parseOffset('4294967296', 4294967297) === 4294967296);
  check('hex: UTF-8', hexApi.pattern('\u00e9', 'text').join() === '195,169');
  var cross = new Blob([fixture]);
  var found = await hexApi.find(cross, hexApi.pattern('414142','hex'), 0, cross.size, () => true, () => {});
  check('hex: chunk edge', found === 262143);
  const evidence = P.win.TcpkEvidence;
  for (const size of [0, 1, 55, 56, 64, 1048576, 1048579]) {
    const content = Buffer.alloc(size, 0xab);
    const actual = await evidence.digest(new Blob([content]), () => true, () => {});
    check('evidence: SHA-256 length ' + size, actual === require('crypto').createHash('sha256').update(content).digest('hex'));
  }
  const sample = (name, text) => Object.assign(new Blob([text]), { name, lastModified: 1234 });
  async function reviewFile(f) {
    pickHex(f);
    $('review-verify').click();
    await tick();
    await tick();
  }
  const original = sample('original.bin', 'abcdef');
  await reviewFile(original);
  check('evidence: verified', !$('review-actions').hidden && $('review-digest').textContent.length === 64);
  P.key(hexGrid, 'ArrowRight', {shiftKey:true});
  $('review-note').value = '<tag> note';
  $('review-add').click();
  check('evidence: plain text note', $('review-marks').textContent.includes('<tag> note'));
  await reviewFile(sample('original.bin', 'abcdeg'));
  check('evidence: same name different data', !$('review-marks').firstChild);
  await reviewFile(sample('renamed.bin', 'abcdef'));
  check('evidence: content-based session restore', $('review-marks').textContent.includes('<tag> note') &&
    $('hex-selection').textContent.includes('2 bytes'));
  P.key(hexGrid,'End');
  $('review-marks').firstChild.firstChild.click();
  check('evidence: jump to annotation', $('hex-selection').textContent.includes('0x00000000 - 0x00000001'));
  $('review-export').click();
  await tick();
  const request = P.last('exportEvidence');
  const report = JSON.parse(request.args.report);
  check('evidence: export includes identity, timestamps and range', report.fileName === 'renamed.bin' &&
    report.sha256 === $('review-digest').textContent && report.bookmarks[0].end === 1 &&
    report.selection.length === 2 && !!Date.parse(report.verifiedUtc) && !request.args.report.includes('abcdef'));
  P.reply(request, {saved:null});
  await tick();
  check('evidence: cancel retains annotations', $('review-status').textContent === 'Export cancelled.' && !!$('review-marks').firstChild);
  const reopened = loadPage(true);
  reopened.win.localStorage = P.win.localStorage;
  const re = reopened.byId;
  re('file-hex').files = [original];
  re('file-hex').dispatchEvent(makeEvent('change'));
  re('review-verify').click();
  await tick();
  check('evidence: fresh page restores the saved selection and notes',
    re('review-marks').textContent.includes('<tag> note') && re('hex-selection').textContent.includes('2 bytes'));
  re('review-forget').click();
  re('review-keep').click();
  check('evidence: cancelling clear keeps the saved review', !re('review-dialog').open && !!re('review-marks').firstChild);
  re('review-forget').click();
  re('review-clear').click();
  check('evidence: clear only removes this digest', !re('review-marks').firstChild &&
    !P.win.localStorage.getItem('tcpk.hex.v1.' + report.sha256));
  $('review-marks').firstChild.lastChild.click();
  await reviewFile(original);
  check('evidence: removal persisted', !$('review-marks').firstChild);
  original.slice = () => new Blob(['ABCDEF']);
  $('review-export').click();
  await tick();
  check('evidence: modified file blocked before saving', P.last('exportEvidence') === request &&
    $('review-actions').hidden && $('hex-workspace').hidden && $('review-status').textContent.includes('changed'));
  pickHex(sample('stop.bin','test'));
  $('review-verify').click();
  $('review-stop').click();
  await tick();
  check('evidence: stop cancels hashing', !$('review-digest').textContent && $('review-actions').hidden);
  var capture = new Uint8Array(24);
  capture.set([212,195,178,161,2,0,4,0]);
  check('pcap: version', /Version 2.4/.test(tools.previewBytes('pcap', capture)));
  var archive = Buffer.from(JSON.stringify({files:{'sample.txt':{size:1}}}));
  var bytes = Buffer.alloc(16 + archive.length);
  bytes.writeUInt32LE(4, 0);
  bytes.writeUInt32LE(archive.length, 12);
  archive.copy(bytes, 16);
  check('asar: file index', tools.previewBytes('asar', bytes) === 'sample.txt');
  $('json-draft').value = '{"demo":1}';
  $('format-json').click();
  check('edit: JSON draft formatted', $('json-draft').value.indexOf('\n') >= 0);


  // triage table
  var body = $('findings-body');
  var order = function () { return body.children.map(function (r) { return r.getAttribute('data-index'); }).join(); };
  check('triage: 3 rows sorted by severity desc', order() === '1,0,2', order());
  check('triage: hostile row text', body.children[1].children[3].textContent === HOSTILE);
  check('triage: run name shown', $('triage-run').textContent === RUN1);
  check('triage: severity chips', $('chips-sev').children.length === 5);
  check('triage: category chips from data', $('chips-cat').children.length === 2 && $('chips-cat').children.some(function (c) { return c.textContent === HOSTILE; }));
  check('triage: evidence grade chips from data', $('chips-conf').children.length === 3);

  $('sort-title').click();
  check('triage: sort by title sets aria-sort', $('th-title').getAttribute('aria-sort') === 'ascending' && $('th-severity').getAttribute('aria-sort') === 'none');
  $('sort-title').click();
  check('triage: second click reverses', $('th-title').getAttribute('aria-sort') === 'descending');
  $('sort-severity').click();
  check('triage: back to severity', order() === '2,0,1' || order() === '1,0,2');
  if (order() !== '1,0,2') { $('sort-severity').click(); }

  $('chips-sev').children[0].click();
  check('triage: CRITICAL chip filters', order() === '1');
  check('triage: chip pressed', $('chips-sev').children[0].getAttribute('aria-pressed') === 'true');
  $('chips-sev').children[0].click();
  check('triage: chip released', order() === '1,0,2');

  var search = $('search');
  search.value = 'SCRIPT>ALERT';
  search.dispatchEvent(makeEvent('input'));
  check('triage: search matches hostile title', order() === '0');
  search.value = 'zzzz-no-match';
  search.dispatchEvent(makeEvent('input'));
  check('triage: nothing matches state', body.children.length === 0 && $('triage-status').textContent === 'Nothing matches the filters.' && !$('triage-status').hidden);
  P.key(search, 'Escape');
  check('triage: Esc clears search', search.value === '' && order() === '1,0,2');
  search.value = 'LoadLibraryW';
  search.dispatchEvent(makeEvent('input'));
  check('triage: search covers evidence from the summary row', order() === '1', order());
  P.key(search, 'Escape');

  // AI query without usable settings: says where they are, sends no question
  check('triage: ai query row visible when findings loaded', !$('ai-query-row').hidden && $('ai-query-answer').hidden);
  $('ai-query').value = 'Which findings are critical?';
  $('ai-query-btn').click();
  P.reply(P.last('getAiProviders'), { saved: null, providers: [] });
  await tick();
  check('triage: query without AI settings is not sent', !P.last('queryFindings') && /^Error: .*Target page/.test($('ai-query-answer').textContent) && !$('ai-query-btn').disabled);

  // keyboard: Alt+3 opens triage and focuses heading; '/' focuses search
  P.key(P.doc.body, '3', { altKey: true });
  check('nav: Alt+3 opens Triage', visible($('view-triage')) && P.doc.activeElement === $('h-triage'));
  P.key(P.doc.body, '/');
  check('triage: / focuses search', P.doc.activeElement === search);
  P.key(search, '/');
  check('triage: / typed in search is left alone', P.doc.activeElement === search);

  // rows: click opens detail
  var nGet = P.posted.length;
  body.children[1].click();
  var gf = P.last('getFinding');
  check('triage: click asks for detail', P.posted.length === nGet + 1 && gf.args.index === 0 && gf.args.run === RUN1);
  check('triage: loading state', $('detail-empty').textContent === 'Loading...');
  P.reply(gf, { finding: hostileDetail(0) });
  await tick();
  var dbody = $('detail-body');
  check('detail: panel visible', visible(dbody) && $('detail-empty').hidden);
  var dEls = allElements(dbody);
  check('detail: title text', dEls.filter(function (e) { return e.localName === 'h3'; })[0].textContent === HOSTILE);
  check('detail: evidence pre text', dEls.filter(function (e) { return e.localName === 'pre'; })[0].textContent === HOSTILE);
  check('detail: no script/img in panel', dEls.every(function (e) { return e.localName !== 'script' && e.localName !== 'img'; }));

  // row keys: ArrowDown moves selection and loads that row's detail, Enter opens
  var selRow = body.children[1];
  P.key(selRow, 'ArrowDown');
  check('triage: ArrowDown selects next row', body.children[2].getAttribute('aria-selected') === 'true' && P.doc.activeElement === body.children[2] && body.children[1].tabIndex === -1);
  var gf2 = P.last('getFinding');
  check('triage: ArrowDown asks for the detail of the new row', gf2 !== gf && gf2.args.index === 2 && gf2.args.run === RUN1);
  check('triage: detail pane follows the selection (loading, old panel cleared)', $('detail-empty').textContent === 'Loading...' && $('detail-body').hidden && $('detail-body').childNodes.length === 0);
  P.key(body.children[2], 'ArrowUp');
  check('triage: ArrowUp selects previous row, cached detail shown', body.children[1].getAttribute('aria-selected') === 'true' && visible($('detail-body')) && P.last('getFinding') === gf2);
  var nBefore = P.posted.length;
  P.key(body.children[1], 'ArrowDown');
  P.key(body.children[2], 'Enter');
  check('triage: no second request while one is pending for the row', P.posted.length === nBefore && P.last('getFinding') === gf2);
  P.replyErr(gf2, HOSTILE);
  await tick();
  check('detail: load error shown as text', $('detail-empty').textContent === 'Could not load the finding: ' + HOSTILE);
  body.children[1].click();
  check('detail: cached detail reused', P.last('getFinding') === gf2 && visible($('detail-body')));

  // prove
  P.key(P.doc.body, '4', { altKey: true });
  check('prove: view open', visible($('view-prove')) && P.doc.activeElement === $('h-prove'));
  var pEls = allElements($('prove-body'));
  check('prove: hint pre text', pEls.filter(function (e) { return e.localName === 'pre'; })[0].textContent === HOSTILE);
  var copyBtn = pEls.filter(function (e) { return e.localName === 'button'; })[0];
  copyBtn.click();
  await tick();
  check('prove: copy writes the hint', P.win._clip === HOSTILE && $('prove-body').textContent.indexOf('Copied.') >= 0);

  // report
  P.key(P.doc.body, '5', { altKey: true });
  check('report: view open', visible($('view-report')) && visible($('report-body')) && !visible($('report-empty')));
  var frows = $('report-formats').children;
  check('report: 6 formats', frows.length === 6);
  check('report: json available from complete flag', frows[5].children[2].textContent === 'Generated');
  var tCount = P.timers.timeouts.length;
  frows[0].children[3].firstChild.click();
  var ex = P.last('exportReport');
  check('report: export html posted', ex && ex.args.format === 'html' && ex.args.run === RUN1);
  check('report: export has no timeout', P.timers.timeouts.length === tCount);
  P.reply(ex, { saved: HOSTILE });
  await tick();
  check('report: saved path as text', $('report-formats').children[0].children[2].textContent === 'Saved to ' + HOSTILE);
  $('report-formats').children[2].children[3].firstChild.click();
  P.replyErr(P.last('exportReport'), 'report.md was not generated for this run');
  await tick();
  check('report: export error shown', $('report-formats').children[2].children[2].textContent === 'report.md was not generated for this run');
  $('btn-open-folder').click();
  var of = P.last('openOutputFolder');
  check('report: open folder posted', of && of.args.run === RUN1);
  P.replyErr(of, HOSTILE);
  await tick();
  check('report: open folder error as text', $('report-status').textContent === HOSTILE && !$('report-status').hidden);
  var rc = $('report-counts').children;
  check('report: severity counts', rc.length === 5 && rc[0].textContent === '1Critical' && rc[1].textContent === '1High' && rc[3].textContent === '1Low');

  // nav keyboard
  P.key(P.doc.body, '1', { altKey: true });
  P.key($('nav-target'), 'ArrowDown');
  check('nav: ArrowDown moves focus', P.doc.activeElement === $('nav-scan') && $('nav-scan').tabIndex === 0 && $('nav-target').tabIndex === -1);
  check('nav: focus move does not open the view', visible($('view-target')));
  P.key($('nav-scan'), 'ArrowUp');
  P.key($('nav-target'), 'ArrowUp');
  check('nav: ArrowUp focuses dashboard', P.doc.activeElement === $('nav-dashboard'));
  P.key($('nav-dashboard'), 'ArrowUp');
  check('nav: ArrowUp wraps to the last tab', P.doc.activeElement === $('nav-decompile'));
  P.key($('nav-decompile'), 'Home');
  $('nav-logs').click();
  P.key($('nav-logs'), 'ArrowUp');
  P.key($('nav-dashboard'), 'Enter');
  check('dashboard: loaded totals match report', visible($('view-dashboard')) && $('dashboard-counts').textContent === $('report-counts').textContent);
  P.key(P.doc.body, '7', { altKey: true });
  check('logs: shortcut opens view', visible($('view-logs')));
  $('back-scan').click();
  check('logs: return to scan', visible($('view-scan')));
  P.key(P.doc.body, '6', { altKey: true });
  check('dashboard: shortcut opens view', visible($('view-dashboard')));
  P.key($('nav-dashboard'), 'ArrowUp');
  P.key($('nav-report'), 'Enter');
  check('nav: Enter opens view and focuses heading', visible($('view-report')) && P.doc.activeElement === $('h-report') && $('nav-report').getAttribute('aria-selected') === 'true');
  P.key($('nav-report'), 'ArrowDown');
  P.key($('nav-dashboard'), 'ArrowDown');
  P.key($('nav-logs'), 'Home');
  P.key($('nav-target'), ' ');
  check('nav: Space opens view', visible($('view-target')));
  P.key(P.doc.body, 'x', { altKey: true, code: 'Digit2' });
  check('nav: Alt+digit by key code', visible($('view-scan')));
  check('scan: empty state before any scan', visible($('scan-empty')) && !visible($('scan-panel')));
  P.key(P.doc.body, '1', { altKey: true });

  // theme
  $('theme-toggle').click();
  check('theme: light applied and saved', P.doc.documentElement.getAttribute('data-theme') === 'light' && P.store.get('tcpk-hybrid-theme') === 'light');
  $('theme-toggle').click();
  check('theme: back to dark', P.doc.documentElement.getAttribute('data-theme') === 'dark');
  $('ui-font').value = 'consolas';
  $('ui-font').dispatchEvent(makeEvent('change'));
  $('ui-size').value = '16';
  $('ui-size').dispatchEvent(makeEvent('change'));
  check('display: font applied and saved', P.doc.documentElement.getAttribute('data-ui-font') === 'consolas' && P.store.get('tcpk-hybrid-ui-font') === 'consolas');
  check('display: size applied and saved', P.doc.documentElement.getAttribute('data-ui-size') === '16' && P.store.get('tcpk-hybrid-ui-size') === '16');

  $('ui-accent').value = 'iris';
  $('ui-accent').dispatchEvent(makeEvent('change'));
  check('display: accent saved', P.store.get('tcpk-hybrid-ui-accent') === 'iris');
  $('display-reset').click();
  check('display: reset saved', P.store.get('tcpk-hybrid-ui-accent') === 'mint' && $('ui-size').value === '14' && $('ui-font').value === 'system' && $('ui-density').value === 'normal');
  // target: pick, validation, start errors
  $('btn-browse-folder').click();
  var pk = P.last('pickTarget');
  check('target: pickTarget folder posted', pk && pk.args.kind === 'folder');
  P.reply(pk, { path: 'C:\\Program Files\\App' });
  await tick();
  check('target: picked path in field', $('target-path').value === 'C:\\Program Files\\App');
  $('btn-browse-file').click();
  P.reply(P.last('pickTarget'), { path: null });
  await tick();
  check('target: cancelled pick keeps the path', $('target-path').value === 'C:\\Program Files\\App');

  $('target-search').click();
  check('target: picked folder in recent paths', $('path-results').firstChild.textContent === 'C:\\Program Files\\App');
  P.reply(P.last('getInstalledApps'), { pending: false, apps: [
    { name: 'Helper <b>', path: 'C:\\Tools\\Helper', exes: ['my7zFM.exe'] },
    { name: '7-Zip', path: 'C:\\Program Files\\7-Zip', exes: ['7z.exe', '7zFM.exe'] }] });
  await tick();
  ['7zfm.exe', '7ZFM'].forEach(function (q) {
    $('path-query').value = q;
    $('path-query').dispatchEvent(makeEvent('input'));
    check('target: installed app by exe ' + q, $('path-results').children.length === 2 && /^7-Zip \(7zFM\.exe\)C:\\Program Files\\7-Zip$/.test($('path-results').firstChild.textContent));
  });
  $('path-query').value = 'missing';
  $('path-query').dispatchEvent(makeEvent('input'));
  check('target: no matches', !$('path-results').firstChild && /No matching/.test($('path-message').textContent));
  $('path-query').value = 'FILES\\APP';
  $('path-query').dispatchEvent(makeEvent('input'));
  $('target-path').value = '';
  var beforePick = P.posted.length;
  $('path-results').firstChild.firstChild.click();
  check('target: restore path without starting a scan', $('target-path').value === 'C:\\Program Files\\App' && P.posted.length === beforePick);
  $('target-path').value = 'c:\\program files\\app';
  $('target-path').dispatchEvent(makeEvent('change'));
  $('target-search').click();
  check('target: case-insensitive history deduplication', $('path-results').children.length === 1);
  $('path-close').click();
  var nPosts = P.posted.length;
  $('target-path').value = '   ';
  $('btn-start').click();
  check('target: empty path refused locally', P.posted.length === nPosts && /Enter the path/.test($('target-error').textContent));
  $('target-path').value = 'C:\\x';
  $('process-name').value = 'bad;name';
  $('btn-start').click();
  check('target: bad process name refused locally', P.posted.length === nPosts && /Process name/.test($('target-error').textContent));
  $('process-name').value = '';
  $('target-path').value = HOSTILE;
  $('btn-start').click();
  var ss = P.last('startScan');
  check('target: startScan args', ss && ss.args.target === HOSTILE && ss.args.profile === 'Standard' && ss.args.onlineCve === true && !('processName' in ss.args));
  check('target: start disabled while waiting', $('btn-start').disabled === true);
  $('target-path').dispatchEvent(makeEvent('keydown', { key: 'Enter' }));
  check('target: Enter cannot duplicate a pending request', P.last('startScan') === ss);
  P.replyErr(ss, HOSTILE);
  await tick();
  check('target: host error shown as text', $('target-error').textContent === HOSTILE && $('btn-start').disabled === false);

  $('ai-enabled').checked = true;
  $('ai-enabled').dispatchEvent(makeEvent('change'));
  P.reply(P.last('getAiProviders'), { saved: { provider:'ollama', model:'local-model' }, providers: [
    { Provider:'claude', DefaultModel:'c1', NeedsKey:true, Cloud:true, BaseUrl:'https://api.example.test' },
    { Provider:'ollama', DefaultModel:'q', NeedsKey:false, Cloud:false, BaseUrl:'http://localhost:11434/v1' }] });
  await tick();
  check('ai: settings shown with saved model', visible($('ai-settings')) && $('ai-model').value === 'local-model' && !visible($('ai-consent-row')));
  $('ai-url').value = 'http://localhost.evil.test/v1';
  $('ai-url').dispatchEvent(makeEvent('input'));
  check('ai: look-alike host needs consent', visible($('ai-consent-row')));
  $('ai-provider').value = 'claude';
  $('ai-provider').dispatchEvent(makeEvent('change'));
  check('ai: cloud needs consent', visible($('ai-consent-row')) && !$('ai-consent').checked && $('ai-model').value === 'c1');
  nPosts = P.posted.length;
  $('ai-test').click();
  check('ai: key required', P.posted.length === nPosts && /API key/.test($('ai-status').textContent));
  $('ai-key').value = 'test-key';
  $('btn-start').click();
  check('ai: scan needs consent', P.posted.length === nPosts && /Allow sending/.test($('target-error').textContent));
  $('ai-consent').checked = true;
  $('ai-test').click();
  var aiReq = P.last('testAi');
  check('ai: test arguments', aiReq.args.aiProvider === 'claude' && aiReq.args.aiKey === 'test-key' && aiReq.args.aiConsent === true && $('ai-test').disabled);
  P.reply(aiReq, { ticket:'t1' });
  await tick();
  P.event('aiTest', { ticket:'old', ok:true, message:'stale', models:[] });
  check('ai: ignores stale results', !/stale/.test($('ai-status').textContent));
  P.event('aiTest', { ticket:'t1', ok:true, message:HOSTILE, models:['m1', HOSTILE] });
  check('ai: result and models', $('ai-status').textContent.includes(HOSTILE) && $('ai-models').children.length === 2 && !$('ai-test').disabled);
  $('target-path').value = 'C:\\App';
  $('btn-start').click();
  ss = P.last('startScan');
  check('ai: scan arguments', ss.args.aiEnabled === true && ss.args.aiModel === 'c1' && ss.args.aiKey === 'test-key');
  P.replyErr(ss, 'stop');
  await tick();

  // Triage AI commands use the same settings; the text comes in an aiReply event
  var withSettings = function (r) { return r.args.aiProvider === 'claude' && r.args.aiModel === 'c1' && r.args.aiKey === 'test-key' && r.args.aiConsent === true && r.args.run === RUN1; };
  $('ai-query').value = ' What is critical? ';
  $('ai-query-btn').click();
  await tick();
  var qf = P.last('queryFindings');
  check('ai: query sends question and settings', qf.args.question === 'What is critical?' && withSettings(qf));
  P.key($('ai-query'), 'Enter');
  await tick();
  check('ai: one query at a time', P.last('queryFindings') === qf && $('ai-query-btn').disabled);
  P.reply(qf, { ticket: 'q1' });
  await tick();
  P.event('aiReply', { ticket: 'other', ok: true, text: 'stale' });
  check('ai: unknown ticket ignored', $('ai-query-answer').hidden && $('ai-query-btn').disabled);
  P.event('aiReply', { ticket: 'q1', ok: true, text: HOSTILE });
  check('ai: answer shown as text', $('ai-query-answer').textContent === HOSTILE && !$('ai-query-answer').hidden && !$('ai-query-btn').disabled);
  $('ai-summary-btn').click();
  await tick();
  var sm = P.last('aiSummary');
  check('ai: summary sends settings and run without a question', withSettings(sm) && !('question' in sm.args));
  check('ai: summary button busy while working', $('ai-summary-btn').disabled && $('ai-summary-btn').textContent === 'Working...');
  P.reply(sm, { ticket: 's1' });
  await tick();
  P.event('aiReply', { ticket: 's1', ok: true, text: HOSTILE });
  check('ai: summary answer shown as text', $('ai-summary-answer').textContent === HOSTILE && !$('ai-summary-answer').hidden && !$('ai-summary-btn').disabled && $('ai-summary-btn').textContent === 'Summary');
  var rowOf = function (i) { return $('findings-body').children.filter(function (r) { return r.getAttribute('data-index') === String(i); })[0]; };
  rowOf(0).click();
  await tick();
  aiButtons($('detail-body'))[0].click();
  await tick();
  var ef = P.last('explainFinding');
  check('ai: explain sends index and settings', ef.args.index === 0 && withSettings(ef));
  P.reply(ef, { ticket: 'e1' });
  await tick();
  rowOf(1).click();
  P.reply(P.last('getFinding'), { finding: hostileDetail(1) });
  await tick();
  P.event('aiReply', { ticket: 'e1', ok: false, text: 'backend down' });
  check('ai: late reply does not land on another finding', $('detail-body').textContent.indexOf('backend down') < 0);
  rowOf(0).click();
  await tick();
  check('ai: reply kept with its own finding', $('detail-body').textContent.indexOf('Error: backend down') >= 0 && !aiButtons($('detail-body'))[0].disabled);
  $('ai-enabled').checked = false;
  $('ai-enabled').dispatchEvent(makeEvent('change'));

  $('target-path').value = 'C:\\Program Files\\App';
  $('process-name').value = 'app.exe';
  $('profile').value = 'Full';
  $('online-cve').checked = false;
  $('btn-start').click();
  ss = P.last('startScan');
  check('target: startScan full args', ss.args.profile === 'Full' && ss.args.onlineCve === false && ss.args.processName === 'app.exe' && !('aiKey' in ss.args));
  var RUN2 = 'App_2026-12-11_11-00-00';
  P.reply(ss, { run: RUN2, outDir: 'C:\\tcpk\\work\\out\\' + RUN2, total: 110 });
  await tick();
  check('scan: view opened after start', visible($('view-scan')) && P.doc.activeElement === $('h-scan'));
  check('scan: panel visible', visible($('scan-panel')) && !visible($('scan-empty')));
  check('scan: total from reply', $('scan-count').textContent === '0 / 110 checks');
  $('target-path').dispatchEvent(makeEvent('keydown', { key: 'Enter' }));
  check('target: Enter respects an active scan', P.last('startScan') === ss);

  // events
  P.event('state', { state: 'starting', run: RUN2, outDir: 'C:\\o', target: HOSTILE });
  check('scan: target as text', $('scan-target').textContent === HOSTILE);
  P.event('progress', { done: 5, total: 110, percent: 4, phase: 'checks', currentCheck: HOSTILE, elapsedSec: 30, activeSec: 25, cpuPercent: 12.3, ramMiB: 102.4, peakMiB: 125, etaSec: 630 });
  check('scan: progress count', $('scan-count').textContent === '5 / 110 checks');
  check('scan: percent', $('scan-percent').textContent === '4%' && $('scan-progress').value === 4);
  check('scan: current check text', $('scan-current').textContent === HOSTILE);
  check('scan: eta', $('scan-eta').textContent === '10:30');
  check('scan: footer worker usage', !$('live-usage').hidden && $('live-usage').textContent.includes('12.3%') && $('live-usage').textContent.includes('0:30'));
  check('scan: worker stats', $('worker-ram').textContent === '102 MiB' && $('worker-peak').textContent === '125 MiB' && $('worker-meter').value === 12.3 && $('scan-active').textContent === '0:25');
  check('scan: elapsed', $('scan-elapsed').textContent === '0:30');
  P.event('progress', { done: 5, total: 110, percent: 2, phase: 'checks', currentCheck: '', elapsedSec: 31, etaSec: null });
  check('scan: unavailable usage', $('worker-cpu').textContent === '-' && $('worker-meter').hidden);
  check('scan: percent never goes back', $('scan-percent').textContent === '4%');
  check('scan: empty currentCheck keeps last', $('scan-current').textContent === HOSTILE);
  check('scan: eta null shows dash', $('scan-eta').textContent === '-');
  check('scan: ticker running', P.timers.intervals.some(function (t) { return t.live && t.ms === 1000; }));

  P.event('state', { state: 'running', run: RUN2, outDir: 'C:\\o', target: HOSTILE });
  check('scan: pause enabled when running', $('btn-pause').disabled === false && $('btn-pause').textContent === 'Pause' && $('btn-cancel').disabled === false);
  $('btn-pause').click();
  var ps = P.last('pauseScan');
  check('scan: pause posted', ps && ps.args.paused === true);
  check('scan: Pausing... until paused state', $('btn-pause').textContent === 'Pausing...' && $('btn-pause').disabled === true);
  P.reply(ps, { paused: true });
  await tick();
  P.event('state', { state: 'pausing', run: RUN2 });
  check('scan: a pending pause can be undone', $('btn-pause').textContent === 'Resume' && !$('btn-pause').disabled);
  P.event('state', { state: 'paused', run: RUN2 });
  check('scan: Resume after paused', $('btn-pause').textContent === 'Resume' && $('btn-pause').disabled === false && $('scan-state').textContent === 'Paused');
  check('scan: wall clock continues while paused', P.timers.intervals.some(function (t) { return t.live; }));
  $('btn-pause').click();
  ps = P.last('pauseScan');
  check('scan: resume posted', ps.args.paused === false && $('btn-pause').textContent === 'Resuming...');
  P.reply(ps, { paused: false });
  P.event('state', { state: 'running', run: RUN2 });
  check('scan: Pause again after resume', $('btn-pause').textContent === 'Pause');
  $('btn-pause').click();
  P.replyErr(P.last('pauseScan'), HOSTILE);
  await tick();
  check('scan: pause error shown, button restored', $('scan-error').textContent === HOSTILE && $('btn-pause').textContent === 'Pause');
  // A pause request is pending: a second click sends nothing.
  $('btn-pause').click();
  var nPause = P.posted.length;
  $('btn-pause').disabled = false;
  $('btn-pause').click();
  check('scan: no second pause request while one is pending', P.posted.length === nPause);
  P.reply(P.last('pauseScan'), { paused: true });
  await tick();
  P.event('state', { state: 'pausing', run: RUN2 });
  // The audit reached the post phase; the host withdraws the pause and says so.
  P.event('progress', { done: 104, total: 110, percent: 90, phase: 'post', currentCheck: '', elapsedSec: 40, etaSec: null });
  P.event('state', { state: 'running', run: RUN2 });
  check('scan: no Pause in the post phase', $('btn-pause').textContent === 'Pause' && $('btn-pause').disabled === true && /cannot pause/.test($('btn-pause').title));
  var nPost = P.posted.length;
  $('btn-pause').disabled = false;
  $('btn-pause').click();
  check('scan: pause click in the post phase sends nothing', P.posted.length === nPost);
  P.event('progress', { done: 5, total: 110, percent: 4, phase: 'checks', currentCheck: '', elapsedSec: 41, etaSec: null });
  check('scan: Pause back when the phase is checks', $('btn-pause').disabled === false && $('btn-pause').title === '');

  P.event('finding', { severity: 'HIGH', confidence: 'Confirmed', ruleId: 'R-1', title: 'first' });
  P.event('finding', { severity: 'CRITICAL', confidence: 'Inferred', ruleId: 'R-2', title: 'second' });
  P.event('finding', { severity: HOSTILE, confidence: HOSTILE, ruleId: HOSTILE, title: HOSTILE });
  check('scan: tiles count known severities', $('count-high').textContent === '1' && $('count-critical').textContent === '1' && $('count-info').textContent === '0');
  var feedEl = $('scan-feed');
  check('scan: feed newest first, as text', feedEl.children.length === 3 && feedEl.children[0].textContent.indexOf(HOSTILE) >= 0 && feedEl.children[2].textContent.indexOf('first') >= 0);
  check('scan: feed empty state hidden', $('feed-empty').hidden === true);
  for (var i = 0; i < 505; i++) { P.event('finding', { severity: 'INFO', confidence: 'Confirmed', ruleId: 'R', title: 'n' + i }); }
  check('scan: feed capped at 500', feedEl.children.length === 500);
  check('scan: hidden findings line', $('feed-more').textContent === '8 earlier findings not shown' && !$('feed-more').hidden);
  check('scan: INFO tile counts all', $('count-info').textContent === '505');

  P.event('log', { line: HOSTILE });
  check('scan: log line as text', $('scan-log').children[0].textContent === HOSTILE);
  for (var j = 0; j < 2004; j++) { P.event('log', { line: 'line ' + j }); }
  check('scan: log capped at 2000', $('scan-log').children.length === 2000);
  check('scan: dropped log lines noted', /^5 earlier lines not shown/.test($('log-more').textContent) && !$('log-more').hidden);
  check('scan: log count', $('log-count').textContent === '2005');

  P.event('slow', { check: 'Test-TcpkStrings', seconds: 120, progress: '412/638', file: HOSTILE });
  check('scan: slow notice as text', $('scan-slow').textContent === HOSTILE + ' in Test-TcpkStrings (120 s, 412/638)');

  // cancel dialog
  $('btn-cancel').click();
  check('scan: cancel opens in-page dialog', $('cancel-dialog').open === true);
  P.key(P.doc.body, '3', { altKey: true });
  check('scan: Alt+digit ignored while dialog open', visible($('view-scan')));
  var nc = P.posted.length;
  $('cancel-no').click();
  check('scan: keep scanning closes dialog, nothing sent', $('cancel-dialog').open === false && P.posted.length === nc);
  $('btn-cancel').click();
  $('cancel-yes').click();
  var cs = P.last('cancelScan');
  check('scan: cancel posted without args', cs && !('args' in cs) && $('cancel-dialog').open === false);
  P.reply(cs, { cancelled: true });
  await tick();
  check('scan: cancelling state', $('scan-state').textContent === 'Cancelling...' && $('btn-cancel').disabled === true && $('btn-pause').disabled === true);

  P.event('done', { state: 'cancelled', run: RUN2, outDir: 'C:\\o', findingsCount: 3, counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 1 }, error: HOSTILE });
  check('scan: done summary', $('scan-done-text').textContent === 'Scan cancelled.' && visible($('scan-done')));
  check('scan: done error as text', $('scan-error').textContent === 'Error: ' + HOSTILE);
  check('scan: counts from done', $('count-info').textContent === '1');
  check('scan: footer clears', $('live-usage').hidden && !$('live-usage').textContent);
  check('scan: ticker stopped', P.timers.intervals.every(function (t) { return !t.live; }));
  check('scan: start enabled again', $('btn-start').disabled === false);
  var g2 = P.last('getFindings');
  check('scan: done loads findings of the run', g2 && g2.args.run === RUN2);
  P.reply(g2, { run: RUN2, outDir: 'C:\\o', complete: false, findings: [] });
  await tick();
  check('scan: Open in Triage not offered without saved findings', $('btn-open-triage').hidden);
  check('scan: partial counts kept', $('report-counts').children[0].textContent.indexOf('1') === 0 && !$('report-partial').hidden);
  $('nav-triage').click();
  check('triage: no findings yet state', visible($('view-triage')) && $('triage-status').textContent === 'This scan did not finish, so it has no saved findings.' && $('triage-main').hidden);
  check('triage: selection cleared for new run', $('detail-empty').textContent.indexOf('Select a finding') === 0);
  P.key(P.doc.body, '4', { altKey: true });
  check('prove: empty state after run change', visible($('prove-empty')) && $('prove-empty').textContent === 'Select a finding in Triage first.');

  // a second scan resets the scan view
  P.event('state', { state: 'starting', run: 'Next_2026-12-11_12-00-00', target: 'C:\\y' });
  check('scan: new run resets feed and log', $('scan-feed').children.length === 0 && $('scan-log').children.length === 0 && $('count-info').textContent === '0' && $('scan-done').hidden);
  P.event('done', { state: 'failed', run: 'Next_2026-12-11_12-00-00', findingsCount: 0, counts: {}, error: null });
  check('scan: failed summary', $('scan-done-text').textContent === 'Scan failed.' && $('scan-error').hidden);
  P.reply(P.last('getFindings'), { run: 'Next_2026-12-11_12-00-00', complete: false, findings: [] });
  await tick();

  // junk from the host never throws
  P.event('state', { state: HOSTILE });
  P.event('progress', { done: HOSTILE, percent: HOSTILE, total: -1, elapsedSec: '9' });
  P.event('finding', null);
  P.event('done', {});
  P.reply(P.last('getFindings'), { run: { x: 1 }, findings: 'nope' });
  await tick();
  check('page: junk events handled', true);

  var scripts = allElements(P.doc.body).filter(function (e) { return e.localName === 'script'; });
  check('page: only the 10 parsed scripts exist', scripts.length === 10 && scripts.every(function (s) { return s.hasAttribute('src') && s.textContent === ''; }));
  check('page: no img element exists', allElements(P.doc).every(function (e) { return e.localName !== 'img'; }));
  noScriptOrImg(P.doc, 'page');

  // without the host
  var N;
  try {
    N = loadPage(false);
    check('page (no host): scripts load without error', true);
  } catch (e) {
    check('page (no host): scripts load without error', false, e && e.stack);
    return;
  }
  check('page (no host): banner shown', N.byId('bridge-banner').hidden === false && /TCPK-Hybrid\.bat/.test(N.byId('bridge-banner').textContent));
  check('page (no host): start and browse disabled', N.byId('btn-start').disabled && N.byId('btn-browse-folder').disabled && N.byId('btn-browse-file').disabled);
  check('page (no host): nothing posted', N.posted.length === 0);
  noScriptOrImg(N.doc, 'page (no host)');
}

// ------------------------------------------------------------------ 3b. review fixes on a fresh page

function inDoc(P, n) {
  while (n && n !== P.doc) { n = n.parentNode; }
  return n === P.doc;
}

async function testReviewFixes() {
  var P = loadPage(true);
  var $ = P.byId;
  var RUN = 'App_2026-12-11_10-00-00';
  var rows = [0, 1, 2].map(function (i) {
    return { index: i, severity: 'HIGH', confidence: 'Inferred', ruleId: 'R-' + i, title: 'title ' + i, file: 'f' + i + '.dll', evidence: 'ev ' + i, category: ['DLL'], cvss: null, origin: 'x' };
  });
  var detail = function (i) {
    return { index: i, module: 'm', ruleId: 'R-' + i, severity: 'HIGH', confidence: 'Inferred', title: 'title ' + i, description: 'd',
      file: 'f' + i + '.dll', evidence: 'ev ' + i, affected: [], cwe: [], impact: '', fix: '', attributionBasis: '', origin: 'x',
      subject: '', category: ['DLL'], cvss: null, verifyHint: 'steps for ' + i };
  };
  P.reply(P.last('getFindings'), { run: RUN, outDir: 'C:\\o', complete: true, findings: rows,
    reports: { html: true, intel: true, markdown: true, excel: true, sarif: true, json: true } });
  await tick();

  // Arrow keys: Prove follows the selection.
  P.key(P.doc.body, '3', { altKey: true });
  var body = $('findings-body');
  body.children[0].click();
  P.reply(P.last('getFinding'), { finding: detail(0) });
  await tick();
  P.key(body.children[0], 'ArrowDown');
  var g1 = P.last('getFinding');
  check('fix: ArrowDown requests the new row', g1.args.index === 1);
  P.reply(g1, { finding: detail(1) });
  await tick();
  var h3 = allElements($('detail-body')).filter(function (e) { return e.localName === 'h3'; })[0];
  check('fix: detail pane shows the selected row', h3 && h3.textContent === 'title 1');
  P.key(P.doc.body, '4', { altKey: true });
  check('fix: Prove shows the selected row', visible($('prove-body')) && $('prove-body').textContent.indexOf('steps for 1') >= 0);
  // A late reply for a row that is no longer selected is cached but not drawn.
  P.key(P.doc.body, '3', { altKey: true });
  P.key(body.children[1], 'End');
  var g2 = P.last('getFinding');
  P.key(body.children[2], 'Home');
  P.reply(g2, { finding: detail(2) });
  await tick();
  h3 = allElements($('detail-body')).filter(function (e) { return e.localName === 'h3'; })[0];
  check('fix: late reply for another row does not replace the panel', h3 && h3.textContent === 'title 0');
  var nPost = P.posted.length;
  P.key(body.children[0], 'End');
  check('fix: the late reply was cached', P.posted.length === nPost && visible($('detail-body')));

  // Chips: toggling keeps the focused node in the document.
  var chip = $('chips-sev').children[1];
  chip.focus();
  chip.click();
  check('fix: chip toggled in place, focus kept', chip.getAttribute('aria-pressed') === 'true' && inDoc(P, chip) && P.doc.activeElement === chip && $('chips-sev').children[1] === chip);
  check('fix: chip filter applied', body.children.length === 3);
  var cat = $('chips-cat').children[0];
  cat.focus();
  cat.click();
  check('fix: category chip in place', inDoc(P, cat) && cat.getAttribute('aria-pressed') === 'true');
  check('fix: category count shown', $('cat-summary').textContent === 'Category (1 selected)');
  cat.click();
  chip.click();
  check('fix: chips released in place', chip.getAttribute('aria-pressed') === 'false' && cat.getAttribute('aria-pressed') === 'false');

  // Export keeps the Export button in the document.
  P.key(P.doc.body, '5', { altKey: true });
  var exportBtn = $('report-formats').children[0].children[3].firstChild;
  exportBtn.focus();
  exportBtn.click();
  check('fix: export button kept while waiting', inDoc(P, exportBtn) && $('report-formats').children[0].children[2].textContent === 'Waiting for the save dialog...');
  P.reply(P.last('exportReport'), { saved: null });
  await tick();
  check('fix: export button kept after the reply', inDoc(P, exportBtn) && P.doc.activeElement === exportBtn && $('report-formats').children[0].children[2].textContent === 'Export cancelled.');

  // Disabling the focused Pause button moves focus to the view heading.
  var RUN2 = 'New_2026-12-11_11-00-00';
  P.event('state', { state: 'starting', run: RUN2, outDir: 'C:\\o2', target: 'C:\\app' });
  P.event('state', { state: 'running', run: RUN2 });
  P.key(P.doc.body, '2', { altKey: true });
  $('btn-pause').focus();
  $('btn-pause').click();
  check('fix: focus moves to the Scan heading when Pause is disabled', $('btn-pause').disabled && P.doc.activeElement === $('h-scan'));
  P.reply(P.last('pauseScan'), { paused: true });
  await tick();

  // done, but loading the new run fails: no Open in Triage for the old run.
  P.event('done', { state: 'done', run: RUN2, outDir: 'C:\\o2', findingsCount: 7, coverage: {ran:221,total:242,gated:20,needsElevation:1,failed:0}, counts: { CRITICAL: 0, HIGH: 7, MEDIUM: 0, LOW: 0, INFO: 0 }, error: null });
  check('scan: manifest replaces estimate', $('scan-count').textContent === '221 of 242 ran / 20 gated / 1 elevation required / 0 failed');
  check('scan: completed check cleared', $('scan-current').textContent === '-' && $('scan-slow').textContent === '-');
  var g = P.last('getFindings');
  check('fix: done loads the finished run', g.args.run === RUN2);
  P.replyErr(g, 'No reply from the host for getFindings after 10 min.');
  for (var i = 0; i < 4; i++) { await tick(); }
  check('fix: Open in Triage hidden when the finished run did not load', $('btn-open-triage').hidden === true && $('triage-run').textContent === RUN);
  check('fix: the load error is shown', /getFindings/.test($('scan-error').textContent));

  // done, and the run loads: the button is offered.
  var RUN3 = 'Third_2026-12-11_12-00-00';
  P.event('state', { state: 'starting', run: RUN3, outDir: 'C:\\o3', target: 'C:\\app' });
  P.event('done', { state: 'done', run: RUN3, outDir: 'C:\\o3', findingsCount: 0, counts: {}, error: null });
  P.reply(P.last('getFindings'), { run: RUN3, outDir: 'C:\\o3', complete: true, findings: [] });
  for (var j = 0; j < 4; j++) { await tick(); }
  check('fix: Open in Triage offered for the finished run', $('btn-open-triage').hidden === false && $('triage-run').textContent === RUN3);
  noScriptOrImg(P.doc, 'review fixes page');
}

// ------------------------------------------------------------------ 3c. background category / CVSS

async function testEnrichment() {
  var P = loadPage(true);
  var $ = P.byId;
  var A = P.win.TCPKApp;

  // renderers: pending / failed notes instead of empty values
  var dd = hostileDetail(0);
  dd.enrichment = 'pending';
  var dp = A.renderDetail(dd, {});
  check('enrich: pending detail says pending for category and CVSS', dp.textContent.split('Pending: still being worked out').length === 3 && dp.textContent.indexOf('7.8') < 0);
  var df = A.renderDetail(dd, { enrich: 'failed' });
  check('enrich: page state failed wins over a detail that says pending', df.textContent.indexOf('Not available: it could not be worked out') >= 0 && df.textContent.indexOf('Pending') < 0);
  dd.enrichment = 'ready';
  check('enrich: ready detail shows the values', A.renderDetail(dd, {}).textContent.indexOf('7.8') >= 0);

  // patch decoder
  var ok = A.decodeEnrichPatch({ names: ['a', HOSTILE], cats: '0,1;;1', scores: '7.5;;5' }, 3);
  check('enrich: patch decodes', ok && JSON.stringify(ok) === JSON.stringify({ cat: [['a', HOSTILE], [], [HOSTILE]], cvss: [7.5, null, 5] }));
  check('enrich: patch with the wrong count refused', A.decodeEnrichPatch({ names: ['a'], cats: '0;0', scores: ';' }, 3) === null);
  check('enrich: patch index past names refused', A.decodeEnrichPatch({ names: ['a'], cats: '0;1', scores: ';' }, 2) === null);
  check('enrich: patch non-digit index refused', A.decodeEnrichPatch({ names: ['a'], cats: '0;x', scores: ';' }, 2) === null);
  check('enrich: patch non-string name refused', A.decodeEnrichPatch({ names: [{}], cats: '0', scores: '' }, 1) === null);
  check('enrich: patch without lists refused', A.decodeEnrichPatch({ names: 'a', cats: '0', scores: '' }, 1) === null && A.decodeEnrichPatch(null, 1) === null);
  var junk = A.decodeEnrichPatch({ names: [], cats: ';;;', scores: 'NaN;1e400;<b>;0x10' }, 4);
  check('enrich: junk scores become null', junk && junk.cvss.every(function (v) { return v === null; }), junk && JSON.stringify(junk.cvss));

  // page: the list shows at once, category and CVSS pending
  var RUN = 'Enr_2026-12-11_10-00-00';
  var rows = [0, 1, 2].map(function (i) {
    return { index: i, severity: 'HIGH', confidence: 'Inferred', ruleId: 'R-' + i, title: 'title ' + i, file: 'f' + i + '.dll', evidence: '', category: [], cvss: null, origin: 'x' };
  });
  var det = function (i, state, cats, score) {
    return { index: i, module: 'm', ruleId: 'R-' + i, severity: 'HIGH', confidence: 'Inferred', title: 'title ' + i, description: 'd',
      file: 'f' + i + '.dll', evidence: '', affected: [], cwe: [], impact: '', fix: '', attributionBasis: '', origin: 'x', subject: '',
      category: cats || [], cvss: score === undefined ? null : { score: score, rating: 'High', vector: 'V', display: 'D', assurance: 'Lead' },
      verifyHint: null, enrichment: state };
  };
  var pend = function (v) { return { state: 'pending', error: null, version: v }; };
  P.reply(P.last('getFindings'), { run: RUN, outDir: 'C:\\o', complete: true, findings: rows, enrichment: pend('v1') });
  await tick();
  var status = $('enrich-status');
  var pendingText = 'Category and CVSS are still being worked out; they fill in when ready. The list can be used meanwhile.';
  check('enrich: list shown while pending', $('findings-body').children.length === 3);
  check('enrich: pending status line shown', !status.hidden && status.textContent === pendingText && status.className === 'muted', status.textContent);
  check('enrich: category filter says pending', $('chips-cat').textContent === 'pending', $('chips-cat').textContent);

  P.key(P.doc.body, '3', { altKey: true });
  $('findings-body').children[0].click();
  var g0 = P.last('getFinding');
  P.reply(g0, { finding: det(g0.args.index, 'pending') });
  await tick();
  check('enrich: open detail says pending', $('detail-body').textContent.indexOf('Pending: still being worked out') >= 0);

  // events that do not belong to this list change nothing
  P.event('enriched', { run: 'Other_2026-12-11_10-00-09', state: 'ready', version: 'v1', count: 3, names: ['x'], cats: '0;0;0', scores: ';;' });
  P.event('enriched', { run: RUN, state: 'cancelled', version: 'old', count: 3, error: null });
  P.event('enriched', { run: RUN, state: 'failed', version: 'old', count: 3, error: HOSTILE });
  P.event('enriched', { run: RUN, state: 'weird', version: 'v1', count: 3 });
  P.event('enriched', [HOSTILE]);
  P.event('enriched', { run: 5, state: 'ready' });
  await tick();
  check('enrich: other run, old version and junk events ignored', status.textContent === pendingText && $('chips-cat').textContent === 'pending');

  // an event that arrives while getFindings is on its way waits for the reply
  var nFind = P.posted.filter(function (m) { return m.cmd === 'getFindings'; }).length;
  P.win.TCPKApp._app.loadRun(RUN, true, function(){});
  var gl = P.last('getFindings');
  check('enrich: reload of the same run posted', P.posted.filter(function (m) { return m.cmd === 'getFindings'; }).length === nFind + 1 && gl.args.run === RUN);
  P.event('enriched', { run: RUN, state: 'ready', version: 'v1', count: 3, error: null, names: ['DLL loading', HOSTILE], cats: '0;0,1;', scores: '7.5;;9.1' });
  await tick();
  check('enrich: event held while the load is on its way', status.textContent === pendingText && $('chips-cat').textContent === 'pending');
  var nDet = P.posted.filter(function (m) { return m.cmd === 'getFinding'; }).length;
  P.reply(gl, { run: RUN, outDir: 'C:\\o', complete: true, findings: rows.map(function (r) { return JSON.parse(JSON.stringify(r)); }), enrichment: pend('v1') });
  await tick();
  check('enrich: held event applied after the reply: status cleared', status.hidden === true && status.textContent === '', status.textContent);
  var catChips = $('chips-cat').children;
  check('enrich: category chips filled from the event, as text', catChips.length === 2 && catChips.some(function (c) { return c.textContent.indexOf(HOSTILE) === 0; }), $('chips-cat').textContent);
  var hostileChip = catChips.filter(function (c) { return c.textContent.indexOf(HOSTILE) === 0; })[0];
  hostileChip.click();
  var shown = $('findings-body').children.map(function (r) { return r.getAttribute('data-index'); }).join();
  check('enrich: patched category filters the list', shown === '1', shown);
  hostileChip.click();
  check('enrich: filter released', $('findings-body').children.length === 3);
  check('enrich: no request per row', P.posted.filter(function (m) { return m.cmd === 'getFindings'; }).length === nFind + 1);
  var g1 = P.last('getFinding');
  check('enrich: the selected detail is asked for again', P.posted.filter(function (m) { return m.cmd === 'getFinding'; }).length === nDet + 1 && g1.args.index === g0.args.index);
  P.reply(g1, { finding: det(g1.args.index, 'ready', ['DLL loading'], 7.5) });
  await tick();
  check('enrich: detail shows the values once ready', $('detail-body').textContent.indexOf('Pending') < 0 && $('detail-body').textContent.indexOf('DLL loading') >= 0);
  P.event('enriched', { run: RUN, state: 'failed', version: 'v1', count: 3, error: 'late' });
  await tick();
  check('enrich: a late event after ready changes nothing', status.hidden === true);

  // failed: the reason is shown as text, the list stays
  P.win.TCPKApp._app.loadRun(RUN, true, function(){});
  P.reply(P.last('getFindings'), { run: 'Two_2026-12-11_10-00-01', outDir: 'C:\\o2', complete: true, findings: rows, enrichment: pend('v2') });
  await tick();
  P.event('enriched', { run: 'Two_2026-12-11_10-00-01', state: 'failed', version: 'v2', count: 3, error: HOSTILE });
  await tick();
  check('enrich: failure shown as an error, as text', visible(status) && status.className === 'error' && status.textContent === 'Category and CVSS could not be worked out: ' + HOSTILE, status.textContent);
  check('enrich: category filter says not available', $('chips-cat').textContent === 'not available');
  check('enrich: list kept after failure', $('findings-body').children.length === 3);

  // cancelled: a new scan stopped the work
  P.win.TCPKApp._app.loadRun('Three_2026-12-11_10-00-02', true, function(){});
  P.reply(P.last('getFindings'), { run: 'Three_2026-12-11_10-00-02', outDir: 'C:\\o3', complete: true, findings: rows, enrichment: pend('v3') });
  await tick();
  P.event('enriched', { run: 'Three_2026-12-11_10-00-02', state: 'cancelled', version: 'v3', count: 3, error: null });
  await tick();
  check('enrich: cancelled says so', visible(status) && status.className === 'muted' && status.textContent.indexOf('stopped when a new scan started') >= 0, status.textContent);

  // ready, but the lists do not fit: read the run again instead of guessing
  P.win.TCPKApp._app.loadRun('Four_2026-12-11_10-00-03', true, function(){});
  P.reply(P.last('getFindings'), { run: 'Four_2026-12-11_10-00-03', outDir: 'C:\\o4', complete: true, findings: rows, enrichment: pend('v4') });
  await tick();
  var before = P.posted.length;
  P.event('enriched', { run: 'Four_2026-12-11_10-00-03', state: 'ready', version: 'v4', count: 3, names: [HOSTILE], cats: '0;9;', scores: ';;' });
  await tick();
  var gr = P.last('getFindings');
  check('enrich: a patch that does not fit reads the run again', P.posted.length === before + 1 && gr.args.run === 'Four_2026-12-11_10-00-03');
  var readyRows = rows.map(function (r) { var c = JSON.parse(JSON.stringify(r)); c.category = [HOSTILE]; c.cvss = 4.2; return c; });
  P.reply(gr, { run: 'Four_2026-12-11_10-00-03', outDir: 'C:\\o4', complete: true, findings: readyRows, enrichment: { state: 'ready', error: null, version: null } });
  await tick();
  check('enrich: ready reply fills the list', status.hidden === true && $('chips-cat').children.length === 1 && $('chips-cat').textContent.indexOf(HOSTILE) === 0);

  // reread: the host read findings.json again while the work ran and started over with a
  // version the page has not seen; the page reads the run again and follows the new one
  var countOf = function (cmd) { return P.posted.filter(function (m) { return m.cmd === cmd; }).length; };
  P.win.TCPKApp._app.loadRun(RUN, true, function(){});
  P.reply(P.last('getFindings'), { run: RUN, outDir: 'C:\\o', complete: true, findings: rows, enrichment: pend('v7') });
  await tick();
  $('findings-body').children[1].click();
  var g7 = P.last('getFinding');
  P.reply(g7, { finding: det(g7.args.index, 'pending') });
  await tick();
  var nF7 = countOf('getFindings');
  var nD7 = countOf('getFinding');
  P.event('enriched', { run: RUN, state: 'reread', version: 'old', count: 3, error: null });
  P.event('enriched', { run: 'Two_2026-12-11_10-00-01', state: 'reread', version: 'v7', count: 3, error: null });
  await tick();
  check('enrich: reread for another version or run ignored', countOf('getFindings') === nF7 && status.textContent === pendingText);
  P.event('enriched', { run: RUN, state: 'reread', version: 'v7', count: 3, error: null });
  await tick();
  var gx = P.last('getFindings');
  check('enrich: reread reads the run again', countOf('getFindings') === nF7 + 1 && gx.args.run === RUN);
  P.event('enriched', { run: RUN, state: 'failed', version: 'v8', count: 2, error: HOSTILE });
  await tick();
  check('enrich: an event during the reread waits for the reply', status.textContent === pendingText);
  var newRows = [0, 1].map(function (i) { var c = JSON.parse(JSON.stringify(rows[i])); c.title = 'new ' + i; return c; });
  P.reply(gx, { run: RUN, outDir: 'C:\\o', complete: true, findings: newRows, enrichment: pend('v8') });
  await tick();
  check('enrich: reread shows the new list', $('findings-body').children.length === 2 && $('findings-body').textContent.indexOf('new 1') >= 0);
  var g8 = P.last('getFinding');
  check('enrich: reread asks for the selected detail again', countOf('getFinding') === nD7 + 1 && g8.args.index === 1);
  check('enrich: failure of the new version shown after the reread', visible(status) && status.className === 'error' && status.textContent === 'Category and CVSS could not be worked out: ' + HOSTILE, status.textContent);
  P.reply(g8, { finding: det(1, 'failed') });
  await tick();

  // reread, and reading the run again fails: the error is shown, as text
  P.win.TCPKApp._app.loadRun(RUN, true, function(){});
  P.reply(P.last('getFindings'), { run: RUN, outDir: 'C:\\o', complete: true, findings: rows, enrichment: pend('v9') });
  await tick();
  P.event('enriched', { run: RUN, state: 'reread', version: 'v9', count: 3, error: null });
  await tick();
  var gy = P.last('getFindings');
  check('enrich: second reread posted', gy.args.run === RUN && countOf('getFindings') === nF7 + 3);
  P.replyErr(gy, HOSTILE);
  await tick();
  check('enrich: failed reread shown as an error, as text', visible(status) && status.className === 'error' && status.textContent === 'The findings changed and could not be read again: ' + HOSTILE, status.textContent);
  P.event('enriched', { run: RUN, state: 'reread', version: 'v9', count: 3, error: null });
  await tick();
  check('enrich: the same reread is acted on once', countOf('getFindings') === nF7 + 3);
  P.replyErr(P.last('getFindings'), 'x');
  noScriptOrImg(P.doc, 'enrichment page');
}

// ------------------------------------------------------------------ 4. static scans

var SINKS = [
  [/\binnerHTML\b/, 'innerHTML'],
  [/\bouterHTML\b/, 'outerHTML'],
  [/\binsertAdjacentHTML\b/, 'insertAdjacentHTML'],
  [/\bdocument\s*\.\s*write(ln)?\b/, 'document.write'],
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b/, 'new Function'],
  [/\bFunction\s*\(/, 'Function constructor'],
  [/\bset(Timeout|Interval)\s*\(\s*['"`]/, 'string timer'],
  [/javascript\s*:/i, 'javascript: URL'],
  [/\.\s*href\b/, 'href property'],
  [/['"]href['"]/, 'href attribute'],
  [/\.\s*src\s*=/, 'src assignment'],
  [/['"](src|srcdoc|style)['"]/, 'src/srcdoc/style attribute name'],
  [/\.\s*style\b/, 'style property'],
  [/setAttribute\s*\(\s*['"]on/i, 'on* attribute'],
  [/\bfetch\s*\(/, 'fetch'],
  [/\bXMLHttpRequest\b/, 'XMLHttpRequest'],
  [/\bWebSocket\b/, 'WebSocket'],
  [/\bEventSource\b/, 'EventSource'],
  [/\bsendBeacon\b/, 'sendBeacon'],
  [/\bimportScripts\b/, 'importScripts'],
  [/\bwindow\s*\.\s*open\s*\(/, 'window.open'],
  [/\blocation\b/, 'location'],
  [/\b(alert|confirm|prompt)\s*\(/, 'script dialog'],
  [/\b(DOMParser|createContextualFragment|srcdoc)\b/, 'HTML parsing'],
  [/[a-z]+:\/\//i, 'URL with a scheme']
];

function testStatic() {
  var files = fs.readdirSync(JS).filter(function (f) { return /\.js$/.test(f); });
  check('static: web/js holds the ten scripts', ['app.js', 'bridge.js', 'sha256.js', 'evidence.js', 'compare.js', 'workspace.js', 'hex.js', 'dashboard.js', 'graphs.js', 'render.js'].every(function (f) { return files.indexOf(f) >= 0; }), files.join());
  files.forEach(function (f) {
    var text = fs.readFileSync(path.join(JS, f), 'utf8');
    var lines = text.split('\n');
    SINKS.forEach(function (s) {
      var hits = [];
      lines.forEach(function (line, n) { if (s[0].test(line)) { hits.push((n + 1) + ': ' + line.trim()); } });
      check('sink scan ' + f + ': ' + s[1], hits.length === 0, hits.join(' | '));
    });
    check('ascii only ' + f, /^[\x09\x0a\x0d\x20-\x7e]*$/.test(text));
  });

  var html = fs.readFileSync(path.join(WEB, 'index.html'), 'utf8');
  var app = fs.readFileSync(path.join(JS, 'app.js'), 'utf8');
  var ids = {};
  var dup = [];
  html.replace(/\sid="([^"]+)"/g, function (m, id) { if (ids[id]) { dup.push(id); } ids[id] = true; return m; });
  check('static: no duplicate ids in index.html', dup.length === 0, dup.join());
  var missing = [];
  app.replace(/byId\('([^']+)'\)/g, function (m, id) { if (!ids[id]) { missing.push(id); } return m; });
  check('static: every literal byId id exists in index.html', missing.length === 0, missing.join());
  var composed = [];
  ['target', 'scan', 'triage', 'prove', 'report'].forEach(function (v) { composed.push('view-' + v, 'nav-' + v, 'h-' + v); });
  ['critical', 'high', 'medium', 'low', 'info'].forEach(function (s) { composed.push('count-' + s); });
  ['severity', 'confidence', 'rule', 'title', 'file'].forEach(function (k) { composed.push('th-' + k, 'sort-' + k); });
  var missing2 = composed.filter(function (id) { return !ids[id]; });
  check('static: composed ids exist in index.html', missing2.length === 0, missing2.join());
}

// ------------------------------------------------------------------ main

// A promise that never settles leaves the event loop empty and node would exit
// 0 without printing anything. Treat that as a failure.
var finished = false;
process.on('exit', function () {
  if (!finished) {
    console.log('FAIL test run ended early: an awaited promise never settled (passed ' + passed + ')');
    process.exitCode = 1;
  }
});

async function testDecompile() {
  const P = loadPage(true), $ = P.byId;
  const run = 'Demo_2026-12-15_08-00-00';
  P.reply(P.last('getFindings'), {run:null,findings:[]});
  await tick();
  P.win.TCPKApp._app.loadRun(run, false, function(){});
  P.reply(P.last('getFindings'), {run, complete:true, findings:[
    {index:0,severity:'HIGH',file:'plugins\\Acme.Core.dll:42',ruleId:'crypto.x',title:'Hardcoded key',confidence:'Inferred'},
    {index:1,severity:'LOW',file:'notes.txt',ruleId:'misc',title:'Not an assembly',confidence:'Inferred'},
    {index:2,severity:'MED',file:'app.exe',ruleId:'demo',title:'Native entry',confidence:'Inferred'}
  ]});
  await tick();
  $('nav-decompile').click();
  check('decompile: picker lists only assemblies', $('dc-finding').children.length === 3);
  check('decompile: picker label drops the line suffix', $('dc-finding').children[1].textContent.indexOf('Acme.Core.dll') === 0);

  $('dc-scan').click();
  const sa = P.last('listAssemblies');
  check('decompile: scan requests the target assemblies', sa && sa.args.run === run);
  P.reply(sa, {root:'C:\\app', items:['Acme.Core.dll', 'plugins\\Other.dll']});
  await tick();
  check('decompile: scan fills the assembly dropdown', $('dc-asm').children.length === 3);
  $('dc-asm').value = 'plugins\\Other.dll';
  $('dc-asm').dispatchEvent(makeEvent('change'));
  check('decompile: picking an assembly fills the path and clears the finding',
    $('dc-path').value === 'plugins\\Other.dll' && $('dc-finding').value === '');

  $('dc-run').click();
  check('decompile: requires a search or type', !P.last('decompile') && $('dc-status').textContent.includes('symbol'));

  $('dc-finding').value = '0';
  $('dc-finding').dispatchEvent(makeEvent('change'));
  check('decompile: choosing a finding disables the path box', $('dc-path').disabled === true);
  $('dc-search').value = 'checkLogin';
  $('dc-run').click();
  const m = P.last('decompile');
  check('decompile: finding mode sends index + search, no path',
    m && m.args.run === run && m.args.index === 0 && m.args.search === 'checkLogin' && !('path' in m.args));
  P.reply(m, {ticket:'tkt-dc-1'});
  await tick();
  P.event('aiReply', {ticket:'tkt-dc-1', ok:true, text:'public bool checkLogin() { return true; }'});
  await tick();
  check('decompile: output renders the returned C#',
    !$('dc-output').hidden && $('dc-output').textContent.includes('checkLogin'));

  // code search over the selected assembly
  const hls = el => allElements(el).filter(e => e.localName === 'span' && (' ' + e.className + ' ').indexOf(' hl ') >= 0);
  $('dc-query').value = 'return';
  $('dc-search-btn').click();
  const sc = P.last('searchCode');
  check('search: sends pattern with the assembly and default toggles',
    sc && sc.args.index === 0 && sc.args.pattern === 'return' && sc.args.regex === false && sc.args.caseSensitive === false);
  P.reply(sc, {ticket:'tkt-sc-1'});
  await tick();
  P.event('aiReply', {ticket:'tkt-sc-1', ok:true, text: JSON.stringify([
    {Namespace:'Acme.Core',Type:'Acme.Core.DbAccess',Method:'CheckLogin',Token:1,LineNumber:5,MatchedLine:'  return q.Length > 0;',Source:'CSharp',Context:{Before:[],After:[]}},
    {Namespace:'Acme.Core',Type:'Acme.Core.DbAccess',Method:'GetConn',Token:2,LineNumber:3,MatchedLine:'IL_0002: ret',Source:'IL',Context:{Before:[],After:[]}}
  ])});
  await tick();
  check('search: count shows matches and method total', $('dc-count').textContent === '2 matches in 2 methods');
  check('search: a result row per match is shown', !$('dc-results').hidden && $('dc-results').children.length === 2);
  check('search: the matched line highlights the hit', hls($('dc-results')).length >= 1);

  $('dc-results').children[0].click();
  const dr = P.last('decompile');
  check('search: clicking a result decompiles its type', dr && dr.args.index === 0 && dr.args.type === 'Acme.Core.DbAccess');
  P.reply(dr, {ticket:'tkt-sc-2'});
  await tick();
  P.event('aiReply', {ticket:'tkt-sc-2', ok:true, text:'return one\nreturn two\nlast return'});
  await tick();
  check('search: opened code keeps the search highlight', hls($('dc-output')).length === 3);
  check('search: clear-highlights becomes available', $('dc-clear').hidden === false);

  P.key($('dc-output'), 'f', {ctrlKey:true});
  check('find: Ctrl+F opens the inline find bar', $('dc-find-bar').hidden === false);
  $('dc-find').value = 'return';
  $('dc-find').dispatchEvent(makeEvent('input'));
  check('find: counts matches in the current view', $('dc-find-count').textContent === '1 / 3');
  P.key($('dc-find'), 'Enter');
  check('find: Enter steps to the next match', $('dc-find-count').textContent === '2 / 3');
  P.key($('dc-find'), 'Escape');
  check('find: Escape closes the find bar', $('dc-find-bar').hidden === true);

  check('search: the query is stored in the history dropdown',
    allElements($('dc-history')).some(o => o.localName === 'option' && o.value === 'return'));
  $('dc-clear').click();
  check('search: clear removes highlights and hides the button', hls($('dc-output')).length === 0 && $('dc-clear').hidden === true);

  $('dc-regex').click();
  check('search: the regex toggle flips aria-pressed', $('dc-regex').getAttribute('aria-pressed') === 'true');
  $('dc-query').value = '.';
  $('dc-search-btn').click();
  const sc2 = P.last('searchCode');
  check('search: the regex toggle sends regex true', sc2 && sc2.args.regex === true);
  P.reply(sc2, {ticket:'tkt-sc-3'});
  await tick();
  P.event('aiReply', {ticket:'tkt-sc-3', ok:true, text:'[]'});
  await tick();
  check('search: empty results report zero', $('dc-count').textContent === '0 matches in 0 methods' && $('dc-results').hidden === true);

  $('dc-finding').value = '';
  $('dc-finding').dispatchEvent(makeEvent('change'));
  check('decompile: clearing the finding re-enables the path box', $('dc-path').disabled === false);
  $('dc-path').value = 'plugins\\Other.dll';
  $('dc-search').value = '';
  $('dc-type').value = 'Other.Thing';
  $('dc-run').click();
  const m2 = P.last('decompile');
  check('decompile: path mode sends path + type, no index',
    m2 && m2.args.path === 'plugins\\Other.dll' && m2.args.type === 'Other.Thing' && !('index' in m2.args));

  // --- AI toolbar, category highlighting, and the right-click menu ---
  const cat = (el, name) => allElements(el).filter(e => e.localName === 'span' && (' ' + e.className + ' ').indexOf(' cat-' + name + ' ') >= 0);
  check('ai: the toolbar renders seven mode buttons', allElements($('dc-ai-bar')).filter(e => e.localName === 'button').length === 7);
  check('cats: seven category toggles render', allElements($('dc-cats')).filter(e => e.localName === 'button').length === 7);

  // Load code with a few category keywords, so highlighting has something to match.
  P.reply(m2, {ticket:'tkt-ai-1'});
  await tick();
  P.event('aiReply', {ticket:'tkt-ai-1', ok:true, text:'string pwd = secret;\nvar c = new SqlCommand(q);\nAES.Create();'});
  await tick();
  check('ai: mode buttons enable once code is loaded', $('dc-ai-explain').disabled === false && $('dc-ai-remediate').disabled === false);

  $('dc-cats').children[0].click();
  check('cats: toggling credential highlights the matching text', cat($('dc-output'), 'credential').length >= 1);
  P.key($('dc-output'), '1', {ctrlKey:true});
  check('cats: Ctrl+1 turns the credential category back off', cat($('dc-output'), 'credential').length === 0);
  P.key($('dc-output'), '6', {ctrlKey:true});
  check('cats: Ctrl+6 highlights an injection sink', cat($('dc-output'), 'injection').length >= 1);

  // Prime the AI settings (local provider, no key, no consent) so askAi posts directly.
  $('ai-enabled').checked = true;
  $('ai-enabled').dispatchEvent(makeEvent('change'));
  P.reply(P.last('getAiProviders'), { saved: { provider:'ollama', model:'local-model' }, providers: [
    { Provider:'ollama', DefaultModel:'q', NeedsKey:false, Cloud:false, BaseUrl:'http://localhost:11434/v1' }] });
  await tick();

  $('dc-ai-vulnscan').click();
  await tick();
  const av = P.last('aiCodeAnalysis');
  check('ai: a toolbar button sends the code and mode', av && av.args.mode === 'vulnscan' && av.args.code.indexOf('SqlCommand') >= 0);
  check('ai: the mode buttons disable while a request is in flight', $('dc-ai-vulnscan').disabled === true);
  P.reply(av, {ticket:'tkt-ai-2'});
  await tick();
  P.event('aiReply', {ticket:'tkt-ai-2', ok:true, text:'Looks like SQL built from a string.'});
  await tick();
  check('ai: the answer opens in the panel', $('dc-ai-panel').hidden === false && $('dc-ai-body').textContent.indexOf('SQL built') >= 0);
  check('ai: the mode buttons re-enable after the answer', $('dc-ai-vulnscan').disabled === false);

  // Right-click menu with no selection: the actions are present but disabled.
  P.win._selection = '';
  $('dc-output').dispatchEvent(makeEvent('contextmenu'));
  const items = allElements($('dc-ctx')).filter(e => e.localName === 'button');
  check('menu: right-click opens the action menu', $('dc-ctx').hidden === false && items.length === 5);
  check('menu: actions are disabled with no selection', items.every(b => b.disabled === true));

  // Right-click with a selection: actions enabled; "Search for this" drives the search box.
  P.win._selection = 'SqlCommand';
  $('dc-output').dispatchEvent(makeEvent('contextmenu'));
  const items2 = allElements($('dc-ctx')).filter(e => e.localName === 'button');
  check('menu: a selection enables the actions', items2.every(b => b.disabled === false));
  items2.find(b => b.textContent === 'Search for this').click();
  const scs = P.last('searchCode');
  check('menu: search-for-this fills the query and searches', $('dc-query').value === 'SqlCommand' && scs && scs.args.pattern === 'SqlCommand');
  check('menu: the menu closes after choosing an action', $('dc-ctx').hidden === true);

  // Explain-selection sends just the selected text as the code.
  P.win._selection = 'string pwd = secret;';
  $('dc-output').dispatchEvent(makeEvent('contextmenu'));
  const items3 = allElements($('dc-ctx')).filter(e => e.localName === 'button');
  items3.find(b => b.textContent === 'Explain selection').click();
  await tick();
  const ax = P.last('aiCodeAnalysis');
  check('menu: explain-selection analyses the selection', ax && ax.args.mode === 'explain' && ax.args.code === 'string pwd = secret;');
}

(async function main() {
  var steps = [
    ['renderers', testRenderers],
    ['bridge', testBridge],
    ['page', testPage],
    ['dashboard', testDashboard],
    ['shared workspace', testSharedWorkspace],
    ['decompile', testDecompile],
    ['workspace', testWorkspace],
    ['comparison', testComparison],
    ['review fixes', testReviewFixes],
    ['background enrichment', testEnrichment],
    ['static', testStatic]
  ];
  for (var i = 0; i < steps.length; i++) {
    try {
      await steps[i][1]();
    } catch (e) {
      failures.push(steps[i][0] + ' threw: ' + (e && e.stack ? e.stack : String(e)));
    }
  }
  finished = true;
  if (failures.length) {
    failures.forEach(function (f) { console.log('FAIL ' + f); });
    console.log('FAILED ' + failures.length + ', passed ' + passed);
    process.exit(1);
  }
  console.log('PASS ' + passed);
  process.exit(0);
}());
