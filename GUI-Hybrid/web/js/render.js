/*
 * TCPK Hybrid GUI - DOM building helper.
 *
 * Everything the host sends (finding text, paths, log lines, run names) is
 * hostile. This file is the only place that creates elements. Data only ever
 * becomes text nodes or plain property values; markup is never parsed from a
 * string. Tags and properties go through allowlists and anything else throws.
 *
 * Browser: window.TCPKRender. Node (tests): module.exports.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module && module.exports) {
    module.exports = api;
  } else {
    root.TCPKRender = api;
  }
}(typeof window !== 'undefined' ? window : this, function () {
  'use strict';

  var hasOwn = Object.prototype.hasOwnProperty;

  // Tags the app may create. No a, img, script, style, link, iframe, object,
  // embed, form, svg, template or base: none of them is needed.
  var TAGS = {
    div: 1, span: 1, p: 1, ul: 1, ol: 1, li: 1,
    table: 1, thead: 1, tbody: 1, tr: 1, th: 1, td: 1,
    button: 1, input: 1, label: 1, select: 1, option: 1,
    pre: 1, code: 1, kbd: 1, strong: 1, em: 1, small: 1,
    h2: 1, h3: 1, h4: 1, section: 1, dl: 1, dt: 1, dd: 1,
    details: 1, summary: 1, progress: 1, dialog: 1
  };

  // Properties set directly on the element.
  var PROPS = {
    className: 1, id: 1, title: 1, type: 1, value: 1, placeholder: 1,
    disabled: 1, checked: 1, htmlFor: 1, tabIndex: 1
  };

  // role, aria-* and data-* go through setAttribute.
  var ATTR_RE = /^(aria|data)-[a-z][a-z0-9-]{0,40}$/;

  function getDoc() {
    if (typeof document === 'undefined' || !document) {
      throw new Error('render: no document');
    }
    return document;
  }

  // Any value to display text. null and undefined become ''.
  function str(v) {
    if (v === null || v === undefined) { return ''; }
    if (typeof v === 'string') { return v; }
    if (typeof v === 'number' || typeof v === 'boolean') { return String(v); }
    if (Array.isArray(v)) {
      var parts = [];
      for (var i = 0; i < v.length; i++) { parts.push(str(v[i])); }
      return parts.join(', ');
    }
    try { return JSON.stringify(v); } catch (e) { return String(v); }
  }

  function isNode(v) {
    return v !== null && typeof v === 'object' && typeof v.nodeType === 'number';
  }

  function setProps(el, props) {
    var keys = Object.keys(props);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var v = props[k];
      if (v === undefined || v === null) { continue; }
      if (hasOwn.call(PROPS, k)) {
        if (k === 'disabled' || k === 'checked') {
          el[k] = !!v;
        } else if (k === 'tabIndex') {
          var n = parseInt(v, 10);
          el.tabIndex = isNaN(n) ? -1 : n;
        } else {
          el[k] = String(v);
        }
      } else if (k === 'role' || ATTR_RE.test(k)) {
        el.setAttribute(k, String(v));
      } else {
        throw new Error('render: property not allowed: ' + String(k).slice(0, 40));
      }
    }
  }

  // Appends a child: nodes as they are, arrays flattened, null/undefined and
  // booleans skipped, everything else as a text node.
  function append(parent, child) {
    if (child === null || child === undefined || child === false || child === true) { return; }
    if (Array.isArray(child)) {
      for (var i = 0; i < child.length; i++) { append(parent, child[i]); }
      return;
    }
    if (isNode(child)) {
      parent.appendChild(child);
      return;
    }
    parent.appendChild(getDoc().createTextNode(str(child)));
  }

  // h('tr', { className: 'row' }, h('td', null, title), ...)
  function h(tag, props) {
    if (typeof tag !== 'string' || !hasOwn.call(TAGS, tag)) {
      throw new Error('render: tag not allowed: ' + String(tag).slice(0, 32));
    }
    var el = getDoc().createElement(tag);
    if (props) { setProps(el, props); }
    for (var i = 2; i < arguments.length; i++) { append(el, arguments[i]); }
    return el;
  }

  function clear(el) {
    if (!el) { return; }
    if (typeof el.replaceChildren === 'function') {
      el.replaceChildren();
      return;
    }
    while (el.firstChild) { el.removeChild(el.firstChild); }
  }

  // Replaces the content of el with the given children.
  function replace(el) {
    clear(el);
    for (var i = 1; i < arguments.length; i++) { append(el, arguments[i]); }
    return el;
  }

  function setText(el, v) {
    if (el) { el.textContent = str(v); }
  }

  return {
    h: h,
    str: str,
    clear: clear,
    replace: replace,
    setText: setText,
    append: append,
    TAGS: TAGS,
    PROPS: PROPS
  };
}));
