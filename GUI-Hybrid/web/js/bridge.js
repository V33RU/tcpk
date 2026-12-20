/*
 * TCPK Hybrid GUI - page side of the host bridge.
 *
 * Page to host: window.chrome.webview.postMessage({ id, cmd, args }).
 * Host to page: replies { id, type: 'result'|'error', data } and events
 * { id: null, type: 'state'|'progress'|'finding'|'log'|'slow'|'done'|'enriched'|'identity', data }.
 *
 * This is the only channel to the host. There is no network access from the
 * page at all.
 *
 * Browser: window.TCPKBridge (an instance). Node (tests): module.exports.create.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module && module.exports) {
    module.exports = api;
  } else {
    root.TCPKBridge = api.create(root);
  }
}(typeof window !== 'undefined' ? window : this, function () {
  'use strict';

  var COMMANDS = [
    'getAiProviders', 'getInstalledApps', 'testAi', 'pickTarget', 'detectProcess', 'startScan', 'pauseScan', 'cancelScan',
    'getFindings', 'getFinding', 'explainFinding', 'narrateFinding', 'deobfuscateFinding', 'remediateFinding', 'queryFindings', 'aiSummary', 'openOutputFolder', 'exportReport', 'getRunData', 'exportEvidence', 'decompile', 'searchCode', 'listTypes', 'listAssemblies',
    'toolJwtDecode', 'toolJwtCrack', 'toolHash', 'toolEncode', 'toolCert', 'procList', 'procSnapshot', 'pcapAnalyze', 'pcapSearch', 'asarAnalyze', 'asarReadFile', 'asarHex', 'asarSearch', 'asarNpmAudit', 'depScanDir', 'depTree', 'runtimeCatalog', 'runtimeCheck', 'decompileMethods', 'decompileIl', 'decompilePe'
  ];
  var EVENTS = ['state', 'progress', 'finding', 'log', 'slow', 'done', 'enriched', 'identity', 'aiTest', 'aiReply'];
  // Modal dialogs on the host: wait as long as the user needs.
  var NO_TIMEOUT = { pickTarget: true, exportReport: true, exportEvidence: true };
  var TIMEOUT_MS = 60000;
  // Category and CVSS are worked out in the background now ('enriched' event), but the
  // first read of a very large findings.json is still parsed before the reply, and a reply
  // that arrives after the timeout would be dropped. These two keep ten minutes.
  var LONG_TIMEOUT_MS = 600000;
  var LONG_TIMEOUT = { getFindings: true, getFinding: true };

  function timeoutFor(cmd) {
    return LONG_TIMEOUT[cmd] ? LONG_TIMEOUT_MS : TIMEOUT_MS;
  }

  function timeoutText(ms) {
    return ms < 120000 ? Math.round(ms / 1000) + ' s' : Math.round(ms / 60000) + ' min';
  }

  var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
  var MAX_ERROR = 2000;

  function create(win) {
    var pending = Object.create(null);
    var listeners = Object.create(null);
    var counter = 0;
    var wv = (win && win.chrome && win.chrome.webview) ? win.chrome.webview : null;
    var available = !!(wv &&
      typeof wv.postMessage === 'function' &&
      typeof wv.addEventListener === 'function');

    function logError(e) {
      try {
        if (win && win.console && typeof win.console.error === 'function') {
          win.console.error(e);
        }
      } catch (ignore) { /* nothing else to do */ }
    }

    function randomPart() {
      var c = win ? win.crypto : null;
      if (!c || typeof c.getRandomValues !== 'function') {
        throw new Error('crypto.getRandomValues is not available');
      }
      var a = new Uint32Array(2);
      c.getRandomValues(a);
      return a[0].toString(36) + a[1].toString(36);
    }

    function nextId() {
      counter += 1;
      return 'r' + counter.toString(36) + '_' + randomPart();
    }

    function errorMessage(data) {
      if (data && typeof data === 'object' && typeof data.message === 'string' && data.message) {
        return data.message.slice(0, MAX_ERROR);
      }
      return 'The host reported an error.';
    }

    function settle(id) {
      var entry = pending[id];
      if (!entry) { return null; }
      delete pending[id];
      if (entry.timer !== null) { win.clearTimeout(entry.timer); }
      return entry;
    }

    function request(cmd, args) {
      return new Promise(function (resolve, reject) {
        if (COMMANDS.indexOf(cmd) < 0) {
          reject(new Error('unknown command'));
          return;
        }
        if (!available) {
          reject(new Error('The host bridge is not available. Start the GUI with TCPK-Hybrid.bat.'));
          return;
        }
        var id;
        try { id = nextId(); } catch (e) { reject(e); return; }
        var entry = { resolve: resolve, reject: reject, timer: null };
        pending[id] = entry;
        if (!NO_TIMEOUT[cmd]) {
          var ms = timeoutFor(cmd);
          entry.timer = win.setTimeout(function () {
            if (pending[id] === entry) {
              delete pending[id];
              reject(new Error('No reply from the host for ' + cmd + ' after ' + timeoutText(ms) + '.'));
            }
          }, ms);
        }
        var msg = { id: id, cmd: cmd };
        if (args !== null && args !== undefined) {
          if (typeof args !== 'object' || Array.isArray(args)) {
            settle(id);
            reject(new Error('args must be an object'));
            return;
          }
          msg.args = args;
        }
        try {
          wv.postMessage(msg);
        } catch (e) {
          settle(id);
          reject(e instanceof Error ? e : new Error(String(e)));
        }
      });
    }

    function dispatch(type, data) {
      var fns = listeners[type];
      if (!fns) { return; }
      var copy = fns.slice();
      for (var i = 0; i < copy.length; i++) {
        try { copy[i](data); } catch (e) { logError(e); }
      }
    }

    function onMessage(ev) {
      var m = ev ? ev.data : null;
      if (typeof m === 'string') {
        try { m = JSON.parse(m); } catch (e) { return; }
      }
      if (!m || typeof m !== 'object' || Array.isArray(m)) { return; }
      var type = m.type;
      if (typeof m.id === 'string') {
        if (!ID_RE.test(m.id)) { return; }
        var entry = settle(m.id);
        if (!entry) { return; }
        if (type === 'result') {
          var d = (m.data && typeof m.data === 'object' && !Array.isArray(m.data)) ? m.data : {};
          entry.resolve(d);
        } else if (type === 'error') {
          entry.reject(new Error(errorMessage(m.data)));
        } else {
          entry.reject(new Error('Malformed reply from the host.'));
        }
        return;
      }
      if (m.id !== null && m.id !== undefined) { return; }
      if (typeof type !== 'string' || EVENTS.indexOf(type) < 0) { return; }
      var data = (m.data && typeof m.data === 'object' && !Array.isArray(m.data)) ? m.data : {};
      dispatch(type, data);
    }

    function on(event, fn) {
      if (EVENTS.indexOf(event) < 0) { throw new Error('unknown event: ' + String(event).slice(0, 32)); }
      if (typeof fn !== 'function') { throw new Error('listener must be a function'); }
      if (!listeners[event]) { listeners[event] = []; }
      listeners[event].push(fn);
      return function off() {
        var list = listeners[event];
        var i = list ? list.indexOf(fn) : -1;
        if (i >= 0) { list.splice(i, 1); }
      };
    }

    if (available) {
      wv.addEventListener('message', onMessage);
    } else if (win && win.document && typeof win.document.getElementById === 'function') {
      var banner = win.document.getElementById('bridge-banner');
      if (banner) { banner.hidden = false; }
    }

    return {
      available: available,
      request: request,
      on: on,
      pendingCount: function () { return Object.keys(pending).length; }
    };
  }

  return {
    create: create,
    COMMANDS: COMMANDS,
    EVENTS: EVENTS,
    TIMEOUT_MS: TIMEOUT_MS,
    LONG_TIMEOUT_MS: LONG_TIMEOUT_MS
  };
}));
