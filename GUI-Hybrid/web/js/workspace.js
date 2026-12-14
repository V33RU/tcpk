// File handles never leave this page. Only validated display options persist here.
(function (root) {
  'use strict';
  function wire(doc, R, view) {
    const el = name => doc.getElementById(name);
    const id = name => el('hex-' + name);
    const section = el('view-hex'), picker = el('file-hex'), grid = el('output-hex');
    const tabs = [], recent = [];
    let active, expanded = false, serial = 0;
    const key = 'tcpk.hex.display.v1';
    const choices = {
      columns:['auto','8','16','32'], font:['Consolas','Cascadia Mono','Courier New'],
      scale:['100%','85%','115%','135%'], ink:['Default','Teal','Blue'], tint:['Default','Gold','Pink']
    };
    function apply(values) {
      const settings = {};
      for (const [name, allowed] of Object.entries(choices)) {
        const value = allowed.includes(values[name]) ? values[name] : allowed[0];
        settings[name] = id(name).value = value;
        if (name !== 'columns') grid.setAttribute('data-' + name, value);
      }
      return settings;
    }
    let prefs;
    try { prefs = JSON.parse(root.localStorage.getItem(key)); } catch (_) {}
    prefs = apply(prefs || {});
    function update(values) {
      prefs = apply(values);
      try { root.localStorage.setItem(key, JSON.stringify(prefs)); } catch (_) {}
      view.layout();
    }
    for (const name of Object.keys(choices)) {
      id(name).addEventListener('change', () => update({...prefs, [name]:id(name).value}));
    }
    id('defaults').addEventListener('click', () => update({}));

    function render() {
      function button(entry, closed) {
        const label = entry.number + ' / ' + (entry.file.name || 'Local file');
        const node = R.h('button', {type:'button', className:'btn', title:label}, label);
        if (!closed) node.setAttribute('aria-pressed', String(entry === active));
        node.addEventListener('click', () => {
          if (closed) reopen(entry);
          else switchTo(entry);
        });
        return node;
      }
      R.replace(id('tabs'), tabs.map(t => button(t, false)));
      R.replace(id('recent'), recent.length ? recent.map(t => button(t, true)) : 'No recently closed files.');
      const current = id('tabs').children[tabs.indexOf(active)];
      if (current && current.scrollIntoView) current.scrollIntoView({block:'nearest', inline:'nearest'});
      id('close').disabled = !active;
      id('clear').disabled = !recent.length;
    }
    function switchTo(entry) {
      if (active === entry) return;
      if (active) active.state = view.snapshot();
      active = entry;
      render();
      view.activate(entry);
      if (entry && entry.file.size) grid.focus();
      else id('open').focus();
    }
    function open(files) {
      const added = Array.from(files).map(file => ({file, number:++serial}));
      if (!added.length) return;
      for (const item of added) tabs.push(item);
      switchTo(added[0]);
    }
    function reopen(entry) {
      if (!entry) return;
      recent.splice(recent.indexOf(entry), 1);
      tabs.push(entry);
      id('history').open = false;
      switchTo(entry);
    }
    function close() {
      if (!active) return;
      const i = tabs.indexOf(active);
      tabs.splice(i, 1);
      recent.unshift(active);
      if (recent.length > 8) recent.pop();
      switchTo(tabs[i] || tabs[i - 1]);
    }
    id('open').addEventListener('click', () => picker.click());
    picker.addEventListener('change', () => { open(picker.files); picker.value = ''; });
    id('close').addEventListener('click', close);
    id('clear').addEventListener('click', () => { recent.length = 0; render(); });
    render();

    function expand(on) {
      expanded = on;
      section.setAttribute('data-expanded', String(on));
      id('expand').setAttribute('aria-pressed', String(on));
      R.setText(id('expand'), on ? 'Exit expanded view' : 'Expand view');
      section.scrollTop = 0;
    }
    id('expand').addEventListener('click', () => expand(!expanded));
    const blocked = () => section.hidden || ['cancel','path','review'].some(n => el(n + '-dialog').open);
    doc.addEventListener('keydown', e => {
      if (blocked() || e.altKey || e.metaKey) return;
      const k = String(e.key).toLowerCase();
      if (k === 'f11' || (expanded && k === 'escape')) expand(!expanded);
      else if (!e.ctrlKey) return;
      else if (k === 'o') picker.click();
      else if (k === 't' && e.shiftKey) reopen(recent[0]);
      else if (k === 'w' && active) close();
      else if (!id('tools').hidden && k === 'g') id('offset').focus();
      else if (!id('tools').hidden && !id('query-field').hidden && k === 'f') id('query').focus();
      else if (k === 'c' && e.target === grid) id('copy').click();
      else return;
      e.preventDefault();
    });
    for (const type of ['dragover','drop']) {
      doc.addEventListener(type, e => {
        e.preventDefault();
        const dt = e.dataTransfer;
        if (!dt) return;
        const accept = !blocked() && section.contains(e.target) && Array.from(dt.types).includes('Files');
        if (type === 'dragover') dt.dropEffect = accept ? 'copy' : 'none';
        else if (accept) open(dt.files);
      }, true);
    }
    return {collapse() { if (expanded) expand(false); }};
  }
  root.TcpkWorkspace = {wire};
}(window));
