// File handles never leave this page. Only validated display options persist here.
(function (root) {
  'use strict';
  function wire(doc, R, view) {
    const el = name => doc.getElementById(name);
    const id = name => el('hex-' + name);
    const picker = el('file-hex'), grid = el('output-hex');
    const tabs = [];
    let active, serial = 0;
    const prefs = { columns:'32', font:'Cascadia Mono', scale:'85%', ink:'Default', tint:'Gold' };
    for (const [name, value] of Object.entries(prefs)) {
      id(name).value = value;
      if (name !== 'columns') grid.setAttribute('data-' + name, value);
    }

    function render() {
      function button(entry) {
        const label = entry.number + ' / ' + (entry.file.name || 'Local file');
        const node = R.h('button', {type:'button', className:'btn', title:label}, label);
        node.setAttribute('aria-pressed', String(entry === active));
        node.addEventListener('click', () => switchTo(entry));
        return node;
      }
      R.replace(id('tabs'), tabs.map(t => button(t)));
      const current = id('tabs').children[tabs.indexOf(active)];
      if (current && current.scrollIntoView) current.scrollIntoView({block:'nearest', inline:'nearest'});
      id('close').disabled = !active;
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
    function close() {
      if (!active) return;
      const i = tabs.indexOf(active);
      tabs.splice(i, 1);
      switchTo(tabs[i] || tabs[i - 1]);
    }
    id('open').addEventListener('click', () => picker.click());
    picker.addEventListener('change', () => { open(picker.files); picker.value = ''; });
    id('close').addEventListener('click', close);
    render();

    const section = el('view-hex');
    const blocked = () => section.hidden || ['cancel','path','review','switch'].some(n => el(n + '-dialog').open);
    doc.addEventListener('keydown', e => {
      if (blocked() || e.altKey || e.metaKey || !e.ctrlKey) return;
      const k = String(e.key).toLowerCase();
      if (k === 'o') picker.click();
      else if (k === 'w' && active) close();
      else if (!id('tools').hidden && k === 'g') id('offset').focus();
      else if (!id('tools').hidden && !id('query-field').hidden && k === 'f') id('query').focus();
      else return;
      e.preventDefault();
    });
    return {open};
  }
  root.TcpkWorkspace = {wire};
}(window));
