/* Local report visualizations. Report strings are text, never markup or selectors. */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./render.js'));
  else root.TcpkGraphs = factory(root.TCPKRender);
}(typeof window !== 'undefined' ? window : this, function (R) {
  'use strict';
  const h = R.h, str = R.str;
  const levels = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
  const text = v => typeof v === 'string' ? v : '';
  const label = c => [text(c.name), text(c.version)].filter(Boolean).join(' ');
  function button(title, fn, cls, pressed) {
    const b = h('button', { type:'button', className:cls || 'btn', 'aria-pressed':pressed }, title);
    b.addEventListener('click', fn);
    return b;
  }
  function searchBox(state, placeholder, change) {
    const input = h('input', { type:'search', placeholder:placeholder, 'aria-label':placeholder });
    input.value = state.filter || '';
    input.addEventListener('input', function () { state.filter = input.value; change(); });
    return input;
  }
  function page(list, size, state, key, paint, row) {
    const start = state[key] < list.length ? state[key] : 0;
    const end = Math.min(start + size, list.length);
    function move(n) { state[key] = n; paint(); }
    const prev = button('Previous', () => move(start - size));
    const next = button('Next', () => move(end));
    prev.disabled = !start;
    next.disabled = end === list.length;
    return h('div', { className:'plot-list' },
      list.slice(start,end).map(row),
      list.length > size ? h('div', { className:'plot-pages' }, prev, h('small',null,
        (start + 1) + '-' + end + ' / ' + list.length), next) : null);
  }

  // Group by distinct values per record. Multi-category findings can occur in several groups.
  function distribution(box, items, state, open, source) {
    const findings = !!open;
    const dimensions = findings ? ['Severity','Category','Confidence'] : ['Publisher','Type'];
    const dimension = () => state.axis || dimensions[0];
    function values(item) {
      const val = item[dimension().toLowerCase()];
      const keys = [].concat(val).map(text).filter(Boolean);
      if (dimension() === 'Severity') return new Set(keys.length ? keys.map(k => k.toUpperCase()) : ['Unspecified']);
      return new Set(keys.length ? keys : ['Unspecified']);
    }
    const input = searchBox(state, findings ? 'Search findings, rules or files' : 'Search components or publishers', reset);
    const chart = h('div'), details = h('div'), modes = h('div',{className:'plot-modes'});
    function reset() { state.group = null; state.left = state.right = 0; paint(); }
    function paint() {
      const axis = dimension();
      const needle = input.value.trim().toLowerCase();
      const rows = needle ? items.filter(f => (findings ?
        [f.title,f.file,f.ruleId,f.severity,f.confidence].concat(f.category) :
        [f.name,f.version,f.publisher,f.type,f.purl,f['bom-ref']]).map(text).join(' ').toLowerCase().includes(needle)) : items;
      const counts = new Map();
      if (axis === 'Severity') levels.forEach(k => counts.set(k,0));
      rows.forEach(item => values(item).forEach(k => counts.set(k,(counts.get(k)||0)+1)));
      const groups = Array.from(counts.keys());
      if (axis !== 'Severity') groups.sort((a,b) => counts.get(b)-counts.get(a) || a.localeCompare(b));
      if (!counts.has(state.group)) state.group = null;
      const visible = state.group ? rows.filter(item => values(item).has(state.group)) : rows;
      R.replace(modes, dimensions.map(key => button(key, () => { state.axis = key; reset(); },'btn',axis === key)));
      R.replace(chart, h('h3',null,axis), page(groups,8,state,'left',paint,key => {
        const n = counts.get(key);
        const bar = h('progress',{'aria-label':key});
        bar.max = Math.max(1,rows.length);
        bar.value = n;
        const b = button([h('span',null,key),bar,h('strong',null,String(n)),h('small',null,
          (rows.length ? Math.round(100*n/rows.length) : 0)+'%')], () => {
            state.group = state.group === key ? null : key; state.right = 0; paint();
          },'plot-bar',state.group === key);
        b.disabled = !n;
        return b;
      }), h('p',{className:'muted'},axis === 'Category' ?
        'A record can appear in multiple categories.' : 'Share of matching records. Select a bar to filter.'));
      R.replace(details,h('div',{className:'plot-heading'},h('h3',null,
        (state.group || (findings ? 'All records' : 'All components'))+' ('+visible.length+')'),
        state.group ? button('Clear',() => { state.group = null; state.right = 0; paint(); }) : null),
        visible.length ? page(visible,7,state,'right',paint,f => findings ?
          button([h('strong',null,str(f.title) || 'Untitled'),h('small',null,[f.severity,f.ruleId,f.file].filter(Boolean).join(' / '))],
            () => open(f.index),'plot-item') :
          h('div',{className:'plot-item'},h('strong',null,label(f) || text(f['bom-ref']) || 'Unnamed'),
            h('small',null,[text(f.publisher),text(f.type),text(f.purl)].filter(Boolean).join(' / ')))) :
          h('p',{className:'muted'},items.length ? 'No matching records.' : 'No records in this report.'));
    }
    R.replace(box,h('strong',{className:'wrap-any'},source),
      h('p',{className:'muted'}, findings ?
        'Includes informational and skipped records. Select a finding to open it in Triage.' :
        'Inventory only. This report declares no dependency links.'),
      h('div',{className:'row wrap'},modes,input),h('div',{className:'plot-grid'},chart,details));
    paint();
    return input;
  }

  function build(data) {
    if (!data || !Array.isArray(data.components)) throw new Error('Expected a CycloneDX component list.');
    const nodes = new Map(), links = [], components = [];
    let ignored = 0, duplicates = 0, unnamed = 0;
    function node(ref) {
      if (!nodes.has(ref)) nodes.set(ref,{ ref:ref, name:ref, out:new Set(), incoming:new Set() });
      return nodes.get(ref);
    }
    const runtimeLinks = new Set();
    const root = data.metadata && data.metadata.component;
    function register(c, main) {
      if (!c || typeof c !== 'object' || Array.isArray(c)) { ignored++; return; }
      if (!main) components.push(c);
      const ref = text(c['bom-ref']);
      if (!ref.trim()) { if (!main) unnamed++; return; }
      const n = node(ref);
      if (n.component) duplicates++;
      else { n.component = c; n.name = label(c) || ref; }
      if (main) n.root = true;
    }
    if (root) register(root,true);
    data.components.forEach(c => {
      register(c,false);
      if (!c || !Array.isArray(c.properties)) return;
      const p = c.properties.find(p => p && p.name === 'tcpk:runtime-modules');
      if (!p) return;
      try {
        const observations = JSON.parse(p.value);
        if (!Array.isArray(observations)) return;
        observations.forEach(o => {
          if (o.ref !== c['bom-ref'] || !Array.isArray(o.dependsOn)) return;
          o.dependsOn.forEach(ref => runtimeLinks.add(JSON.stringify([o.ref,ref])));
        });
      } catch (e) { /* Unsupported observation metadata. */ }
    });
    if (data.dependencies != null && !Array.isArray(data.dependencies)) throw new Error('Invalid CycloneDX dependency list.');
    (data.dependencies || []).forEach(d => {
      if (!d || !text(d.ref).trim() || (d.dependsOn != null && !Array.isArray(d.dependsOn))) { ignored++; return; }
      const parent = node(d.ref);
      (d.dependsOn || []).forEach(ref => {
        if (!text(ref).trim()) { ignored++; return; }
        if (parent.out.has(ref)) return;
        const child = node(ref);
        parent.out.add(ref);
        child.incoming.add(d.ref);
        links.push([parent.name,child.name,parent.ref,child.ref]);
      });
    });
    const list = Array.from(nodes.values());
    const hint = root && Array.isArray(root.properties) && root.properties.find(p => p && p.name === 'tcpk:entry-point-ref');
    const entry = hint && nodes.get(hint.value);
    const start = list.find(n => n.root && n.out.size) || (entry && entry.out.size ? entry : list.find(n => n.out.size));
    const missing = list.filter(n => !n.component).length;
    const note = [missing && 'Unresolved references: '+missing, unnamed && 'Components without references: '+unnamed,
      duplicates && 'Repeated references: '+duplicates+' (first label used)', ignored && 'Invalid entries skipped: '+ignored].filter(Boolean).join(' / ');
    return { nodes, list, links, components, start, note, runtimeLinks };
  }

  // Breadth first traversal gives the minimum hop count and terminates even on cycles.
  function reach(model, selected, direction, all) {
    const seen = new Set([selected.ref]), queue = [{node:selected, hops:0}];
    let cycle = false;
    for (let i=0; i<queue.length; i++) {
      const current = queue[i];
      if (!all && current.hops) break;
      for (const ref of current.node[direction]) {
        if (ref === selected.ref) cycle = true;
        if (seen.has(ref)) continue;
        seen.add(ref);
        queue.push({node:model.nodes.get(ref), hops:current.hops+1, parent:current});
      }
    }
    return { rows:queue.slice(1), cycle };
  }

  // Render one shortest route per visible card. Keep very deep chains compact.
  function route(item, direction) {
    const via = [];
    for (let step = item.parent; step && step.hops && via.length < 4; step = step.parent) {
      via.push(step.node.name);
    }
    if (item.hops > 5) via.push('...');
    if (direction === 'out') via.reverse();
    return item.hops === 1 ? 'Direct' : item.hops+' hops via '+via.join(' \u2192 ');
  }

  function table(model) {
    if (model.links.length) return {headers:['Component','Depends on','Source reference','Target reference'],
      rows:model.links, caption:'Declared CycloneDX relationships'};
    return {headers:['Component','Version','Package URL'],rows:model.components.map(c => [text(c.name),text(c.version),text(c.purl)]),
      caption:'This report has no dependency links. Showing the component list only.'};
  }

  function dependencies(box, data, state, source, inventory) {
    const model = build(data);
    const runtime = data.metadata && Array.isArray(data.metadata.properties) &&
      data.metadata.properties.find(p => p && p.name === 'tcpk:runtime-dependencies');
    const note = runtime ? h('p',{className:'muted'},'Runtime module snapshot / '+runtime.value+
      '. Observed modules are linked to their process executable. This does not identify which library loaded them. Reflection-only .NET assemblies, transient, unloaded and external modules may be absent.') : null;
    const map = h('div'), sheet = h('div',{className:'plot-sheet'});
    R.replace(box,note,map,model.note ? h('p',{className:'muted wrap-any'},model.note) : null,sheet);
    inventory(sheet,table(model),model.links.length ? 'Relationship table' : 'Component table',state);
    if (!model.links.length) return distribution(map,model.components,state,null,source);
    const input = searchBox(state,'Find a component or reference',() => { state.browse = false; state.results = 0; results(); });
    const matches = h('div'), controls = h('div',{className:'plot-modes'}), diagram = h('div',{className:'dep-flow'});
    const browse = button('Browse all', () => { state.browse = !state.browse; input.value = state.filter = ''; state.results = 0; results(); });
    const history = state.history || (state.history = []);
    function select(ref,back) {
      if (!back && state.selected !== ref) {
        history.push(state.selected);
        if (history.length > 50) history.shift();
      }
      state.selected = ref;
      state.incoming = state.out = 0;
      state.browse = false;
      input.value = state.filter = '';
      results();
      paint();
      input.focus({preventScroll:true});
    }
    function card(n, detail) {
      return button([h('strong',null,n.name),h('small',null,n.ref),h('small',null,detail)],
        () => select(n.ref,false),'plot-item');
    }
    function results() {
      const needle = input.value.trim().toLowerCase();
      R.setText(browse,state.browse ? 'Close list' : 'Browse all');
      if (!needle && !state.browse) { R.clear(matches); return; }
      const found = model.list.filter(n => n.name.toLowerCase().includes(needle) || n.ref.toLowerCase().includes(needle) ||
        (n.component && text(n.component.purl).toLowerCase().includes(needle)));
      R.replace(matches, h('p',{role:'status'},found.length+' matching references'),
        page(found,5,state,'results',results,n => card(n,n.incoming.size+' dependents / '+n.out.size+' dependencies')));
    }
    function paint() {
      const focus = model.nodes.get(state.selected) || model.start;
      state.selected = focus.ref;
      const back = button('Back',() => select(history.pop(),true));
      back.disabled = !history.length;
      R.replace(controls,back,button('Start',() => select(model.start.ref,false)),
        button('Direct',() => depth(false),'btn',!state.all),
        button('All levels',() => depth(true),'btn',!!state.all));
      function depth(all) { state.all = all; state.incoming = state.out = 0; paint(); }
      const left = reach(model,focus,'incoming',state.all);
      const right = reach(model,focus,'out',state.all);
      function branch(title,side,items) {
        return h('div',{className:'dep-side'},h('h3',null,title+' ('+items.length+')'),
          items.length ? page(items,5,state,side,paint,item => card(item.node,route(item,side) + (item.hops === 1 && model.runtimeLinks.has(JSON.stringify(side === 'out' ? [focus.ref,item.node.ref] : [item.node.ref,focus.ref])) ? ' / Observed at runtime' : ''))) :
            h('p',{className:'muted'},'None declared'));
      }
      const c = focus.component;
      R.replace(diagram,branch('Used by','incoming',left.rows),
        h('div',{className:'dep-center'},h('small',null,focus.root ? 'Application' : c ? 'Selected component' : 'Unresolved reference'),
          h('h3',null,focus.name),h('code',null,focus.ref),
          c ? h('p',null,[text(c.type),text(c.publisher),text(c.purl)].filter(Boolean).join(' / ')) : null,
          right.cycle ? h('strong',null,focus.out.has(focus.ref) ? 'Self-reference' : 'Cycle through this component') : null),
        branch('Depends on','out',right.rows));
    }
    R.replace(map,h('strong',{className:'wrap-any'},source),
      h('p',{className:'muted'},model.list.length+' references / '+model.links.length+
        ' recorded links. Follow a card to explore. All levels shows the shortest distance in hops.'),
      h('div',{className:'row wrap'},input,browse,controls),matches,diagram);
    results();
    paint();
    return input;
  }
  return {build,reach,route,table,dependencies,distribution};
}));
