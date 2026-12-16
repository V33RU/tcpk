/* Local dashboard. All charts use recorded values, including empty and partial runs. */
(function (root) {
  'use strict';
  const tau = 2 * Math.PI;
  const missing = '\u2014';
  const valid = n => Number.isFinite(n) && n >= 0;
  const sum = values => values.reduce((a,b) => a + b, 0);

  // The coverage manifest records work time per check, not wall-clock timestamps.
  function timeline(checks) {
    const points = [[0,0,0]];
    let ms = 0, raw = 0;
    for (const c of checks) {
      if (!c || c.status !== 'Ran') continue;
      if (valid(c.durationMs)) ms += c.durationMs;
      if (valid(c.count)) raw += c.count;
      points.push([ms / 1000, points.length, raw]);
    }
    return ms ? points : [];
  }

  function wire(doc, R, bridge, actions) {
    const id = key => doc.getElementById(key);
    const text = (key, value) => R.setText(id(key), String(value));
    const h = R.h;
    const panel = id('view-dashboard');
    const plot = id('activity-plot');
    const charts = ['severity-ring','activity-plot','spark-0','spark-1','spark-2','spark-3'];
    let cache, current, hover, frame;
    const totalOf = counts => sum(actions.levels.map(k => counts[k] || 0));
    const leaf = path => String(path || '').split(/[\\/]/).pop();

    function sample(scan) {
      const points = scan.samples || (scan.samples = [[0,0,0]]);
      const p = [scan.elapsed || 0, scan.done, totalOf(scan.counts)];
      const last = points[points.length - 1];
      if (last[0] === p[0]) points[points.length - 1] = p;
      else if (last[0] < p[0]) points.push(p);
      if (points.length > 1024) scan.samples = points.filter((_,i) => !(i % 2));
    }

    function load(run) {
      const data = cache = {run};
      async function read(section) {
        try {
          const reply = await bridge.request('getRunData', {run,section});
          if (cache !== data) return;
          const report = JSON.parse(reply.text);
          if (section === 'recon') {
            data.target = leaf(report.MainExecutable || report.Name);
            data.arch = report.Architecture;
          } else if (section === 'runtime') {
            data.profile = report.scanProfile;
            data.coverage = report.totals;
            data.seconds = valid(reply.durationMs) ? reply.durationMs / 1000 : null;
            data.points = timeline(Array.isArray(report.checks) ? report.checks : []);
          } else if (Array.isArray(report.components)) {
            data.components = report.components.length;
            const types = new Map();
            for (const item of report.components) {
              const key = item && item.type || 'other';
              types.set(key, (types.get(key) || 0) + 1);
            }
            data.bars = Array.from(types.values()).sort((a,b) => a-b).slice(-8);
            data.types = Array.from(types, ([type,n]) => type + ' ' + n).join(', ');
          }
        } catch (_) { /* A saved run can lack any of the optional reports. */ }
        if (current && current.data === data && !panel.hidden) refresh();
      }
      ['runtime','recon','sbom'].forEach(read);
      return data;
    }

    function showClock(seconds) {
      text('metric-3', valid(seconds) ? (seconds >= 60 ? Math.floor(seconds / 60) + 'm ' : '') + Math.floor(seconds % 60) + 's' : missing);
    }

    function refresh() {
      const {scan, data, active, run} = current;
      const same = run && run === scan.run;
      const c = data.coverage || (same && scan.coverage);
      const target = data.target || (same && leaf(scan.target)) || (run && run.replace(/_\d{4}-\d\d-\d\d_.*/, ''));
      const profile = data.profile || (same && scan.profile);
      const seconds = valid(data.seconds) ? data.seconds : same ? scan.elapsed : null;
      text('dashboard-target', target || 'No audit loaded');
      text('audit-profile', profile ? profile + ' profile' : '');
      text('audit-platform', data.arch ? 'Windows ' + data.arch : '');
      const checks = c && valid(c.ran) && valid(c.total) ? [c.ran,c.total] : active ? [scan.done,scan.total] : null;
      current.checks = checks;
      current.points = data.points || (same && scan.samples) || [];
      text('metric-1', checks ? checks.join(' / ') : missing);
      id('metric-1').title = active ? 'Live progress against the estimated total' : 'Checks run / total checks';
      text('metric-2', valid(data.components) ? data.components : missing);
      id('metric-2').title = data.types || 'Components recorded in the SBOM';
      showClock(seconds);
      const present = current.points.length > 1;
      id('activity-empty').hidden = present;
      plot.hidden = !present;
      text('activity-empty', active ? 'Waiting for check timings...' : run ? 'No check timings available.' : 'Start an audit to see activity.');
      if (present) {
        const end = current.points[current.points.length - 1];
        plot.setAttribute('aria-label', end[1] + ' checks and ' + end[2] + ' raw findings over ' + actions.format(end[0]) +
          (data.points ? ' of cumulative check time.' : ' elapsed.'));
      }
      repaint();
    }

    function preview(list) {
      const rows = list.length ? actions.preview(list) : [];
      R.replace(id('preview-rows'), rows.map(f => {
        const label = String(f.title || f.ruleId || 'Finding');
        const severity = String(f.severity || 'Info').toLowerCase();
        const confidence = String(f.confidence || missing);
        const component = leaf(f.file) || missing;
        const button = h('button', {type:'button',className:'preview-link',title:label}, label);
        button.addEventListener('click', () => actions.select(f.index));
        const row = h('tr', null,
          h('td', null, h('span', {className:'sev sev-' + (actions.levels.includes(severity.toUpperCase()) ? severity : 'info')}, severity)),
          h('td', null, button),
          h('td', {className:'mono',title:component}, component),
          h('td', null, h('span', {className:'certainty',title:confidence,'data-confirmed':String(/^confirmed/i.test(confidence))}, confidence)));
        row.addEventListener('click', e => { if (e.target !== button) button.click(); });
        return row;
      }));
      id('preview-grid').hidden = !rows.length;
      id('preview-empty').hidden = !!rows.length;
      text('preview-empty', current.active ? 'Open Live scan for incoming findings.' : current.run ? 'No saved findings for this run.' : 'Open a recent run or start a new audit.');
      id('preview-filter').disabled = id('preview-all').disabled = !rows.length;
    }

    function render(scan, tri, counts, active) {
      const run = tri ? tri.run : scan.run;
      const data = tri && tri.complete ? (cache && cache.run === run ? cache : load(run)) : {};
      const status = active ? scan.state : tri ? tri.complete ? 'Completed' : 'Partial' : run ? scan.state : 'Idle';
      const values = actions.levels.map(k => counts[k] || 0);
      current = {scan, data, run, active, values, total:sum(values)};
      text('dashboard-state', status);
      text('activity-status', status);
      for (const k of ['dashboard-state','activity-status']) id(k).setAttribute('data-complete', String(status === 'Completed'));
      text('audit-action', active ? 'Scan progress' : 'New audit');
      id('audit-export').disabled = !(tri && tri.complete);
      id('dashboard-progress').hidden = !active;
      id('dashboard-progress').value = scan.percent;
      text('dashboard-source', run ? (tri ? 'Loaded run  /  ' : 'Session  /  ') + run : '');
      text('metric-0', run ? current.total : missing);
      text('preview-count', current.total);
      R.replace(id('dashboard-counts'), actions.tiles(counts));
      preview(tri ? tri.findings : []);
      refresh();
    }

    id('preview-filter').addEventListener('click', actions.filter);
    id('preview-all').addEventListener('click', () => actions.select(null));
    id('audit-export').addEventListener('click', actions.exportRun);
    function repaint() {
      if (!current || panel.hidden || frame || !plot.getContext) return;
      frame = root.requestAnimationFrame(() => {
        frame = null;
        if (panel.hidden) return;
        const css = root.getComputedStyle(panel);
        const color = name => css.getPropertyValue('--' + name).trim();
        const palette = actions.levels.map(k => color('sev-' + k.toLowerCase()));
        const unit = parseFloat(css.fontSize);
        for (const key of charts) {
          const el = id(key), w = el.clientWidth, height = el.clientHeight;
          if (!w || !height) continue;
          const scale = root.devicePixelRatio || 1;
          el.width = Math.round(w * scale);
          el.height = Math.round(height * scale);
          const ctx = el.getContext('2d');
          ctx.scale(scale,scale);
          function label(s,x,y,size,ink,align='center',weight=500) {
            ctx.font = weight + ' ' + size + 'px ' + css.fontFamily;
            ctx.fillStyle = ink;
            ctx.textAlign = align;
            ctx.textBaseline = 'middle';
            ctx.fillText(s,x,y);
          }
          function arc(radius,thickness,ink,from=0,to=1) {
            ctx.lineWidth = thickness;
            ctx.strokeStyle = ink;
            ctx.beginPath();
            ctx.arc(w/2,height/2,radius,tau*(from-.25),tau*(to-.25));
            ctx.stroke();
          }
          const {values,total,checks,data,points} = current;
          const accent = color('accent-text'), muted = color('muted'), border = color('border');
          const r = Math.min(w,height)/2;
          if (key === 'severity-ring') {
            for (let t=0;t<100;t++) arc(.96*r,t%5 ? 3 : 6,muted,t/100,t/100+.001);
            arc(.74*r,.276*r,border);
            arc(.54*r,1,border);
            let start = 0;
            values.forEach((n,i) => {
              if (!n) return;
              const part = n/total, mid = (start+part/2-.25)*tau;
              arc(.74*r,.276*r,palette[i],start,start+part-Math.min(.003,part/5));
              if (part>.105 && r>67) label(Math.round(part*100)+'%',w/2+Math.cos(mid)*.74*r,height/2+Math.sin(mid)*.74*r,.125*r,color('sev-'+actions.levels[i].toLowerCase()+'-fg'),'center',700);
              start += part;
            });
            label(total,w/2,height/2-.06*r,Math.min(.39,1.42/String(total).length)*r,color('text'),'center',700);
            label('T O T A L',w/2,height/2+.23*r,.10*r,muted);
          } else if (key === 'spark-0') {
            let x=0;
            values.forEach((n,i) => {
              if (!n) return;
              ctx.fillStyle = palette[i];
              ctx.fillRect(x,height/2-6,n/total*w-0.5,12);
              x += n/total*w;
            });
          } else if (key === 'spark-1' && checks && checks[1]) {
            const ratio = Math.min(1,checks[0]/checks[1]);
            arc(r*.83,r*.17,border); arc(r*.83,r*.17,accent,0,ratio);
            label((ratio*100).toFixed(1)+'%',w/2,height/2,.41*r,accent,'center',700);
          } else if (key === 'spark-2' && data.bars && data.bars.length) {
            const step = Math.min(w/data.bars.length,18);
            ctx.fillStyle = color('violet');
            data.bars.forEach((n,i) => {
              const bar = Math.max(3,n/Math.max(...data.bars)*height*.85);
              ctx.fillRect(w-step*(data.bars.length-i),height-bar,step*.72,bar);
            });
          } else if ((key==='activity-plot' || key==='spark-3') && points.length>1) {
            drawPlot(ctx,w,height,points,key==='spark-3',color,label,unit,hover,actions.format);
          }
        }
      });
    }
    plot.addEventListener('pointermove', e => { hover = e.offsetX; repaint(); });
    plot.addEventListener('pointerleave', () => { hover = null; repaint(); });
    if (root.ResizeObserver) {
      const observer = new root.ResizeObserver(repaint);
      charts.forEach(key => observer.observe(id(key)));
    }
    return {render, repaint, sample, showClock};
  }
  function drawPlot(ctx,w,h,points,mini,color,label,unit,hover,format) {
    const left = mini ? 0 : unit*2.8, right = w-(mini ? 0 : 15);
    const top = mini ? 3 : 17, bottom = h-(mini ? 2 : unit*1.8);
    const last = points[points.length-1];
    const duration = last[0] || 1;
    const max = Math.max(1,...points.map(p => Math.max(p[1],p[2])));
    const step = Math.max(1,Math.pow(10,Math.floor(Math.log10(max)) - 1));
    const ceiling = Math.max(5,Math.ceil(max/(5*step))*5*step);
    const x = t => left+t/duration*(right-left);
    const y = n => bottom-n/ceiling*(bottom-top);
    const ink = color('text'), accent = color('accent-text'), purple = color('violet');
    if (!mini) {
      ctx.strokeStyle = color('border');
      ctx.setLineDash([3,4]);
      ctx.beginPath();
      for (let i=0;i<=5;i++) {
        const n = Math.round(ceiling*i/5);
        ctx.moveTo(left,y(n)); ctx.lineTo(right,y(n));
        label(n,left-7,y(n),unit*.83,color('muted'),'right');
      }
      const ticks = Math.max(1,Math.min(Math.ceil(duration),Math.floor(w/(unit*5))));
      for (let i=0;i<=ticks;i++) {
        const t = duration*i/ticks;
        ctx.moveTo(x(t),top); ctx.lineTo(x(t),bottom);
        label(format(t),x(t),bottom+unit,unit*.82,color('muted'),i===ticks?'right':'center');
      }
      ctx.stroke();
      ctx.setLineDash([]);
    }
    function line(column,stroke) {
      ctx.beginPath();
      points.forEach(p => ctx.lineTo(x(p[0]),y(p[column])));
      ctx.lineWidth = mini ? 2 : 2.6;
      ctx.lineJoin = 'round';
      ctx.strokeStyle = stroke;
      ctx.stroke();
      ctx.lineTo(right,bottom); ctx.lineTo(left,bottom); ctx.closePath();
      const fill = ctx.createLinearGradient(0,top,0,bottom);
      fill.addColorStop(0,stroke+'65'); fill.addColorStop(1,stroke+'06');
      ctx.fillStyle = fill; ctx.fill();
      if (mini) return;
      ctx.beginPath(); ctx.arc(right,y(last[column]),4,0,tau);
      ctx.fillStyle = ink; ctx.fill(); ctx.stroke();
      if (column===1 || Math.abs(y(last[1])-y(last[2]))>unit*1.5)
        label(last[column],right,y(last[column])-11,unit*.9,ink,'right',700);
    }
    line(1,accent);
    if (mini) return;
    line(2,purple);
    if (hover == null || w<220) return;
    const p = points.reduce((a,b) => Math.abs(x(a[0])-hover)<Math.abs(x(b[0])-hover) ? a : b);
    ctx.beginPath(); ctx.moveTo(x(p[0]),top); ctx.lineTo(x(p[0]),bottom);
    ctx.lineWidth = 1; ctx.strokeStyle = ink; ctx.stroke();
    const width = Math.min(12*unit,w-6);
    const tx = Math.max(2,Math.min(w-width-2,x(p[0])>w/2 ? x(p[0])-width-12 : x(p[0])+12));
    ctx.fillStyle = color('input-bg'); ctx.strokeStyle = color('muted');
    ctx.beginPath(); ctx.roundRect(tx,4,width,5*unit,7); ctx.fill(); ctx.stroke();
    [format(p[0]),'Checks','Raw findings'].forEach((s,i) => {
      const py = 4+unit*(1+i*1.5);
      label(s,tx+9,py,.86*unit,[ink,accent,purple][i],'left');
      if (i) label(p[i],tx+width-9,py,.86*unit,ink,'right',600);
    });
  }
  root.TcpkDashboard = {wire,timeline};
}(window));
