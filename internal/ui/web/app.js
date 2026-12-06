(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const MARK = {
    ok: '<svg class="mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m8 12.500 3 3 5-6"/></svg>',
    bad: '<svg class="mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.500v5.500M12 16.500v.01"/></svg>',
    busy: '<svg class="mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M12 3a9 9 0 1 0 9 9"/></svg>',
  };

  // ---------- форматирование ----------
  function fmtBytes(n) {
    const u = I18N.t('units').split(',');
    const nf = new Intl.NumberFormat(I18N.lang === 'ru' ? 'ru-RU' : 'en-US', { maximumFractionDigits: 1 });
    let i = 0; let v = n || 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return nf.format(i === 0 ? Math.round(v) : v) + '\u00a0' + u[i];
  }
  const fmtSpeed = (n) => fmtBytes(n) + I18N.t('perSec');
  let sysLang = 'en';
  function useLang(choice) {
    I18N.setLang(I18N.resolve(choice, sysLang));
    if (loaded && $('server')) fillServers((state || {}).server_names, $('server').value);
    if (state || offline) render();
  }

  $('logo').innerHTML = VM.LOGO_SVG;
  $('power').innerHTML = VM.POWER_SVG;

  const modeDlg = $('mode-dlg');
  let state = null;
  let offline = false;
  let view = 'home';
  let loaded = null; // настройки, загруженные с сервера
  let dirty = false; // пользователь уже что-то изменил: загрузка не должна затирать ввод
  const verdicts = { sub: null, rules: null };

  // ---------- вид ----------
  function show(name) {
    view = name;
    document.body.classList.toggle('settings-view', name === 'settings');
    $('home').hidden = name !== 'home';
    $('settings').hidden = name !== 'settings';
    $('open-settings').hidden = name !== 'home';
    if (name === 'settings') { dirty = false; setSaveMsg('', ''); loadSettings(); }
    window.scrollTo(0, 0);
  }

  function render() {
    const d = VM.describe(state, offline);
    const p = $('power');
    p.dataset.phase = d.phase;
    p.setAttribute('aria-pressed', String(d.phase === 'on' || d.phase === 'connecting'));
    p.setAttribute('aria-label', d.action === 'off' ? I18N.t('powerOff') : d.action === 'on' ? I18N.t('powerOn') : d.action === 'settings' ? I18N.t('powerSettings') : I18N.t('powerLoading'));
    $('power-wrap').classList.toggle('busy', d.phase === 'connecting');
    $('status').dataset.phase = d.phase;
    $('status').textContent = d.title;
    $('substatus').hidden = !d.sub;
    $('substatus').textContent = d.sub;
    const s = state || {};
    const pref = (s.preferred_server || '').trim();
    $('f-server').textContent = s.server
      ? s.server + (pref ? '' : ' - ' + I18N.t('autoPick'))
      : (pref ? pref + ' - ' + I18N.t('chosen') : (s.sub_url_set ? I18N.t('willPick') : '-'));
    const live = s.phase === 'on' && !offline;
    $('row-ipping').hidden = !live;
    if (live) {
      $('f-ip').textContent = s.exit_ip || I18N.t('finding');
      $('f-ping').textContent = s.ping_ms > 0 ? s.ping_ms + '\u00a0' + I18N.t('ms') : (s.ping_ms < 0 ? '-' : I18N.t('measuring'));
    }
    const stats = live && s.stats_ok;
    $('row-speed').hidden = $('row-traffic').hidden = !stats;
    if (stats) {
      $('f-down').textContent = '↓ ' + fmtSpeed(s.rx_speed); $('f-up').textContent = '↑ ' + fmtSpeed(s.tx_speed);
      $('f-rx').textContent = '↓ ' + fmtBytes(s.rx_bytes); $('f-tx').textContent = '↑ ' + fmtBytes(s.tx_bytes);
    }
    const showModes = !!(s.sub_url_set || s.enabled) && !offline;
    $('modes').hidden = !showModes;
    $('mode-gap').hidden = !showModes;
    if (!modeDlg.open) { $('mode-select').value = s.mode || 'rules'; $('mode-select').dataset.mode = s.mode || 'rules'; }
    $('f-updated').textContent = s.sub_url_set ? VM.when(s.last_refresh) : '-';
    $('udp-warn').hidden = !(s.phase === 'on' && s.udp === 'fail');
    $('setup-card').hidden = d.phase !== 'unconfigured';
    $('footer').textContent = s.version ? 'VMVVPN ' + s.version : '';
    const v6 = $('ipv6-label');
    if (v6) v6.title = s.ipv6_mode === 'block-auto' ? I18N.t('ipv6Auto') : I18N.t('ipv6Title');
    $('ver').textContent = s.version ? I18N.t('version') + ' ' + s.version : '';
    if (view === 'settings') { renderRulesInfo(); renderGeo(); }
  }

  function renderGeo() {
    const s = state || {};
    const upd = s.geo_updated && !String(s.geo_updated).startsWith('0001');
    let t = I18N.t('geoBase') + (upd ? I18N.t('geoUpdated') + VM.when(s.geo_updated) : I18N.t('geoBundled'));
    if (s.geo_error) t += I18N.t('geoErr');
    $('geo-line').textContent = t + '.';
  }

  async function poll() {
    try { state = await VM.api('GET', '/state'); offline = false; } catch (e) { offline = !!e.offline; }
    render();
  }

  // ---------- главная кнопка ----------
  $('power').addEventListener('click', async () => {
    const d = VM.describe(state, offline);
    try {
      if (d.action === 'settings') return show('settings');
      if (d.action === 'none') return;
      state = await VM.api('POST', '/enable', { on: d.action === 'on' });
      render();
    } catch (e) {
      if (e.status === 409) { VM.toast(e.message); show('settings'); } else VM.toast(e.message);
    }
  });
  // ---------- режим работы: выпадающий список с подтверждением ----------
  function modeInfo(mode) {
    if (mode === 'global') return { title: I18N.t('modeGlobalQ'), text: I18N.t('modeGlobalText') };
    return { title: I18N.t('modeDirectQ'), text: I18N.t('modeDirectText') };
  }
  let pendingMode = null;
  async function applyMode(mode) {
    if (state) state.mode = mode;
    $('mode-select').dataset.mode = mode;
    try {
      await VM.api('PUT', '/settings', { mode }, 20000);
      VM.toast({ rules: I18N.t('toastRules'), global: I18N.t('toastGlobal'), direct: I18N.t('toastDirect') }[mode]);
    } catch (e) { VM.toast(e.message); }
    await poll();
  }
  function cancelMode() {
    pendingMode = null;
    if (modeDlg.open) modeDlg.close();
    $('mode-select').value = (state && state.mode) || 'rules';
    $('mode-select').dataset.mode = $('mode-select').value;
  }
  $('mode-select').addEventListener('change', () => {
    const mode = $('mode-select').value;
    if (mode === 'rules') { applyMode('rules'); return; } // возврат к обычному режиму подтверждения не требует
    pendingMode = mode;
    const info = modeInfo(mode);
    $('mode-title').textContent = info.title; $('mode-title').dataset.mode = mode;
    $('mode-text').textContent = info.text;
    $('mode-back').textContent = I18N.t('modeBack');
    if (modeDlg.showModal) modeDlg.showModal(); else modeDlg.setAttribute('open', '');
    $('mode-cancel').focus(); // по умолчанию — «Отмена», чтобы случайное нажатие Enter ничего не меняло
  });
  $('mode-ok').addEventListener('click', () => { const m = pendingMode; pendingMode = null; modeDlg.close(); if (m) applyMode(m); });
  $('mode-cancel').addEventListener('click', cancelMode);
  modeDlg.addEventListener('cancel', (e) => { e.preventDefault(); cancelMode(); }); // Esc
  $('open-settings').addEventListener('click', () => show('settings'));
  $('setup-go').addEventListener('click', () => show('settings'));
  function leaveSettings() {
    useLang((loaded && loaded.language) || '');
    show('home');
  }
  $('back').addEventListener('click', leaveSettings);
  $('cancel').addEventListener('click', leaveSettings);

  // ---------- настройки ----------
  const MARK_KEY = { 'old-fp': 'markOld', 'synthetic-fp': 'markSynthetic', 'sni-ip': 'markSni', plain: 'markPlain' };
  const MARK_COLOR = { ok: '--ok', warn: '--warn', bad: '--err' };
  let serverPings = null;
  function rulesCounts(applied, approx, skipped, notNeeded) {
    let s = I18N.t('rulesApplied') + (applied || 0);
    if (approx > 0) s += I18N.t('rulesApprox') + approx;
    s += I18N.t('rulesSkipped') + (skipped || 0);
    if (notNeeded > 0) s += I18N.t('rulesIdle') + notNeeded;
    return s;
  }
  function markText(codes) {
    return (codes || []).map((c) => (MARK_KEY[c] ? I18N.t(MARK_KEY[c]) : '')).filter(Boolean).join(' ');
  }
  function serverOptionLabel(name) {
    if (!serverPings || !(name in serverPings)) return name;
    const ms = serverPings[name];
    return name + ' - ' + (ms > 0 ? ms + '\u00a0' + I18N.t('ms') : I18N.t('noReply'));
  }
  function paintOption(opt, mark) {
    if (!mark || !MARK_COLOR[mark.level]) return;
    opt.className = mark.level;
    const color = getComputedStyle(document.documentElement).getPropertyValue(MARK_COLOR[mark.level]).trim();
    if (color) opt.style.color = color;
    const text = markText(mark.codes);
    if (text) opt.title = text;
  }
  function fillServers(names, selected) {
    const sel = $('server');
    const profiles = (state && state.profiles) || [];
    sel.innerHTML = '';
    sel.add(new Option(I18N.t('auto'), ''));
    (names || []).forEach((n, i) => {
      const opt = new Option(serverOptionLabel(n), n);
      paintOption(opt, profiles[i]);
      sel.add(opt);
    });
    if (selected && !(names || []).includes(selected)) sel.add(new Option(selected + ' (' + I18N.t('noList') + ')', selected));
    sel.value = selected || '';
  }
  function setSelect(el, value) {
    const v = String(value);
    if (![...el.options].some((o) => o.value === v)) el.add(new Option(v + ' ' + I18N.t('min'), v));
    el.value = v;
  }

  // Пинг рядом с названием сервера (служба измеряет время соединения с каждым в обход туннеля).
  async function pingServers(killSwitch) {
    if (killSwitch) return;
    try {
      serverPings = await VM.api('POST', '/ping', {}, 20000);
      fillServers((state || {}).server_names, $('server').value);
    } catch (e) { /* без пинга список остаётся с именами */ }
  }

  async function loadSettings() {
    try {
      loaded = await VM.api('GET', '/settings');
      if (dirty) return;
      $('sub-url').value = loaded.subscription_url || '';
      $('rules-url').value = loaded.rules_url || '';
      setSelect($('sub-int'), loaded.refresh_minutes);
      $('udp').value = loaded.udp_mode || '';
      $('quic').checked = !!loaded.block_quic;
      $('ipv6').checked = loaded.ipv6 === 'block';
      $('kill').checked = !!loaded.kill_switch;
      $('notify').checked = !!loaded.notify;
      $('routelog').checked = !!loaded.route_log;
      $('lang').value = loaded.language || '';
      useLang(loaded.language || '');
      $('kill-hint').hidden = !loaded.kill_switch;
      fillServers((state || {}).server_names, loaded.preferred_server);
      pingServers(loaded.kill_switch);
      verdict('sub', null); verdict('rules', null);
      renderRulesInfo();
    } catch (e) { VM.toast(e.message); }
  }

  function verdict(kind, v) {
    verdicts[kind] = v;
    const el = $(kind + '-verdict');
    el.className = 'verdict' + (v ? ' ' + v.cls : '');
    el.innerHTML = v ? MARK[v.cls] + '<span></span>' : '';
    if (v) el.lastChild.textContent = v.text;
  }

  let checkSeq = { sub: 0, rules: 0 };
  async function check(kind) {
    const input = $(kind === 'sub' ? 'sub-url' : 'rules-url');
    const url = input.value.trim();
    const mySeq = ++checkSeq[kind];
    if (!url) { verdict(kind, kind === 'sub' ? { cls: 'bad', text: I18N.t('linkMissing') } : null); return; }
    verdict(kind, { cls: 'busy', text: I18N.t('checking') });
    try {
      const r = await VM.api('POST', '/check', { kind: kind === 'sub' ? 'subscription' : 'rules', url });
      if (mySeq !== checkSeq[kind]) return;
      verdict(kind, { cls: r.ok ? 'ok' : 'bad', text: r.message });
    } catch (e) {
      if (mySeq === checkSeq[kind]) verdict(kind, { cls: 'bad', text: e.message });
    }
  }

  async function paste(kind) {
    const input = $(kind === 'sub' ? 'sub-url' : 'rules-url');
    try {
      const t = (await navigator.clipboard.readText()).trim();
      if (!t) { verdict(kind, { cls: 'bad', text: I18N.t('clipEmpty') }); return; }
      input.value = t;
      VM.fixUrl(input);
      check(kind);
    } catch (e) {
      input.focus();
      verdict(kind, { cls: 'bad', text: I18N.t('clipFail') });
    }
  }
  $('sub-paste').addEventListener('click', () => paste('sub'));
  $('rules-paste').addEventListener('click', () => paste('rules'));
  ['sub-url', 'rules-url', 'sub-int', 'server', 'udp', 'quic', 'ipv6', 'kill', 'notify', 'routelog', 'lang'].forEach((id) => {
    $(id).addEventListener('input', () => { dirty = true; });
    $(id).addEventListener('change', () => { dirty = true; });
  });
  for (const kind of ['sub', 'rules']) {
    const input = $(kind === 'sub' ? 'sub-url' : 'rules-url');
    let t;
    input.addEventListener('input', () => { VM.fixUrl(input); clearTimeout(t); verdict(kind, null); t = setTimeout(() => check(kind), 900); });
    input.addEventListener('paste', () => { clearTimeout(t); setTimeout(() => { VM.fixUrl(input); check(kind); }, 50); });
    input.addEventListener('blur', () => VM.fixUrl(input));
  }

  function setSaveMsg(cls, text) {
    const el = $('save-msg');
    el.className = 'save-msg' + (cls ? ' ' + cls : '');
    el.textContent = text;
  }

  $('save').addEventListener('click', async () => {
    const btn = $('save');
    btn.disabled = true;
    setSaveMsg('', I18N.t('saving'));
    VM.fixUrl($('sub-url')); VM.fixUrl($('rules-url'));
    try {
      const body = {
        subscription_url: $('sub-url').value.trim(),
        rules_url: $('rules-url').value.trim(),
        refresh_minutes: parseInt($('sub-int').value, 10) || 360,
        rules_refresh_minutes: parseInt($('sub-int').value, 10) || 360,
        preferred_server: $('server').value,
        udp_mode: $('udp').value,
        block_quic: $('quic').checked,
        ipv6: $('ipv6').checked ? 'block' : 'proxy',
        kill_switch: $('kill').checked,
        notify: $('notify').checked,
        route_log: $('routelog').checked,
        language: $('lang').value,
      };
      await VM.api('PUT', '/settings', body, 20000);
      const back = await VM.api('GET', '/settings', null, 10000);
      if ((back.subscription_url || '') !== body.subscription_url || (back.rules_url || '') !== body.rules_url || (back.language || '') !== body.language) {
        throw new Error(I18N.t('saveFailMem'));
      }
      dirty = false;
      loaded = back;
      useLang(body.language);
      await poll();
      VM.toast(body.subscription_url ? I18N.t('savedOn') : I18N.t('saved'));
      // серверы и правила служба подтягивает сама сразу после сохранения (смена ссылки запускает обновление)
      show('home');
    } catch (e) {
      setSaveMsg('bad', I18N.t('notSaved') + e.message);
    } finally { btn.disabled = false; }
  });

  // ---------- обновление и правила ----------
  $('refresh').addEventListener('click', async () => {
    const btn = $('refresh'); const out = $('refresh-result');
    btn.disabled = true; out.hidden = false; out.textContent = I18N.t('refreshing');
    try {
      // сначала сохраняем ссылки, если их изменили
      await VM.api('PUT', '/settings', { subscription_url: $('sub-url').value.trim(), rules_url: $('rules-url').value.trim() }, 20000);
      const r = await VM.api('POST', '/refresh', {}, 240000);
      const lines = [];
      lines.push(r.sub_ok ? I18N.t('subLineOk') + r.servers : I18N.t('subLineBad') + (r.sub_error || I18N.t('unknown')));
      lines.push(r.geo_ok ? (r.geo_changed ? I18N.t('geoChanged') : I18N.t('geoFresh')) : I18N.t('geoBad') + (r.geo_error || I18N.t('unknown')));
      if (r.rules_set) lines.push(r.rules_ok ? I18N.t('rulesWord') + (typeof r.rules_applied === 'number' ? rulesCounts(r.rules_applied, r.rules_approx, r.rules_skipped, r.rules_not_needed) : I18N.t('rulesUpdated')) + (r.rules_changed ? I18N.t('rulesRestart') : I18N.t('rulesSame')) : r.rules_error);
      out.textContent = lines.join('\n');
      await poll();
    } catch (e) { out.textContent = e.message; } finally { btn.disabled = false; }
  });

  function renderRulesInfo() {
    const r = (state || {}).rules;
    const det = $('rules-details');
    if (!r || !r.url_set) { det.hidden = true; return; }
    det.hidden = false;
    const counts = (r.summary || r.active) ? rulesCounts(r.applied || 0, r.approx || 0, r.skipped || 0, r.not_needed || 0) : (r.last_error ? I18N.t('rulesNone') : I18N.t('rulesNotLoaded'));
    let sum = I18N.t('rulesWord') + counts;
    $('rules-summary').textContent = sum + (r.issues && r.issues.length ? I18N.t('rulesShow') : '');
    const ul = $('issues'); ul.innerHTML = '';
    const head = [];
    if (r.last_ok && !String(r.last_ok).startsWith('0001')) head.push(I18N.t('loadedAt') + VM.when(r.last_ok));
    if (r.last_error) head.push(r.last_error);
    (r.notes || []).forEach((n) => head.push(n));
    head.forEach((t) => { const li = document.createElement('li'); li.textContent = t; ul.appendChild(li); });
    (r.issues || []).forEach((i) => {
      const li = document.createElement('li');
      const b = document.createElement('b');
      b.textContent = (i.source ? I18N.t('listWord') : '') + I18N.t('lineWord') + i.line + ': ';
      li.appendChild(b);
      li.appendChild(document.createTextNode(i.text + ' - ' + i.reason + (i.kind === 'approx' ? I18N.t('approx') : i.kind === 'noop' ? I18N.t('noop') : '')));
      ul.appendChild(li);
    });
  }

  // ---------- журнал и диагностика ----------
  const dlg = $('log-dlg');
  let logFile = 'vmvvpn';
  async function loadLog() {
    $('log-text').textContent = I18N.t('logLoading');
    try {
      const q = '/log?lines=300' + (logFile === 'xray' ? '&file=xray' : '');
      $('log-text').textContent = (await VM.api('GET', q)) || I18N.t('logEmpty');
      const p = $('log-text'); p.scrollTop = p.scrollHeight;
    } catch (e) { $('log-text').textContent = e.message; }
  }
  let routesTimer = null;
  function pickTab(name) {
    logFile = name;
    $('tab-svc').setAttribute('aria-selected', String(name === 'vmvvpn'));
    $('tab-xray').setAttribute('aria-selected', String(name === 'xray'));
    $('tab-routes').setAttribute('aria-selected', String(name === 'routes'));
    const routes = name === 'routes';
    $('log-text').hidden = routes; $('routes-pane').hidden = !routes;
    $('log-copy').hidden = routes;
    clearInterval(routesTimer);
    if (routes) { loadRoutes(); routesTimer = setInterval(loadRoutes, 3000); } else loadLog();
  }
  function ago(iso) {
    const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    if (s < 60) return s + '\u00a0' + I18N.t('secAgo');
    if (s < 3600) return Math.round(s / 60) + '\u00a0' + I18N.t('minAgo');
    if (s < 86400) return Math.round(s / 3600) + '\u00a0' + I18N.t('hrAgo');
    return Math.round(s / 86400) + '\u00a0' + I18N.t('dayAgo');
  }
  function outLabel(kind) {
    return { proxy: I18N.t('viaVpn'), direct: I18N.t('direct'), block: I18N.t('blocked') }[kind] || kind;
  }
  async function loadRoutes() {
    try {
      const r = await VM.api('GET', '/routes?limit=300');
      const f = $('routes-filter').value.trim().toLowerCase();
      const body = $('routes-body'); body.innerHTML = '';
      $('routes-note').textContent = r.enabled ? I18N.t('routesOn') : I18N.t('routesOff');
      const items = (r.items || []).filter((e) => !f || e.host.includes(f));
      if (!items.length) {
        const tr = document.createElement('tr'); const td = document.createElement('td');
        td.colSpan = 4; td.className = 'routes-empty'; td.textContent = r.enabled ? I18N.t('routesEmpty') : '';
        tr.appendChild(td); body.appendChild(tr); return;
      }
      for (const e of items) {
        const tr = document.createElement('tr');
        const cells = [e.host + (e.port && e.port !== 443 ? ':' + e.port : ''), null, String(e.count), ago(e.last)];
        cells.forEach((t, i) => {
          const td = document.createElement('td');
          if (i === 1) { const s = document.createElement('span'); s.className = 'out ' + e.outbound; s.textContent = outLabel(e.outbound); td.appendChild(s); }
          else { td.textContent = t; if (i === 2) td.className = 'num'; }
          tr.appendChild(td);
        });
        body.appendChild(tr);
      }
    } catch (e) { $('routes-body').innerHTML = ''; $('routes-note').textContent = e.message; }
  }
  $('tab-routes').addEventListener('click', () => pickTab('routes'));
  $('routes-filter').addEventListener('input', loadRoutes);
  $('routes-clear').addEventListener('click', async () => {
    try { await VM.api('POST', '/routes/clear', {}); VM.toast(I18N.t('routesCleared')); loadRoutes(); } catch (e) { VM.toast(e.message); }
  });
  $('open-log').addEventListener('click', () => { if (dlg.showModal) dlg.showModal(); else dlg.setAttribute('open', ''); $('diag-msg').hidden = true; pickTab('vmvvpn'); });
  $('tab-svc').addEventListener('click', () => pickTab('vmvvpn'));
  $('tab-xray').addEventListener('click', () => pickTab('xray'));
  $('log-close').addEventListener('click', () => { clearInterval(routesTimer); dlg.close(); });
  dlg.addEventListener('close', () => clearInterval(routesTimer));
  $('log-refresh').addEventListener('click', () => (logFile === 'routes' ? loadRoutes() : loadLog()));
  $('log-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('log-text').textContent); VM.toast(I18N.t('copied')); } catch (e) { VM.toast(I18N.t('copyFail')); }
  });
  $('diag-save').addEventListener('click', async () => {
    const btn = $('diag-save'); const m = $('diag-msg');
    btn.disabled = true; m.hidden = false; m.className = 'diag-msg'; m.textContent = I18N.t('diagBusy');
    try {
      const r = await VM.api('POST', '/ui/diagnose', {}, 120000);
      m.className = 'diag-msg ok'; m.textContent = I18N.t('diagOk') + r.path + I18N.t('diagSend');
    } catch (e) { m.className = 'diag-msg bad'; m.textContent = I18N.t('diagFail') + e.message; }
    finally { btn.disabled = false; }
  });

  // ---------- проверка правил ----------
  const rdlg = $('rule-dlg');
  function explainOut(kind) {
    return { proxy: I18N.t('viaVpn'), direct: I18N.t('directBypass'), block: I18N.t('blocked') }[kind] || kind;
  }
  async function explain() {
    const input = $('rule-input').value.trim();
    const v = $('rule-verdict'); const t = $('rule-text');
    if (!input) { $('rule-input').focus(); return; }
    $('rule-go').disabled = true;
    v.hidden = false; v.dataset.out = ''; v.textContent = I18N.t('checking'); t.hidden = true;
    try {
      const r = await VM.api('POST', '/explain', { input }, 30000);
      v.dataset.out = r.outcome;
      v.textContent = explainOut(r.outcome);
      t.hidden = false; t.textContent = r.text;
    } catch (e) {
      v.dataset.out = 'error'; v.textContent = e.message; t.hidden = true;
    } finally { $('rule-go').disabled = false; }
  }
  $('explain-open').addEventListener('click', () => {
    if (rdlg.showModal) rdlg.showModal(); else rdlg.setAttribute('open', '');
    $('rule-input').focus();
  });
  $('rule-close').addEventListener('click', () => rdlg.close());
  $('rule-go').addEventListener('click', explain);
  $('rule-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); explain(); } });

  // ---------- размер текста ----------
  function bumpText(delta) {
    const cur = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--text-scale')) || 1;
    const next = Math.max(0.9, Math.min(1.8, Math.round((cur + delta) * 100) / 100));
    document.documentElement.style.setProperty('--text-scale', String(next));
    try { localStorage.setItem('vmvvpn.textScale', String(next)); } catch (e) { /* без сохранения */ }
  }
  $('text-bigger').addEventListener('click', () => bumpText(0.1));
  $('text-smaller').addEventListener('click', () => bumpText(-0.1));

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && view === 'settings' && !dlg.open && !rdlg.open && !modeDlg.open) leaveSettings();
  });
  $('lang').addEventListener('change', () => useLang($('lang').value));

  // ---------- старт ----------
  VM.loadEnv().then(async (env) => {
    sysLang = (env && env.uiLanguage) || 'en';
    let choice = '';
    try { choice = ((await VM.api('GET', '/settings')) || {}).language || ''; } catch (e) { /* язык Windows, пока настройки недоступны */ }
    useLang(choice);
    await poll();
    const want = VM.q.get('view');
    show(want === 'settings' || (state && !state.sub_url_set && !state.enabled && want !== 'home' && VM.q.get('state') == null) ? 'settings' : 'home');
    if (VM.q.get('log') === '1') { show('settings'); $('open-log').click(); }
    setInterval(() => { if (!document.hidden) poll(); }, 1500);
  });
})();
