(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  $('logo').innerHTML = VM.LOGO_SVG;
  $('power').innerHTML = VM.POWER_SVG;
  let last = null;

  function render(st, offline) {
    last = st;
    const d = VM.describe(st, offline);
    $('power').dataset.phase = d.phase;
    $('power').setAttribute('aria-pressed', String(d.phase === 'on' || d.phase === 'connecting'));
    $('power').setAttribute('aria-label', d.action === 'off' ? 'Выключить защиту' : d.action === 'on' ? 'Включить защиту' : 'Настройки');
    $('power-wrap').classList.toggle('busy', d.phase === 'connecting');
    $('status').dataset.phase = d.phase;
    $('status').textContent = d.title;
    $('substatus').textContent = d.sub;
    const server = st && st.server ? st.server : '';
    $('server').textContent = server ? 'Сервер: ' + server : (st && st.sub_url_set ? 'Сервер выберется автоматически' : '');
  }

  async function tick() {
    try { render(await VM.api('GET', '/state'), false); } catch (e) { render(null, true); }
  }

  $('power').addEventListener('click', async () => {
    const d = VM.describe(last, false);
    try {
      if (d.action === 'settings') { await VM.api('POST', '/ui/open-main', { settings: true }); closeSelf(); return; }
      if (d.action === 'none') return;
      render(await VM.api('POST', '/enable', { on: d.action === 'on' }), false);
    } catch (e) { VM.toast(e.message); }
  });
  $('open-main').addEventListener('click', async () => {
    try { await VM.api('POST', '/ui/open-main', {}); } catch (e) { /* окно откроется и без ответа */ }
    closeSelf();
  });
  function closeSelf() { if (window.vmvvpnClose) window.vmvvpnClose(); }
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSelf(); });

  // Окно живёт скрытым постоянно: пока оно не на экране, состояние не опрашиваем.
  // При показе обновляемся сразу (хозяин окна вызывает vmvvpnRefresh, а браузер шлёт visibilitychange).
  window.vmvvpnRefresh = tick;
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
  VM.loadEnv().then(() => { tick(); setInterval(() => { if (!document.hidden) tick(); }, 1500); });
  if (VM.q.get('state')) { /* макет: состояние задаёт заглушка по параметру state */ }
})();
