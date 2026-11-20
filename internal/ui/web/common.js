// Общие функции окна и всплывающего окна VMVVPN. Без внешних библиотек.
(function () {
  'use strict';

  const q = new URLSearchParams(location.search);

  // Тема: по умолчанию следует системной (prefers-color-scheme); ?theme=dark|light — для проверки вёрстки.
  function applyTheme() {
    const forced = q.get('theme');
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const set = () => document.documentElement.setAttribute('data-theme', forced || (mq.matches ? 'dark' : 'light'));
    set();
    if (!forced && mq.addEventListener) mq.addEventListener('change', set); // переключение «на лету» (в браузере и в макете)
  }
  applyTheme();

  async function api(method, path, body, timeoutMs) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs || 15000);
    const opt = { method, credentials: 'same-origin', headers: {}, signal: ctl.signal };
    if (method !== 'GET') {
      opt.headers['X-VMVPN'] = '1';
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body || {});
    }
    let res;
    try {
      res = await fetch('/api' + path, opt);
    } catch (e) {
      clearTimeout(timer);
      const err = new Error(e && e.name === 'AbortError' ? 'Служба VMVVPN долго не отвечает' : 'Служба VMVVPN не отвечает');
      err.offline = true;
      throw err;
    }
    clearTimeout(timer);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && data.error) || 'Ошибка ' + res.status);
      err.status = res.status;
      if (res.status === 502 || res.status === 503) err.offline = true;
      throw err;
    }
    return data;
  }

  // Системные параметры: акцентный цвет, масштаб текста Windows.
  async function loadEnv() {
    try {
      const env = await api('GET', '/ui/env');
      const root = document.documentElement;
      // тема берётся из того же значения реестра, что и цвет рамки окна, — они всегда совпадают
      if (!q.get('theme') && typeof env.systemDark === 'boolean') root.setAttribute('data-theme', env.systemDark ? 'dark' : 'light');
      if (env.accent) {
        root.style.setProperty('--accent', env.accent);
        root.style.setProperty('--focus', env.accent);
        root.style.setProperty('--on-accent', env.onAccent || '#ffffff');
        // в тёмной теме светлый акцент: берём тот, что подсказал сервер
        if (env.accentDark && root.getAttribute('data-theme') === 'dark') {
          root.style.setProperty('--accent', env.accentDark);
          root.style.setProperty('--focus', env.accentDark);
          root.style.setProperty('--on-accent', env.onAccentDark || '#000000');
        }
      }
      let scale = parseFloat(localStorage.getItem('vmvvpn.textScale') || '');
      if (!(scale >= 0.8 && scale <= 2.5)) scale = env.textScale || 1;
      root.style.setProperty('--text-scale', String(scale));
      return env;
    } catch (e) {
      return {};
    }
  }

  const MONTHS = ['января', 'февраля', 'марта', 'апреля', 'мая', 'июня', 'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря'];
  function hhmm(d) { return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0'); }
  // «сегодня в 14:05», «вчера в 09:10», «12 ноября в 08:00»
  function when(iso) {
    if (!iso || iso.startsWith('0001')) return 'ещё не обновлялось';
    const d = new Date(iso);
    if (isNaN(d)) return '—';
    const now = new Date();
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diff = Math.round((day(now) - day(d)) / 86400000);
    if (diff === 0) return 'сегодня в ' + hhmm(d);
    if (diff === 1) return 'вчера в ' + hhmm(d);
    return d.getDate() + ' ' + MONTHS[d.getMonth()] + ' в ' + hhmm(d);
  }

  // Описание состояния словами для родителей.
  function describe(st, offline) {
    if (offline) {
      return { phase: 'error', title: 'Нет связи со службой', sub: 'Подождите минуту. Если не помогло — перезагрузите компьютер.', action: 'none' };
    }
    if (!st) return { phase: 'connecting', title: 'Загрузка…', sub: '', action: 'none' };
    if (!st.sub_url_set && !st.enabled) {
      return { phase: 'unconfigured', title: 'Нужна настройка', sub: 'Вставьте ссылку на подписку в настройках.', action: 'settings' };
    }
    switch (st.phase) {
      case 'on': return { phase: 'on', title: 'Защита включена', sub: 'Весь интернет идёт через VPN.', action: 'off' };
      case 'connecting':
        if ((st.attempts || 0) > 0) return { phase: 'connecting', title: 'Нет соединения, пробую другой сервер…', sub: 'Это может занять около минуты.', action: 'off' };
        return { phase: 'connecting', title: 'Подключаюсь…', sub: 'Подождите несколько секунд.', action: 'off' };
      case 'error': return { phase: 'error', title: 'Не получается подключиться', sub: friendlyError(st.last_error), action: 'on' };
      default: return { phase: 'off', title: 'Отключено', sub: 'Нажмите кнопку, чтобы включить защиту.', action: 'on' };
    }
  }

  function friendlyError(e) {
    if (!e) return 'Проверьте ссылки в настройках.';
    return e.charAt(0).toUpperCase() + e.slice(1) + (/[.!?]$/.test(e) ? '' : '.');
  }

  const POWER_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v8.5"/><path d="M7.2 6.3a8 8 0 1 0 9.6 0"/></svg>';
  const LOGO_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 21 5.4v6.1c0 5.2-3.7 9.3-9 10.5-5.3-1.2-9-5.300-9-10.500V5.4z" fill="var(--accent)"/><path d="m8 9.300 4 7 4-7" fill="none" stroke="var(--on-accent)" stroke-width="2.200" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function toast(text) {
    let t = document.getElementById('toast');
    if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; t.setAttribute('role', 'status'); document.body.appendChild(t); }
    t.textContent = text; t.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { t.hidden = true; }, 3200);
  }

  // Тема Windows на лету: раз в 3 секунды спрашиваем у процесса значок и перекрашиваем страницу.
  if (!q.get('theme')) {
    setInterval(async () => {
      try {
        const env = await api('GET', '/ui/env');
        if (typeof env.systemDark === 'boolean') {
          const want = env.systemDark ? 'dark' : 'light';
          const root = document.documentElement;
          if (root.getAttribute('data-theme') !== want) { root.setAttribute('data-theme', want); loadEnv(); }
        }
      } catch (e) { /* без связи тема остаётся прежней */ }
    }, 3000);
  }

  // Автоподстановка https://: пользователь начал вводить адрес вручную без схемы.
  // Пока он набирает саму схему («h», «http», «https:/») или уже ввёл свою («ftp://»), ничего не трогаем.
  function fixUrl(el) {
    const v = el.value;
    const t = v.replace(/^\s+/, '');
    if (!t) return;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return;
    const lt = t.toLowerCase();
    if ('http://'.startsWith(lt) || 'https://'.startsWith(lt)) return; // человек набирает схему сам
    const pos = el.selectionStart;
    el.value = 'https://' + t;
    if (typeof pos === 'number') {
      const p = Math.max(0, pos - (v.length - t.length)) + 8;
      try { el.setSelectionRange(p, p); } catch (e) { /* поле без выделения */ }
    }
  }

  window.VM = { q, api, fixUrl, loadEnv, when, describe, POWER_SVG, LOGO_SVG, toast };
})();
