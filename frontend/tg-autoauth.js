// Black Shop — авто-вход через Telegram
// Если магазин открыт в Telegram и сессии ещё нет, создаём/находим аккаунт
// по initData и сразу входим под ним (роль выдаётся по логину на сервере).
(function () {
  try {
    var tg = window.Telegram && window.Telegram.WebApp;
    var u = tg && tg.initDataUnsafe && tg.initDataUnsafe.user;
    if (!u || !u.username) return;
    if (localStorage.getItem('bs_session_login')) return;

    var initData = (tg.initData && String(tg.initData)) || '';
    if (!initData) return;

    fetch('/api/tg-auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ initData: initData }),
    })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (res && res.success && res.user && res.user.login) {
          localStorage.setItem('bs_session_login', res.user.login);
          localStorage.setItem('bs_session_user', JSON.stringify(res.user));
          location.reload();
        }
      })
      .catch(function () { /* тихо: можно войти вручную */ });
  } catch (e) { /* игнорируем */ }
})();
