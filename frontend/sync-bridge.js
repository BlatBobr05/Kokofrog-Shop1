// Синхронизация личных настроек (аватарка, баннер, тема и т.д.)
// между устройствами через Rust-сервер.
// Подключается после lingguang-shim.js и до основного бандла.
(function () {
  var KEYS = [
    "bs_avatar", "bs_banner", "bs_theme", "bs_sound_enabled",
    "bs_shop_settings", "bs_promo_codes", "bs_panel_mode", "bs_recent_products"
  ];

  function initData() {
    return (window.BlackShopTG && window.BlackShopTG.initData) || "";
  }

  function userKey() {
    try {
      var t = window.Telegram && window.Telegram.WebApp;
      var u = t && t.initDataUnsafe && t.initDataUnsafe.user;
      if (u && u.id) return "tg:" + u.id;
    } catch (e) {}
    var d = null;
    try { d = localStorage.getItem("bs_device_id"); } catch (e) {}
    if (!d) {
      d = "dev:" + Math.random().toString(36).slice(2) + Date.now().toString(36);
      try { localStorage.setItem("bs_device_id", d); } catch (e) {}
    }
    return d;
  }

  var KEY = userKey();

  function snapshot() {
    var o = {};
    KEYS.forEach(function (k) {
      try {
        var v = localStorage.getItem(k);
        if (v != null) o[k] = v;
      } catch (e) {}
    });
    return o;
  }

  var timer = null;
  function push() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(function () {
      timer = null;
      try {
        fetch("/api/sync", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ key: KEY, data: snapshot(), init_data: initData() })
        }).catch(function () {});
      } catch (e) {}
    }, 800);
  }

  // Восстановление при загрузке: сервер — источник истины.
  try {
    fetch(
      "/api/sync?key=" + encodeURIComponent(KEY) + "&init_data=" + encodeURIComponent(initData())
    )
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (res && res.success && res.data && typeof res.data === "object") {
          var remote = res.data;
          var local = snapshot();
          var changed = false;
          Object.keys(remote).forEach(function (k) {
            if (
              KEYS.indexOf(k) >= 0 &&
              remote[k] != null &&
              remote[k] !== local[k]
            ) {
              try {
                localStorage.setItem(k, remote[k]);
                changed = true;
              } catch (e) {}
            }
          });
          if (changed) location.reload();
        }
      })
      .catch(function () {});
  } catch (e) {}

  // Отправка изменений.
  try {
    var origSet = Storage.prototype.setItem;
    var origDel = Storage.prototype.removeItem;
    Storage.prototype.setItem = function (k, v) {
      origSet.call(this, k, v);
      if (KEYS.indexOf(String(k)) >= 0) push();
    };
    Storage.prototype.removeItem = function (k) {
      origDel.call(this, k);
      if (KEYS.indexOf(String(k)) >= 0) push();
    };
  } catch (e) {}

  window.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") push();
  });
})();
