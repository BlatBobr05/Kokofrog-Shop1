// Мост Black Shop: база данных и платформенные функции.
// В Telegram / на обычном хостинге (Render) запросы к базе уходят
// на наш Rust-сервер (/api/db). На платформе-превью (в iframe) сначала
// пробуем родной window.lingguang, при таймауте переключаемся на сервер.
(function () {
  function serverCall(kind, req) {
    return fetch("/api/db", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind: kind, sql: req.sql, binds: req.binds || [] })
    }).then(function (res) { return res.json(); });
  }

  var inIframe = false;
  try { inIframe = window.parent !== window; } catch (e) { inIframe = true; }

  window.lingguang = window.lingguang || {};
  var lg = window.lingguang;

  function tg() { return window.Telegram && window.Telegram.WebApp; }

  // --- База данных ---
  if (!inIframe) {
    // Страница открыта напрямую (Telegram, Render, локально) — сразу сервер.
    lg.db = {
      __serverFallback: true,
      query: function (req) { return serverCall("query", req); },
      execute: function (req) { return serverCall("execute", req); }
    };
  } else if (lg.db && lg.db.query && lg.db.execute && !lg.db.__serverFallback) {
    // Платформа отвечает — оборачиваем с fallback-таймером.
    var db = lg.db;
    var mode = "auto";
    function wrap(kind, orig) {
      return function (req) {
        if (mode === "server") return serverCall(kind, req);
        return new Promise(function (resolve, reject) {
          var settled = false;
          var timer = setTimeout(function () {
            if (settled) return;
            settled = true;
            mode = "server";
            serverCall(kind, req).then(resolve, reject);
          }, 1500);
          orig(req).then(function (v) {
            if (settled) return;
            settled = true; clearTimeout(timer); resolve(v);
          }, function (e) {
            if (settled) return;
            settled = true; clearTimeout(timer); reject(e);
          });
        });
      };
    }
    db.__serverFallback = true;
    db.query = wrap("query", db.query.bind(db));
    db.execute = wrap("execute", db.execute.bind(db));
  }

  // --- Платформенные функции: локальные реализации без зависаний ---
  if (!inIframe || !lg.vibrate) {
    lg.vibrate = function (p) {
      try {
        var t = tg();
        if (t && t.HapticFeedback) {
          var style = (p && p.mode) === "long" ? "heavy" : "light";
          t.HapticFeedback.impactOccurred(style);
        }
      } catch (e) {}
      return Promise.resolve();
    };
  }
  if (!inIframe || !lg.alert) {
    lg.alert = function (msg) {
      try {
        var t = tg();
        if (t && t.showAlert) { t.showAlert(String(msg)); return Promise.resolve(); }
      } catch (e) {}
      try { alert(msg); } catch (e) {}
      return Promise.resolve();
    };
  }
  if (!inIframe || !lg.navigate) {
    lg.navigate = {
      to: function (o) {
        try { if (o && o.url) window.open(o.url, "_blank"); } catch (e) {}
        return Promise.resolve();
      }
    };
  }
  if (!inIframe || !lg.saveFile) {
    lg.saveFile = function (p) {
      try {
        var data = p && p.data;
        var name = (p && p.fileName) || "file.txt";
        var blob = data instanceof Blob
          ? data
          : new Blob([typeof data === "string" ? data : JSON.stringify(data)], { type: "text/plain" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url; a.download = name;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 3000);
        return Promise.resolve();
      } catch (e) { return Promise.reject(e); }
    };
  }
  if (!inIframe || !lg.monitor) lg.monitor = { event: function () { return Promise.resolve(); } };
  if (!inIframe || !lg.canIUse) lg.canIUse = function () { return false; };
})();
