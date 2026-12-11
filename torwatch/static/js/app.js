/* TorWatch — JavaScript puro, sem dependências externas (compatível com CSP script-src 'self'). */
(function () {
  "use strict";
  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  var csrf = csrfMeta ? csrfMeta.getAttribute("content") : "";

  function $(id) { return document.getElementById(id); }
  function text(id, value) { var el = $(id); if (el) el.textContent = value; }

  // Menu recolhível (celular/tablet)
  document.addEventListener("click", function (ev) {
    var tg = ev.target.closest("[data-nav-toggle]");
    if (!tg) return;
    var wrap = $("nav-wrap");
    var open = !wrap.classList.contains("open");
    wrap.classList.toggle("open", open);
    tg.classList.toggle("open", open);
    tg.setAttribute("aria-expanded", open ? "true" : "false");
  });

  // Tabelas largas rolam horizontalmente dentro de um contêiner
  Array.prototype.forEach.call(document.querySelectorAll("table.table"), function (t) {
    if (t.parentNode.classList.contains("table-wrap")) return;
    var w = document.createElement("div");
    w.className = "table-wrap";
    t.parentNode.insertBefore(w, t);
    w.appendChild(t);
  });

  // Confirmação em formulários/botões marcados com data-confirm
  document.addEventListener("submit", function (ev) {
    var msg = ev.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });

  // Copiar para a área de transferência
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-copy]");
    if (!btn || !navigator.clipboard) return;
    navigator.clipboard.writeText(btn.getAttribute("data-copy")).then(function () {
      var old = btn.textContent; btn.textContent = "copiado"; setTimeout(function () { btn.textContent = old; }, 1200);
    });
  });

  var STATE_LABEL = { connected: "Conectado", bootstrapping: "Conectando", stopped: "Parado", offline: "Offline" };
  var fastUntil = 0;      // polling rápido após uma ação ou durante o bootstrap
  var pollTimer = null;
  var lastState = null;

  function fmtBytes(n) {
    if (n == null) return "—";
    var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + " " + u[i];
  }
  function fmtUptime(s) {
    if (s == null) return "—";
    var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "min";
  }
  function flag(cc) {
    if (!cc || cc.length !== 2) return "";
    return String.fromCodePoint.apply(null, cc.toUpperCase().split("").map(function (c) { return 127397 + c.charCodeAt(0); })) + " ";
  }
  function geo(o) {
    if (!o) return "—";
    var parts = [o.city, o.region].filter(Boolean).join(", ");
    var cc = o.country || "";
    return (flag(cc) + [parts, cc].filter(Boolean).join(" · ")) || "—";
  }
  function relay(r) {
    if (!r) return "—";
    return flag(r.country) + r.nickname + (r.address ? " (" + r.address + ")" : "");
  }

  function renderTor(s) {
    var pill = $("tor-pill");
    if (pill) { pill.setAttribute("data-state", s.state); pill.title = "Tor: " + (STATE_LABEL[s.state] || s.state); }
    var card = $("tor-card");
    if (!card) return;
    card.setAttribute("data-state", s.state);
    var st = $("tor-state");
    st.textContent = STATE_LABEL[s.state] || s.state;
    st.className = "badge " + s.state;
    var bar = $("tor-progress");
    var waitingControl = s.state === "bootstrapping" && !s.control;
    bar.classList.toggle("indeterminate", waitingControl);
    bar.style.width = (s.state === "stopped" ? 0 : (s.bootstrap || 0)) + "%";
    var summary;
    if (s.state === "stopped") summary = "Serviço parado.";
    else if (waitingControl) summary = "Iniciando o daemon…";
    else if (s.control) summary = s.bootstrap + "% · " + (s.bootstrap_phase || s.bootstrap_summary || "");
    else summary = "ControlPort inacessível";
    text("tor-summary", summary);
    text("tor-service", s.service);
    text("tor-version", s.version || "—");
    text("tor-socks", "127.0.0.1:" + s.socks_port + (s.socks_open ? " · aberta" : " · fechada"));
    text("tor-circ-count", s.control ? String(s.circuit_count || 0) : "—");
    text("tor-uptime", fmtUptime(s.uptime));
    text("tor-traffic", s.traffic_read == null ? "—" : "↓ " + fmtBytes(s.traffic_read) + "  ↑ " + fmtBytes(s.traffic_written));
    text("tor-exit-relay", relay(s.exit_relay));
    text("tor-guard-relay", relay(s.guard_relay));
    var ul = $("tor-circuits");
    ul.textContent = "";
    (s.circuits || []).forEach(function (c) {
      var li = document.createElement("li");
      li.textContent = "#" + c.id + " " + (c.purpose || "") + ": " + c.path.join(" → ");
      ul.appendChild(li);
    });
    var err = $("tor-error");
    if (s.error && s.state === "offline") { err.hidden = false; err.textContent = s.error; } else { err.hidden = true; }
    var nn = card.querySelector('[data-tor-action="newnym"]');
    if (nn) nn.disabled = s.state !== "connected";
    if (s.state === "bootstrapping") fastUntil = Math.max(fastUntil, Date.now() + 5000);
    if (s.state === "connected" && lastState && lastState !== "connected") loadDetails(true);
    lastState = s.state;
  }

  var detailsTimer = null, detailsTries = 0;

  function renderDetails(d) {
    var e = d.exit || {}, v = d.server || {};
    text("tor-exit-ip", e.ip ? e.ip + (e.is_tor === false ? " (não é Tor!)" : "") : "—");
    text("tor-exit-geo", e.ip ? geo(e) : "—");
    text("tor-exit-org", e.org || "—");
    text("srv-ip", v.ip || "—");
    text("srv-geo", v.ip ? geo(v) : "—");
    text("srv-org", v.org || "—");
    var note = e.error || v.error || (e.checked_at && e.ip ? "IP de saída verificado às " +
      new Date(e.checked_at * 1000).toLocaleTimeString() + ". Cada site .onion/destino pode usar outro circuito." : "");
    if (d.pending) note = e.ip ? "Atualizando em segundo plano…" : "Consultando IP de saída pela rede Tor (pode levar até 1 min)…";
    text("tor-exit-note", note);
    clearTimeout(detailsTimer);
    if (d.pending && detailsTries < 40) {
      detailsTries++;
      detailsTimer = setTimeout(function () { loadDetails(false, true); }, 4000);
    }
  }

  function loadDetails(refresh, polling) {
    if (!$("tor-exit-ip")) return;
    if (!polling) detailsTries = 0;
    fetch("/api/tor/details" + (refresh ? "?refresh=1" : ""), { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(renderDetails)
      .catch(function () { text("tor-exit-note", "Não foi possível obter os dados de saída agora."); });
  }

  function pollTor() {
    clearTimeout(pollTimer);
    fetch("/api/tor/status", { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { if (r.status === 401) { window.location = "/login"; } return r.json(); })
      .then(renderTor)
      .catch(function () { /* falha transitória: mantém o último estado e tenta de novo */ })
      .finally(function () { pollTimer = setTimeout(pollTor, Date.now() < fastUntil ? 1500 : 10000); });
  }

  function pollStats() {
    if (!document.querySelector("[data-stat]")) return;
    fetch("/api/stats", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (d) {
      Object.keys(d.stats || {}).forEach(function (k) {
        var el = document.querySelector('[data-stat="' + k + '"]');
        if (el) el.textContent = d.stats[k];
      });
    }).catch(function () {});
  }

  function setMsg(msg, ok) {
    var el = $("tor-msg");
    if (!el) return;
    el.textContent = msg;
    el.className = "small " + (ok === false ? "msg-err" : ok ? "msg-ok" : "");
  }

  document.addEventListener("click", function (ev) {
    var ref = ev.target.closest("[data-tor-refresh]");
    if (ref) { loadDetails(true); return; }
    var btn = ev.target.closest("[data-tor-action]");
    if (!btn) return;
    var confirmMsg = btn.getAttribute("data-confirm");
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    var action = btn.getAttribute("data-tor-action");
    var url = action === "newnym" ? "/api/tor/newnym" : "/api/tor/service/" + action;
    btn.disabled = true;
    setMsg("Executando…");
    fastUntil = Date.now() + 90000;
    fetch(url, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf, Accept: "application/json" } })
      .then(function (r) {
        return r.text().then(function (body) {
          var d = null;
          try { d = JSON.parse(body); } catch (e) { /* resposta não-JSON (proxy/timeout) */ }
          if (d) setMsg(d.message || (d.ok ? "OK" : "Falha"), !!d.ok);
          else setMsg("Comando enviado (HTTP " + r.status + "); acompanhando o status…");
        });
      })
      .catch(function () { setMsg("Comando enviado; acompanhando o status…"); })
      .finally(function () {
        btn.disabled = false;
        pollTor();
        if (action === "newnym") setTimeout(function () { loadDetails(true); }, 3000);
      });
  });

  if ($("tor-pill")) {
    pollTor();
    setInterval(pollStats, 30000);
    if ($("tor-exit-ip")) { loadDetails(false); setInterval(function () { loadDetails(false); }, 300000); }
  }

  // Barra de progresso do "Reaplicar no acervo" (watchlist)
  (function () {
    var box = $("rescan");
    if (!box) return;
    var sawRunning = false;
    function poll() {
      fetch("/api/watchlist/rescan", { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d || (!d.running && !d.finished_at)) { box.hidden = true; return; }
          var recent = d.finished_at && (Date.now() / 1000 - d.finished_at) < 120;
          if (!d.running && !recent && !sawRunning) { box.hidden = true; return; }
          box.hidden = false;
          var total = d.total || 0, done = d.done || 0;
          var pct = total ? Math.min(100, Math.round(done * 100 / total)) : (d.running ? 0 : 100);
          $("rescan-bar").style.width = pct + "%";
          text("rescan-count", done.toLocaleString("pt-BR") + " / " + total.toLocaleString("pt-BR") + " páginas · " + pct + "%");
          if (d.running) {
            sawRunning = true;
            text("rescan-title", "Reprocessando o acervo…");
            text("rescan-note", (d.alerts || 0) + " alerta(s) novo(s) até agora.");
            setTimeout(poll, 1500);
          } else {
            text("rescan-title", d.error ? "Reprocessamento interrompido" : "Reprocessamento concluído");
            text("rescan-note", d.error || ((d.alerts || 0) + " alerta(s) novo(s) em " + done.toLocaleString("pt-BR") + " páginas."));
            if (sawRunning) setTimeout(function () { window.location.reload(); }, 1500);
          }
        })
        .catch(function () { setTimeout(poll, 5000); });
    }
    poll();
  })();
})();
