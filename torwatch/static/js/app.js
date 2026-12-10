/* TorWatch — JavaScript puro, sem dependências externas (compatível com CSP script-src 'self'). */
(function () {
  "use strict";
  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  var csrf = csrfMeta ? csrfMeta.getAttribute("content") : "";

  function $(id) { return document.getElementById(id); }
  function text(id, value) { var el = $(id); if (el) el.textContent = value; }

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

  var STATE_LABEL = { connected: "Conectado", bootstrapping: "Conectando", offline: "Offline" };

  function renderTor(s) {
    var pill = $("tor-pill");
    if (pill) { pill.setAttribute("data-state", s.state); pill.title = "Tor: " + (STATE_LABEL[s.state] || s.state); }
    var card = $("tor-card");
    if (!card) return;
    card.setAttribute("data-state", s.state);
    var st = $("tor-state");
    st.textContent = STATE_LABEL[s.state] || s.state;
    st.className = "badge " + s.state;
    $("tor-progress").style.width = (s.bootstrap || 0) + "%";
    text("tor-summary", s.control ? (s.bootstrap + "% · " + (s.bootstrap_summary || "")) : "ControlPort inacessível");
    text("tor-service", s.service);
    text("tor-version", s.version || "—");
    text("tor-socks", "127.0.0.1:" + s.socks_port + (s.socks_open ? " · aberta" : " · fechada"));
    text("tor-circ-count", s.control ? String(s.circuit_count || 0) : "—");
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
    if (nn) nn.disabled = !s.control;
  }

  function pollTor() {
    fetch("/api/tor/status", { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { if (r.status === 401) { window.location = "/login"; } return r.json(); })
      .then(renderTor)
      .catch(function () { renderTor({ state: "offline", control: false, socks_port: 9050, service: "?" }); });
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

  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-tor-action]");
    if (!btn) return;
    var confirmMsg = btn.getAttribute("data-confirm");
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    var action = btn.getAttribute("data-tor-action");
    var url = action === "newnym" ? "/api/tor/newnym" : "/api/tor/service/" + action;
    btn.disabled = true;
    text("tor-msg", "Executando…");
    fetch(url, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf, Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (d) { text("tor-msg", d.message || (d.ok ? "OK" : "Falha")); })
      .catch(function () { text("tor-msg", "Falha de comunicação."); })
      .finally(function () { btn.disabled = false; setTimeout(pollTor, 1500); });
  });

  if ($("tor-pill")) {
    pollTor();
    setInterval(pollTor, 10000);
    setInterval(pollStats, 30000);
  }
})();
