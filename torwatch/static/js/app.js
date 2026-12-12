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

  // ------------------------------------------------------------------
  // Tela Logs
  // ------------------------------------------------------------------
  (function () {
    if (!document.querySelector("[data-logs]")) return;
    var SRC = { crawler: "Crawler", tor: "Tor", i2p: "I2P", connector: "Conectores", watchlist: "Watchlist", web: "Painel web", system: "Sistema" };
    var LVL = { info: "info", warning: "aviso", error: "erro" };
    var tbody = $("log-rows"), MAX_ROWS = 600;
    var st = { source: "", level: "", worker: "", q: "", newest: 0, oldest: 0, live: true, pending: [], timer: null, seq: 0 };

    function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
    function fmtTime(iso) {
      var d = new Date(iso), now = new Date();
      var t = d.toLocaleTimeString("pt-BR", { hour12: false });
      return d.toDateString() === now.toDateString() ? t : d.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" }) + " " + t;
    }
    function params(extra) {
      var p = new URLSearchParams();
      if (st.source) p.set("source", st.source);
      if (st.level) p.set("level", st.level);
      if (st.worker) p.set("worker", st.worker);
      if (st.q) p.set("q", st.q);
      Object.keys(extra || {}).forEach(function (k) { p.set(k, extra[k]); });
      return p.toString();
    }
    function getJSON(url) {
      return fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { if (r.status === 401) { window.location = "/login"; } return r.json(); });
    }

    function buildRow(r) {
      var tr = el("tr", "lv-" + r.level);
      tr.dataset.id = r.id;
      var tdT = el("td", "log-time", fmtTime(r.ts)); tdT.title = new Date(r.ts).toLocaleString("pt-BR");
      var tdL = el("td"); tdL.appendChild(el("span", "lvl lvl-" + r.level, LVL[r.level] || r.level));
      var tdS = el("td"); tdS.appendChild(el("span", "src src-" + r.source, SRC[r.source] || r.source));
      var tdP = el("td", "log-proc hide-sm", r.worker); tdP.title = r.worker;
      var tdM = el("td", "log-msg", r.message);
      tr.appendChild(tdT); tr.appendChild(tdL); tr.appendChild(tdS); tr.appendChild(tdP); tr.appendChild(tdM);
      if (r.details) {
        tr.classList.add("has-details");
        tdM.appendChild(el("span", "more", "▸ detalhes"));
        tr.addEventListener("click", function () {
          var next = tr.nextSibling;
          if (next && next.classList && next.classList.contains("log-details")) { next.remove(); return; }
          var d = el("tr", "log-details"), td = el("td"); td.colSpan = 5;
          var tb = r.details.traceback; var copy = Object.assign({}, r.details); delete copy.traceback;
          var pre = el("pre", null, (Object.keys(copy).length ? JSON.stringify(copy, null, 2) : "") + (tb ? "\n" + tb : ""));
          td.appendChild(pre); d.appendChild(td); tr.parentNode.insertBefore(d, tr.nextSibling);
        });
      }
      return tr;
    }
    function trim() {
      while (tbody.rows.length > MAX_ROWS) tbody.deleteRow(tbody.rows.length - 1);
      var ids = tbody.querySelectorAll("tr[data-id]");
      if (ids.length) st.oldest = +ids[ids.length - 1].dataset.id;
    }
    function prepend(rows, fresh) {
      for (var i = rows.length - 1; i >= 0; i--) {
        var tr = buildRow(rows[i]);
        if (fresh) tr.classList.add("fresh");
        tbody.insertBefore(tr, tbody.firstChild);
      }
      if (rows.length) st.newest = Math.max(st.newest, rows[0].id);
      trim();
    }
    function setStatus() {
      text("log-status", (st.live ? "Ao vivo · " : "Pausado · ") + "atualizado às " + new Date().toLocaleTimeString("pt-BR", { hour12: false }));
    }
    function showPending() {
      var b = $("log-new");
      if (!st.pending.length) { b.hidden = true; return; }
      b.hidden = false;
      b.textContent = st.pending.length + " evento(s) novo(s) · mostrar";
    }

    function summary(d) {
      var s = d.summary; if (!s) return;
      text("sum-errors", s.errors_1h); text("sum-warnings", s.warnings_1h);
      text("sum-events", (s.events_24h || 0).toLocaleString("pt-BR")); text("sum-discovered", s.discovered_24h);
      var list = $("log-top-list"); list.textContent = "";
      (s.top || []).forEach(function (t) {
        var li = el("li");
        li.appendChild(el("span", "badge", t.count + "×")); li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "src src-" + t.source, SRC[t.source] || t.source)); li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "log-top-msg", t.message));
        li.title = "Filtrar por esta falha";
        li.addEventListener("click", function () {
          var words = t.message.split("…")[0].trim().slice(0, 60);
          $("log-q").value = words; st.q = words; st.level = "warning"; $("log-level").value = "warning"; reload();
        });
        list.appendChild(li);
      });
      $("log-top").hidden = !(s.top || []).length;
      var sel = $("log-worker"), cur = sel.value;
      while (sel.options.length > 1) sel.remove(1);
      (d.workers || []).forEach(function (w) { var o = el("option", null, w); o.value = w; sel.appendChild(o); });
      sel.value = cur;
    }

    function reload() {
      var seq = ++st.seq;
      st.loading = true;
      st.newest = 0; st.oldest = 0; st.pending = []; showPending();
      tbody.textContent = "";
      var tr = el("tr"), td = el("td", "muted", "Carregando…"); td.colSpan = 5; tr.appendChild(td); tbody.appendChild(tr);
      getJSON("/api/logs/events?" + params({ summary: "1", limit: 200 })).then(function (d) {
        if (seq !== st.seq) return;
        tbody.textContent = "";
        if (!d.rows.length) {
          var r = el("tr"), c = el("td", "muted", "Nenhum evento com estes filtros."); c.colSpan = 5; r.appendChild(c); tbody.appendChild(r);
        }
        prepend(d.rows, false);
        summary(d);
        $("log-more").hidden = d.rows.length < 200;
        setStatus();
      }).catch(function () { text("log-status", "Falha ao carregar os eventos."); })
        .finally(function () { if (seq === st.seq) st.loading = false; });
    }

    function tick() {
      clearTimeout(st.timer);
      if (st.loading) { st.timer = setTimeout(tick, 1000); return; }
      var seq = st.seq, polls = (tick.n = (tick.n || 0) + 1);
      getJSON("/api/logs/events?" + params({ after: st.newest || 0, limit: 200, summary: polls % 5 === 0 ? "1" : "0" }))
        .then(function (d) {
          if (seq !== st.seq) return;
          summary(d);
          if (d.rows.length) {
            if (!st.newest && tbody.querySelector("td.muted")) tbody.textContent = "";
            if (st.live) prepend(d.rows, true);
            else { st.pending = d.rows.concat(st.pending); st.newest = Math.max(st.newest, d.rows[0].id); showPending(); }
          }
          setStatus();
        })
        .catch(function () {})
        .finally(function () { st.timer = setTimeout(tick, 3000); });
    }

    function setLive(on) {
      st.live = on;
      var b = $("log-live"); b.classList.toggle("on", on); b.setAttribute("aria-pressed", on ? "true" : "false");
      b.querySelector("span").textContent = on ? "Ao vivo" : "Pausado";
      if (on && st.pending.length) { prepend(st.pending, true); st.pending = []; showPending(); }
      setStatus();
    }

    // Filtros
    $("log-sources").addEventListener("click", function (ev) {
      var b = ev.target.closest("[data-source]"); if (!b) return;
      this.querySelectorAll(".log-chip").forEach(function (c) { c.classList.toggle("active", c === b); });
      st.source = b.dataset.source; reload();
    });
    $("log-level").addEventListener("change", function () { st.level = this.value; reload(); });
    $("log-worker").addEventListener("change", function () { st.worker = this.value; reload(); });
    var qTimer;
    $("log-q").addEventListener("input", function () {
      var v = this.value.trim(); clearTimeout(qTimer);
      qTimer = setTimeout(function () { st.q = v; reload(); }, 350);
    });
    document.querySelectorAll("[data-quick]").forEach(function (b) {
      b.addEventListener("click", function () {
        var k = b.dataset.quick;
        st.worker = ""; $("log-worker").value = "";
        if (k === "discovered") { st.level = ""; st.q = "descoberto:"; st.source = "crawler"; }
        else { st.level = k; st.q = ""; st.source = ""; }
        $("log-level").value = st.level; $("log-q").value = st.q;
        document.querySelectorAll(".log-chip").forEach(function (c) { c.classList.toggle("active", c.dataset.source === st.source); });
        reload();
      });
    });
    $("log-live").addEventListener("click", function () { setLive(!st.live); });
    $("log-new").addEventListener("click", function () { setLive(true); window.scrollTo({ top: 0, behavior: "smooth" }); });
    $("log-more").addEventListener("click", function () {
      var btn = this; btn.disabled = true;
      getJSON("/api/logs/events?" + params({ before: st.oldest, limit: 200 })).then(function (d) {
        d.rows.forEach(function (r) { tbody.appendChild(buildRow(r)); });
        if (d.rows.length) st.oldest = d.rows[d.rows.length - 1].id;
        btn.hidden = d.rows.length < 200;
      }).finally(function () { btn.disabled = false; });
    });
    // Rolou para baixo para ler: pausa sozinho; voltou ao topo: retoma
    var autoPaused = false;
    window.addEventListener("scroll", function () {
      if (window.scrollY > 400 && st.live) { autoPaused = true; setLive(false); }
      else if (window.scrollY < 120 && autoPaused) { autoPaused = false; setLive(true); }
    }, { passive: true });

    // ---------------- Logs do sistema ----------------
    var sys = { timer: null, live: false, loaded: false };
    function loadSys() {
      clearTimeout(sys.timer);
      var p = new URLSearchParams({ source: $("sys-source").value, lines: $("sys-lines").value,
                                    level: $("sys-level").value, q: $("sys-q").value.trim() });
      getJSON("/api/logs/system?" + p.toString()).then(function (d) {
        var box = $("sys-lines-box"); box.textContent = "";
        var err = $("sys-error"); err.hidden = !d.error; err.textContent = d.error || "";
        if (!d.rows.length) box.appendChild(el("span", "muted", d.error ? "Sem linhas para mostrar." : ($("sys-q").value.trim() || $("sys-level").value ? "Nenhuma linha com estes filtros." : "Nenhuma linha registrada ainda.")));
        d.rows.forEach(function (r) {
          var line = el("div", "sl-" + r.level);
          if (r.ts) line.appendChild(el("span", "sl-ts", fmtTime(r.ts)));
          if (r.unit && r.ts) line.appendChild(el("span", "sl-unit", r.unit));
          line.appendChild(document.createTextNode(r.text));
          box.appendChild(line);
        });
        text("sys-status", d.rows.length + " linha(s) · mais recentes no topo · atualizado às " + new Date().toLocaleTimeString("pt-BR", { hour12: false }));
      }).catch(function () { text("sys-status", "Falha ao carregar."); })
        .finally(function () { if (sys.live) sys.timer = setTimeout(loadSys, 5000); });
    }
    ["sys-source", "sys-lines", "sys-level"].forEach(function (id) { $(id).addEventListener("change", loadSys); });
    var sqTimer;
    $("sys-q").addEventListener("input", function () { clearTimeout(sqTimer); sqTimer = setTimeout(loadSys, 350); });
    $("sys-refresh").addEventListener("click", loadSys);
    $("sys-live").addEventListener("click", function () {
      sys.live = !sys.live; this.classList.toggle("on", sys.live); this.setAttribute("aria-pressed", sys.live ? "true" : "false");
      if (sys.live) loadSys(); else clearTimeout(sys.timer);
    });

    // Abas (lembra a última pelo #hash)
    function showTab(name) {
      document.querySelectorAll("[data-log-tab]").forEach(function (b) { b.classList.toggle("active", b.dataset.logTab === name); });
      $("tab-events").hidden = name !== "events"; $("tab-system").hidden = name !== "system";
      if (name === "system" && !sys.loaded) { sys.loaded = true; loadSys(); }
      if (history.replaceState) history.replaceState(null, "", name === "system" ? "#sistema" : "#eventos");
    }
    document.querySelectorAll("[data-log-tab]").forEach(function (b) { b.addEventListener("click", function () { showTab(b.dataset.logTab); }); });

    showTab(window.location.hash === "#sistema" ? "system" : "events");
    reload();
    st.timer = setTimeout(tick, 3000);
  })();

  // ------------------------------------------------------------------
  // Card da rede I2P (dashboard)
  // ------------------------------------------------------------------
  (function () {
    var card = $("i2p-card");
    if (!card) return;
    var timer = null, fastUntil = 0;
    var LABEL = { connected: "Conectado", bootstrapping: "Conectando", no_peers: "Sem pares", stopped: "Parado", offline: "Offline" };
    var BADGE = { connected: "badge-ok", bootstrapping: "badge-warn", no_peers: "badge-off", stopped: "badge-off", offline: "badge-off" };
    function render(d) {
      card.setAttribute("data-state", d.state);
      var b = $("i2p-state"); b.textContent = LABEL[d.state] || d.state; b.className = "badge " + (BADGE[d.state] || "");
      var sum;
      if (d.state === "connected") sum = "Túneis prontos: a coleta .i2p está ativa.";
      else if (d.state === "bootstrapping") sum = "Conectando: " + (d.routers || 0) + " de " + (d.min_routers || 25) +
        " roteadores mínimos conhecidos. Depois de iniciar, o I2P leva de 3 a 10 minutos para se integrar à rede.";
      else if (d.state === "no_peers") sum = "O i2pd está no ar há mais de 10 min sem conhecer roteadores suficientes: o reseed " +
        "(lista inicial de roteadores) provavelmente falhou. Use \"Forçar reseed\" ou reinicie o serviço.";
      else if (d.service === "inactive" || d.service === "failed") sum = "O i2pd está parado. Os endereços .i2p ficam na fila até ele voltar.";
      else sum = "i2pd não encontrado. Rode o deploy de novo para instalá-lo.";
      text("i2p-summary", sum);
      text("i2p-service", d.service || "—");
      text("i2p-proxy", d.proxy + " · " + (d.proxy_open ? "aberto" : "fechado"));
      text("i2p-net", d.network_status || "—");
      text("i2p-tunnels", d.client_tunnels == null ? "—" : d.client_tunnels + " clientes · " + (d.transit_tunnels || 0) +
        " de trânsito" + (d.tunnel_success != null ? " · " + d.tunnel_success + "% de sucesso" : ""));
      text("i2p-routers", d.routers == null ? "—" : d.routers.toLocaleString("pt-BR") + " conhecidos");
      text("i2p-uptime", d.uptime || "—");
      text("i2p-traffic", d.received ? "↓ " + d.received + "  ↑ " + (d.sent || "—") : "—");
      if (d.state === "bootstrapping") fastUntil = Math.max(fastUntil, Date.now() + 5000);
      var rs = $("i2p-reseed"); if (rs) rs.hidden = !(d.state === "no_peers" || d.state === "bootstrapping");
      var lg = $("i2p-log"), lines = d.reseed_log || [];
      lg.hidden = !lines.length; lg.textContent = lines.join("\n");
    }
    function poll() {
      clearTimeout(timer);
      fetch("/api/i2p/status", { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.json(); }).then(render).catch(function () {})
        .finally(function () { timer = setTimeout(poll, Date.now() < fastUntil ? 3000 : 15000); });
    }
    card.addEventListener("click", function (ev) {
      var btn = ev.target.closest("[data-i2p-action]"); if (!btn) return;
      var msg = btn.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) return;
      btn.disabled = true; text("i2p-msg", "Executando…");
      fastUntil = Date.now() + 120000;
      var act = btn.getAttribute("data-i2p-action");
      fetch(act === "reseed" ? "/api/i2p/reseed" : "/api/i2p/service/" + act, { method: "POST", credentials: "same-origin",
        headers: { "X-CSRF-Token": csrf, Accept: "application/json" } })
        .then(function (r) { return r.json(); })
        .then(function (d) { var m = $("i2p-msg"); m.textContent = d.message; m.className = "small " + (d.ok ? "msg-ok" : "msg-err"); })
        .catch(function () { text("i2p-msg", "Comando enviado; acompanhando o status…"); })
        .finally(function () { btn.disabled = false; poll(); });
    });
    poll();
  })();
})();
