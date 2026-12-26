(function () {
  const navRows = document.querySelectorAll(".nav-row");
  const panels = {
    overview: document.getElementById("panel-overview"),
    hardening: document.getElementById("panel-hardening"),
    persistence: document.getElementById("panel-persistence"),
    lockdown: document.getElementById("panel-lockdown"),
    spyware: document.getElementById("panel-spyware"),
    roomsweep: document.getElementById("panel-roomsweep"),
    passgen: document.getElementById("panel-passgen"),
    scamshield: document.getElementById("panel-scamshield"),
    photoclean: document.getElementById("panel-photoclean"),
  };
  const resultsEl = document.getElementById("results");

  let selectedNDJSON = null;
  let passMode = "password";
  let liveTimerRAF = null;

  const csrfMeta = document.querySelector('meta[name="solwhale-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
  const rawFetch = window.fetch.bind(window);
  function fetch(input, init) {
    const opts = init ? Object.assign({}, init) : {};
    const method = String(opts.method || "GET").toUpperCase();
    const urlStr = typeof input === "string" ? input : (input && input.url ? input.url : "");
    if (csrfToken && method !== "GET" && method !== "HEAD" && urlStr.startsWith("/api/")) {
      const hdrs = new Headers(opts.headers || {});
      hdrs.set("X-SolWhale-Token", csrfToken);
      opts.headers = hdrs;
    }
    return rawFetch(input, opts);
  }

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function formatMs(ms) {
    if (ms < 1000) return Math.round(ms) + " ms";
    return (ms / 1000).toFixed(2) + "s";
  }

  function stopLiveTimer() {
    if (liveTimerRAF !== null) {
      cancelAnimationFrame(liveTimerRAF);
      liveTimerRAF = null;
    }
  }

  function clearResults() {
    stopLiveTimer();
    resultsEl.classList.add("hidden");
    resultsEl.innerHTML = "";
  }

  function showError(msg) {
    stopLiveTimer();
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML =
      '<div class="res-head"><strong>Error</strong><span class="pill pill-danger">Failed</span></div>' +
      '<div class="item-meta">' + esc(msg) + "</div>";
  }

  // Real live telemetry HUD with real elapsed timer (no fake progress delays)
  function startLiveTelemetry(title, stages) {
    stopLiveTimer();
    const t0 = performance.now();
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML =
      '<div class="res-head"><strong>' + esc(title) + '</strong>' +
      '<div style="display:flex;gap:8px;align-items:center">' +
      '<span class="pill pill-info" id="tele-elapsed">0 ms</span>' +
      '<span class="pill pill-warn" id="tele-state">LIVE</span></div></div>' +
      '<div class="item-meta" id="tele-detail">Running local inspection...</div>' +
      '<div class="tele-hud-bar"><div class="tele-hud-fill indeterminate" id="tele-bar"></div></div>' +
      '<div class="tele-stages" id="tele-stages">' +
      stages.map((s, i) => '<span class="stage-chip' + (i === 0 ? " active" : "") + '" data-stage="' + esc(s.id) + '">' + esc(s.label) + "</span>").join("") +
      "</div>";

    const tick = () => {
      const el = document.getElementById("tele-elapsed");
      if (el) {
        el.textContent = formatMs(performance.now() - t0);
        liveTimerRAF = requestAnimationFrame(tick);
      }
    };
    liveTimerRAF = requestAnimationFrame(tick);
    return t0;
  }

  function updateTelemetryStage(stageId, detail, pct) {
    const det = document.getElementById("tele-detail");
    if (det && detail) det.textContent = detail;
    const bar = document.getElementById("tele-bar");
    if (bar && typeof pct === "number") {
      bar.classList.remove("indeterminate");
      bar.style.width = Math.max(0, Math.min(100, pct)) + "%";
    }
    const chips = document.querySelectorAll("#tele-stages .stage-chip");
    let seen = false;
    chips.forEach((chip) => {
      const id = chip.getAttribute("data-stage");
      if (id === stageId) {
        chip.classList.remove("done");
        chip.classList.add("active");
        seen = true;
      } else if (!seen) {
        chip.classList.remove("active");
        chip.classList.add("done");
      } else {
        chip.classList.remove("active", "done");
      }
    });
  }

  function activateTab(target, spySub) {
    if (!panels[target]) return;
    navRows.forEach((b) => {
      const on = b.dataset.tab === target;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    Object.entries(panels).forEach(([k, el]) => {
      el.classList.toggle("active", k === target);
    });
    clearResults();
    if (target === "spyware" && spySub) {
      activateSpySub(spySub);
    }
    if (target === "passgen" && document.getElementById("pass-output").textContent === "Click Generate") {
      runPassGen();
    }
    if (target === "lockdown") renderLockdown();
    if (location.hash !== "#" + target) history.replaceState(null, "", "#" + target);
  }

  navRows.forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });

  document.querySelectorAll("[data-jump]").forEach((el) => {
    el.addEventListener("click", () => activateTab(el.getAttribute("data-jump")));
  });

  // Spyware sub-tabs
  function activateSpySub(sub) {
    document.querySelectorAll("[data-spy]").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-spy") === sub);
    });
    document.getElementById("spy-backup").classList.toggle("hidden", sub !== "backup");
    document.getElementById("spy-ndjson").classList.toggle("hidden", sub !== "ndjson");
    document.getElementById("spy-adb").classList.toggle("hidden", sub !== "adb");
    clearResults();
  }

  document.querySelectorAll("[data-spy]").forEach((b) => {
    b.addEventListener("click", () => activateSpySub(b.getAttribute("data-spy")));
  });

  // Quick Scan CTA on Overview -> runs live Room Sweep stream
  document.getElementById("btn-quick-scan").addEventListener("click", () => {
    activateTab("roomsweep");
    runRoomSweepStream();
  });

  let detectedList = [];

  async function loadMeta() {
    try {
      const r = await fetch("/api/meta");
      if (!r.ok) return;
      const meta = await r.json();
      if (meta.version) {
        const v = document.getElementById("app-ver");
        if (v) v.textContent = "v" + meta.version;
      }
      if (meta.indicatorsCount) {
        const p = document.getElementById("pill-amnesty");
        if (p) p.textContent = meta.indicatorsCount.toLocaleString() + " indicators";
      }
      if (meta.stalkerwareCount) {
        const s = document.getElementById("pill-stalkerware");
        if (s) s.textContent = meta.stalkerwareCount.toLocaleString() + " indicators";
      }
      if (meta.indicatorsCount && meta.stalkerwareCount) {
        const ei = document.getElementById("engine-iocs");
        if (ei) ei.textContent = meta.indicatorsCount.toLocaleString() + " iOS + " + meta.stalkerwareCount.toLocaleString() + " Android";
      }
      if (meta.localSubnet) {
        const tn = document.getElementById("tele-network");
        if (tn) tn.textContent = meta.localSubnet;
      }

      detectedList = Array.isArray(meta.detectedBackups) ? meta.detectedBackups : [];
      const tb = document.getElementById("tele-backups");
      if (tb) tb.textContent = detectedList.length + " found";

      renderDetectedChips();
      const detectedEl = document.getElementById("detected-backups");
      const backupPathEl = document.getElementById("backup-path");
      if (detectedEl && detectedList.length > 0) {
        detectedEl.innerHTML = "";
        detectedList.forEach((b) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip-btn";
          btn.textContent = (b.encrypted ? "[Encrypted] " : "") + b.name;
          btn.addEventListener("click", () => {
            backupPathEl.value = b.path;
          });
          detectedEl.appendChild(btn);
        });
      }
    } catch (_) {}
  }

  // --- iPhone Backup ---
  document.getElementById("btn-scan-backup").addEventListener("click", async () => {
    const path = document.getElementById("backup-path").value.trim();
    if (!path) return showError("Enter a local iPhone backup folder path.");
    const t0 = startLiveTelemetry("Spyware & Backup Scan · iPhone", [
      { id: "manifest", label: "Manifest & SQLite" },
      { id: "domains", label: "SMS & Safari IOCs" },
      { id: "profiles", label: "Config Profiles" },
    ]);
    try {
      const r = await fetch("/api/scan/iphone-backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path }),
      });
      const d = await r.json();
      stopLiveTimer();
      if (!r.ok) return showError(d.error || "Backup scan failed.");
      const elapsed = formatMs(performance.now() - t0);
      let pill = '<span class="pill pill-clean">No Matches</span>';
      if (d.status === "encrypted") pill = '<span class="pill pill-warn">Encrypted</span>';
      else if (d.status === "matches") pill = '<span class="pill pill-danger">Matches Detected</span>';

      let html = '<div class="res-head"><strong>iPhone Backup</strong>' + pill + "</div>";
      if (d.message) {
        html += '<div class="item-meta">' + esc(d.message) + "</div>";
      } else {
        html +=
          '<div class="stats">' +
          "<span>Elapsed: <strong>" + elapsed + "</strong></span>" +
          "<span>SMS: <strong>" + d.smsChecked + "</strong></span>" +
          "<span>Safari URLs: <strong>" + d.historyChecked + "</strong></span>" +
          "<span>Profiles: <strong>" + d.profilesChecked + "</strong></span>" +
          "<span>Matches: <strong>" + (d.matches ? d.matches.length : 0) + "</strong></span>" +
          "<span>Profile alerts: <strong>" + (d.profileAlerts ? d.profileAlerts.length : 0) + "</strong></span>" +
          "</div>";
      }
      const items = [];
      (d.matches || []).forEach((m) => {
        items.push(
          '<div class="list-item"><div class="list-item-top"><span class="item-title">' +
            esc(m.indicator) + " (" + esc(m.source) + ')</span><span class="pill pill-danger">Match</span></div>' +
            '<div class="item-meta">' + esc(m.domain) + (m.excerpt ? " · " + esc(m.excerpt) : "") + "</div></div>"
        );
      });
      (d.profileAlerts || []).forEach((p) => {
        items.push(
          '<div class="list-item"><div class="list-item-top"><span class="item-title">Profile: ' +
            esc(p.displayName) + '</span><span class="pill pill-warn">' + esc(p.severity) + "</span></div>" +
            '<div class="item-meta">' + esc((p.reasons || []).join(" · ")) +
            (p.organization ? " · " + esc(p.organization) : "") + "</div></div>"
        );
      });
      if (items.length) html += '<div class="list-group">' + items.join("") + "</div>";
      if (d.status === "clean") html += '<div class="scope-note">No match does not prove a device is uncompromised.</div>';
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- App Privacy (.ndjson) ---
  const ndjsonInput = document.getElementById("ndjson-file");
  const ndjsonLabel = document.getElementById("ndjson-file-label");
  const ndjsonDrop = document.getElementById("dropzone-ndjson");

  ndjsonInput.addEventListener("change", () => {
    selectedNDJSON = ndjsonInput.files && ndjsonInput.files[0] ? ndjsonInput.files[0] : null;
    ndjsonLabel.textContent = selectedNDJSON ? "Selected: " + selectedNDJSON.name : "App Privacy Report log";
  });
  ["dragenter", "dragover"].forEach((ev) => ndjsonDrop.addEventListener(ev, (e) => { e.preventDefault(); ndjsonDrop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((ev) => ndjsonDrop.addEventListener(ev, (e) => { e.preventDefault(); ndjsonDrop.classList.remove("drag"); }));
  ndjsonDrop.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      selectedNDJSON = e.dataTransfer.files[0];
      ndjsonLabel.textContent = "Selected: " + selectedNDJSON.name;
    }
  });

  document.getElementById("btn-scan-ndjson").addEventListener("click", async () => {
    const pasted = document.getElementById("ndjson-text").value.trim();
    if (!selectedNDJSON && !pasted) return showError("Select an .ndjson file or paste domains.");
    const t0 = startLiveTelemetry("App Privacy Log Scan", [
      { id: "parse", label: "Parse NDJSON" },
      { id: "match", label: "1,438 IOC Check" },
    ]);
    try {
      let r;
      if (selectedNDJSON) {
        const fd = new FormData();
        fd.append("file", selectedNDJSON);
        r = await fetch("/api/scan/ndjson", { method: "POST", body: fd });
      } else {
        r = await fetch("/api/scan/ndjson", {
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: pasted,
        });
      }
      const d = await r.json();
      stopLiveTimer();
      if (!r.ok) return showError(d.error || "NDJSON scan failed.");
      const elapsed = formatMs(performance.now() - t0);
      const pill = d.status === "matches"
        ? '<span class="pill pill-danger">Matches Detected</span>'
        : '<span class="pill pill-clean">No Matches</span>';

      let html =
        '<div class="res-head"><strong>App Privacy Report</strong>' + pill + "</div>" +
        '<div class="stats">' +
        "<span>Elapsed: <strong>" + elapsed + "</strong></span>" +
        "<span>Lines: <strong>" + (d.linesParsed || 0) + "</strong></span>" +
        "<span>Unique domains: <strong>" + (d.uniqueDomains || 0) + "</strong></span>" +
        "<span>Matches: <strong>" + (d.matches ? d.matches.length : 0) + "</strong></span>" +
        "</div>";

      if ((d.matches || []).length) {
        html += '<div class="list-group">' + d.matches.map((m) =>
          '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(m.indicator) +
          '</span><span class="pill pill-danger">Match</span></div><div class="item-meta">' +
          esc(m.domain) + (m.bundleID ? " · " + esc(m.bundleID) : "") + "</div></div>"
        ).join("") + "</div>";
      }
      if (d.status === "clean") html += '<div class="scope-note">No match does not prove a device is uncompromised.</div>';
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- Android USB (ADB) ---
  document.getElementById("btn-scan-adb").addEventListener("click", async () => {
    const t0 = startLiveTelemetry("Android USB Package Scan", [
      { id: "adb", label: "ADB Handshake" },
      { id: "pkgs", label: "Installed Packages" },
      { id: "ioc", label: "614 Stalkerware IOCs" },
    ]);
    try {
      const r = await fetch("/api/scan/adb", { method: "POST" });
      const d = await r.json();
      stopLiveTimer();
      if (!r.ok) return showError(d.error || "ADB scan failed.");
      const elapsed = formatMs(performance.now() - t0);
      let pill = '<span class="pill pill-clean">No Matches</span>';
      if (d.status === "matches") pill = '<span class="pill pill-danger">Alerts Detected</span>';
      else if (d.status !== "clean") pill = '<span class="pill pill-warn">Action Needed</span>';

      let html = '<div class="res-head"><strong>Android USB</strong>' + pill + "</div>";
      if (d.message) {
        html += '<div class="item-meta">' + esc(d.message) + "</div>";
      } else {
        html +=
          '<div class="stats">' +
          "<span>Elapsed: <strong>" + elapsed + "</strong></span>" +
          "<span>Device: <strong>" + esc(d.deviceSerial || "—") + "</strong></span>" +
          "<span>Total apps: <strong>" + (d.totalPackages || 0) + "</strong></span>" +
          "<span>User apps: <strong>" + (d.userPackages || 0) + "</strong></span>" +
          "<span>Sideloaded: <strong>" + (d.sideloadedCount || 0) + "</strong></span>" +
          "<span>Alerts: <strong>" + (d.alerts ? d.alerts.length : 0) + "</strong></span>" +
          "</div>";
      }
      if ((d.alerts || []).length) {
        html += '<div class="list-group">' + d.alerts.map((a) =>
          '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(a.package) + '</span><span class="pill ' +
          (a.severity === "high" ? "pill-danger" : "pill-warn") + '">' + esc(a.severity) + "</span></div>" +
          '<div class="item-meta">' + esc((a.reasons || []).join(" · ")) + "</div></div>"
        ).join("") + "</div>";
      }
      if (d.status === "clean") html += '<div class="scope-note">No match does not prove a device is uncompromised.</div>';
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- Room Sweep (Real SSE Live Stream) ---
  function renderRoomSweepReport(d) {
    stopLiveTimer();
    const hosts = d.hosts || [];
    const tn = document.getElementById("tele-network");
    if (tn) tn.textContent = hosts.length + " hosts";

    let html =
      '<div class="res-head"><strong>Room Sweep · ' + esc(d.subnet) + '</strong><span class="pill pill-info">' + hosts.length + " devices</span></div>" +
      '<div class="stats">' +
      "<span>Local IP: <strong>" + esc(d.localIP || "—") + "</strong></span>" +
      "<span>Gateway: <strong>" + esc(d.gatewayIP || "—") + "</strong></span>" +
      "<span>Elapsed: <strong>" + formatMs(d.durationMs || 0) + "</strong></span>" +
      "</div>";

    if ((d.routerChecks || []).length) {
      html += '<div class="list-group">' + d.routerChecks.map((c) => {
        const pc = c.status === "high" ? "pill-danger" : c.status === "warn" ? "pill-warn" : "pill-clean";
        const lbl = c.status === "high" ? "Risk" : c.status === "warn" ? "Review" : "Clean";
        return '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(c.label) + '</span><span class="pill ' + pc + '">' + lbl + '</span></div><div class="item-meta">' + esc(c.detail) + "</div></div>";
      }).join("") + "</div>";
    }

    if (hosts.length) {
      html += '<div class="list-group">' + hosts.map((h) => {
        const tags = [];
        if (h.isGateway) tags.push('<span class="pill pill-info">Router</span>');
        if (h.isLocal) tags.push('<span class="pill pill-clean">This device</span>');
        const sub = [h.hostname, h.vendor, h.mac].filter(Boolean).join(" · ");
        const ports = (h.openPorts || []).map((p) =>
          '<span class="port-tag ' + esc(p.risk) + '">' + p.port + " " + esc(p.service) + "</span>"
        ).join("");
        const alerts = (h.alerts || []).length ? '<div class="item-meta">' + h.alerts.map(esc).join(" · ") + "</div>" : "";
        return '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(h.ip) + '</span><div style="display:flex;gap:6px">' + tags.join("") + "</div></div>" +
          (sub ? '<div class="item-meta">' + esc(sub) + "</div>" : "") +
          (ports ? '<div class="port-row">' + ports + "</div>" : "") +
          alerts + "</div>";
      }).join("") + "</div>";
    }
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = html;
  }

  async function runRoomSweepStream() {
    const subnet = document.getElementById("sweep-subnet").value.trim();
    startLiveTelemetry("Room Sweep · Live LAN Telemetry", [
      { id: "arp", label: "ARP Table" },
      { id: "probe", label: "254 Host Port Sweep" },
      { id: "resolve", label: "Host & Router Checks" },
    ]);

    try {
      const r = await fetch("/api/tools/room-sweep/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subnet }),
      });
      if (!r.ok) {
        const err = await r.json().catch(() => ({ error: "Room Sweep failed." }));
        return showError(err.error || "Room Sweep failed.");
      }

      const reader = r.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let finished = false;

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf("\n\n")) !== -1) {
          const chunk = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          let evType = "message";
          let dataStr = "";
          chunk.split("\n").forEach((line) => {
            if (line.startsWith("event:")) evType = line.slice(6).trim();
            else if (line.startsWith("data:")) dataStr += line.slice(5).trim();
          });
          if (!dataStr) continue;
          const payload = JSON.parse(dataStr);
          if (evType === "progress") {
            const pct = payload.total ? Math.round((payload.probed / payload.total) * 100) : 0;
            updateTelemetryStage(payload.stage, payload.detail, pct);
          } else if (evType === "done") {
            finished = true;
            renderRoomSweepReport(payload);
          } else if (evType === "error") {
            finished = true;
            showError(payload.error || "Room Sweep failed.");
          }
        }
      }
      if (!finished) showError("Room Sweep stream ended unexpectedly.");
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  }

  document.getElementById("btn-room-sweep").addEventListener("click", runRoomSweepStream);

  // --- PassGen ---
  const pgModes = document.querySelectorAll("[data-pgmode]");
  const pgLen = document.getElementById("pg-length");
  const pgWords = document.getElementById("pg-words");

  pgLen.addEventListener("input", () => {
    document.getElementById("pg-len-val").textContent = pgLen.value;
    runPassGen();
  });
  pgWords.addEventListener("input", () => {
    document.getElementById("pg-words-val").textContent = pgWords.value;
    runPassGen();
  });
  ["pg-upper", "pg-lower", "pg-digits", "pg-symbols", "pg-noambig", "pg-cap", "pg-num", "pg-sep"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("change", runPassGen);
  });

  pgModes.forEach((b) => {
    b.addEventListener("click", () => {
      passMode = b.dataset.pgmode;
      pgModes.forEach((x) => x.classList.toggle("active", x === b));
      document.getElementById("pg-opts-password").classList.toggle("hidden", passMode !== "password");
      document.getElementById("pg-opts-passphrase").classList.toggle("hidden", passMode !== "passphrase");
      runPassGen();
    });
  });

  async function runPassGen() {
    const payload = passMode === "passphrase"
      ? {
          mode: "passphrase",
          words: parseInt(pgWords.value, 10),
          separator: document.getElementById("pg-sep").value,
          capitalize: document.getElementById("pg-cap").checked,
          includeNumber: document.getElementById("pg-num").checked,
          count: 4,
        }
      : {
          mode: "password",
          length: parseInt(pgLen.value, 10),
          upper: document.getElementById("pg-upper").checked,
          lower: document.getElementById("pg-lower").checked,
          digits: document.getElementById("pg-digits").checked,
          symbols: document.getElementById("pg-symbols").checked,
          noAmbiguous: document.getElementById("pg-noambig").checked,
          count: 4,
        };

    try {
      const r = await fetch("/api/tools/passgen", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "PassGen failed.");
      document.getElementById("pass-output").textContent = d.value;
      const st = document.getElementById("pass-strength");
      st.textContent = d.strength;
      st.className = "pill " + (d.entropyBits >= 72 ? "pill-clean" : d.entropyBits >= 50 ? "pill-warn" : "pill-danger");
      document.getElementById("pass-entropy").textContent = d.entropyBits + " bits entropy · " + d.length + " chars";

      const altsEl = document.getElementById("pass-alts");
      altsEl.innerHTML = "";
      (d.alternatives || []).forEach((val) => {
        const row = document.createElement("div");
        row.className = "alt-row";
        const code = document.createElement("code");
        code.textContent = val;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-mini";
        btn.textContent = "Copy";
        btn.addEventListener("click", () => copyText(val, btn));
        row.appendChild(code);
        row.appendChild(btn);
        altsEl.appendChild(row);
      });
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  }

  function copyText(text, btn) {
    if (!text) return;
    navigator.clipboard && navigator.clipboard.writeText(text).then(() => {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }).catch(() => {});
  }

  document.getElementById("btn-pass-gen").addEventListener("click", runPassGen);
  document.getElementById("btn-pass-copy").addEventListener("click", (e) => {
    copyText(document.getElementById("pass-output").textContent, e.currentTarget);
  });

  // --- Scam Shield ---
  document.getElementById("btn-scam-check").addEventListener("click", async () => {
    const input = document.getElementById("scam-input").value.trim();
    if (!input) return showError("Enter a URL or domain to inspect.");
    const t0 = startLiveTelemetry("Scam Shield · Link Inspector", [
      { id: "parse", label: "Homograph & IOCs" },
      { id: "live", label: "DNS, TLS & Redirects" },
    ]);
    try {
      const r = await fetch("/api/tools/scam-shield", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input, live: document.getElementById("scam-live").checked }),
      });
      const d = await r.json();
      stopLiveTimer();
      if (!r.ok) return showError(d.error || "Link check failed.");
      const elapsed = formatMs(performance.now() - t0);
      const pill = d.verdict === "high"
        ? '<span class="pill pill-danger">High Risk (' + d.score + '/100)</span>'
        : d.verdict === "caution"
          ? '<span class="pill pill-warn">Caution (' + d.score + '/100)</span>'
          : '<span class="pill pill-clean">Clean (' + d.score + '/100)</span>';

      let html = '<div class="res-head"><strong>' + esc(d.host) + "</strong>" + pill + "</div>";
      const stats = ["<span>Elapsed: <strong>" + elapsed + "</strong></span>"];
      if (d.dnsIPs && d.dnsIPs.length) stats.push("<span>DNS: <strong>" + esc(d.dnsIPs.join(", ")) + "</strong></span>");
      if (d.tlsValid !== undefined && d.tlsValid !== null) {
        stats.push("<span>TLS: <strong>" + (d.tlsValid ? (esc(d.tlsIssuer || "Valid") + (d.tlsExpiresIn != null ? " (" + d.tlsExpiresIn + "d)" : "")) : "Invalid") + "</strong></span>");
      }
      if (d.finalURL) stats.push("<span>Final URL: <strong>" + esc(d.finalURL) + "</strong></span>");
      html += '<div class="stats">' + stats.join("") + "</div>";

      html += '<div class="list-group">' + (d.signals || []).map((s) => {
        const pc = s.severity === "high" ? "pill-danger" : s.severity === "warn" ? "pill-warn" : "pill-clean";
        return '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(s.title) + '</span><span class="pill ' + pc + '">' + esc(s.severity) + '</span></div><div class="item-meta">' + esc(s.detail) + "</div></div>";
      }).join("") + "</div>";

      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- Photo Cleaner ---
  const photoInput = document.getElementById("photo-file");
  const photoDrop = document.getElementById("dropzone-photo");
  const photoLabel = document.getElementById("photo-file-label");

  async function processPhoto(file) {
    if (!file) return;
    photoLabel.textContent = "Cleaning " + file.name + "...";
    const t0 = startLiveTelemetry("Photo Cleaner · Local Strip", [
      { id: "parse", label: "Inspect Segments" },
      { id: "strip", label: "Strip EXIF & GPS" },
    ]);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const r = await fetch("/api/tools/photo-clean", { method: "POST", body: fd });
      const d = await r.json();
      stopLiveTimer();
      if (!r.ok) return showError(d.error || "Photo clean failed.");
      const elapsed = formatMs(performance.now() - t0);
      photoLabel.textContent = "Cleaned: " + d.cleanFilename;

      const bytes = Uint8Array.from(atob(d.dataBase64), (c) => c.charCodeAt(0));
      const blob = new Blob([bytes], { type: d.mimeType });
      const url = URL.createObjectURL(blob);

      const pill = d.gpsFound
        ? '<span class="pill pill-danger">GPS Stripped</span>'
        : d.bytesRemoved > 0
          ? '<span class="pill pill-warn">Metadata Stripped</span>'
          : '<span class="pill pill-clean">Already Clean</span>';

      let html =
        '<div class="res-head"><strong>' + esc(d.cleanFilename) + "</strong>" + pill + "</div>" +
        '<div class="stats">' +
        "<span>Elapsed: <strong>" + elapsed + "</strong></span>" +
        "<span>Format: <strong>" + esc(d.format) + "</strong></span>" +
        "<span>Original: <strong>" + formatBytes(d.originalBytes) + "</strong></span>" +
        "<span>Cleaned: <strong>" + formatBytes(d.cleanedBytes) + "</strong></span>" +
        "<span>Removed: <strong>" + formatBytes(d.bytesRemoved) + "</strong></span>" +
        "</div>";

      if ((d.removedSegments || []).length) {
        html += '<div class="list-group">' + d.removedSegments.map((seg) =>
          '<div class="list-item"><span class="item-title">' + esc(seg) + "</span></div>"
        ).join("") + "</div>";
      }

      html += '<div class="action-bar"><a class="btn-solid" id="btn-download-clean" href="' + url + '" download="' + esc(d.cleanFilename) + '">Download Clean Photo</a></div>';
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  }

  photoInput.addEventListener("change", () => {
    if (photoInput.files && photoInput.files[0]) processPhoto(photoInput.files[0]);
  });
  ["dragenter", "dragover"].forEach((ev) => photoDrop.addEventListener(ev, (e) => { e.preventDefault(); photoDrop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((ev) => photoDrop.addEventListener(ev, (e) => { e.preventDefault(); photoDrop.classList.remove("drag"); }));
  photoDrop.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      processPhoto(e.dataTransfer.files[0]);
    }
  });

  // --- Detected backup chips for hardening tools ---
  function renderDetectedChips() {
    [["hard-detected", "hard-path"], ["pers-detected", "pers-path"]].forEach(([chipId, inputId]) => {
      const box = document.getElementById(chipId);
      const input = document.getElementById(inputId);
      if (!box || !input) return;
      box.innerHTML = "";
      detectedList.forEach((b) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "chip-btn";
        btn.textContent = (b.encrypted ? "[Encrypted] " : "[Unencrypted] ") + b.name;
        btn.addEventListener("click", () => { input.value = b.path; });
        box.appendChild(btn);
      });
      if (!input.value && detectedList.length === 1) input.value = detectedList[0].path;
    });
  }

  function bindSourceToggle(attr, onChange) {
    const btns = document.querySelectorAll("[" + attr + "]");
    btns.forEach((b) => {
      b.addEventListener("click", () => {
        btns.forEach((x) => x.classList.toggle("active", x === b));
        onChange(b.getAttribute(attr));
        clearResults();
      });
    });
  }

  function levelPill(level) {
    const map = { ok: ["pill-clean", "OK"], warn: ["pill-warn", "Review"], risk: ["pill-danger", "Risk"], info: ["pill-info", "Info"] };
    const m = map[level] || map.info;
    return '<span class="pill ' + m[0] + '">' + m[1] + "</span>";
  }

  function statusPill(d) {
    if (d.status === "ok") return '<span class="pill pill-clean">No Issues</span>';
    if (d.status === "review") return '<span class="pill pill-warn">' + (d.reviewCount || 1) + " to Review</span>";
    if (d.status === "risk") return '<span class="pill pill-danger">' + (d.reviewCount || 1) + " to Review</span>";
    return '<span class="pill pill-warn">Action Needed</span>';
  }

  function checkRows(checks) {
    if (!checks || !checks.length) return "";
    return '<div class="list-group">' + checks.map((c) =>
      '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(c.label) +
      '</span><span class="check-val"><span class="val-text">' + esc(c.value) + "</span>" + levelPill(c.level) + "</span></div>" +
      (c.detail ? '<div class="item-meta">' + esc(c.detail) + "</div>" : "") + "</div>"
    ).join("") + "</div>";
  }

  function namedGroup(title, items) {
    if (!items || !items.length) return "";
    return '<div class="group-label">' + esc(title) + '</div><div class="list-group">' + items.map((it) =>
      '<div class="list-item"><div class="list-item-top"><span class="item-title mono">' + esc(it.name) + "</span>" + levelPill(it.level) + "</div>" +
      (it.detail ? '<div class="item-meta">' + esc(it.detail) + "</div>" : "") + "</div>"
    ).join("") + "</div>";
  }

  function deviceStats(d, elapsed) {
    const bits = [];
    if (elapsed) bits.push("<span>Elapsed: <strong>" + esc(elapsed) + "</strong></span>");
    if (d.checks && d.checks.length) bits.push("<span>Checks: <strong>" + d.checks.length + "</strong></span>");
    if (d.device) bits.push("<span>Device: <strong>" + esc(d.device) + "</strong></span>");
    if (d.model && d.source === "iphone") bits.push("<span>Model: <strong>" + esc(d.model) + "</strong></span>");
    if (d.osVersion) bits.push("<span>System: <strong>" + esc(d.osVersion) + "</strong></span>");
    if (d.backupDate) bits.push("<span>Backup: <strong>" + esc(d.backupDate) + "</strong></span>");
    return bits.length ? '<div class="stats">' + bits.join("") + "</div>" : "";
  }

  async function postSource(url, source, path) {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source, path: path || "" }),
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "Check failed.");
    return d;
  }

  // --- Hardening Check ---
  bindSourceToggle("data-hsrc", (v) => {
    document.getElementById("hard-iphone").classList.toggle("hidden", v !== "iphone");
    document.getElementById("hard-android").classList.toggle("hidden", v !== "android");
  });

  async function runHardening(source) {
    const path = document.getElementById("hard-path").value.trim();
    if (source === "iphone" && !path) return showError("Enter a local iPhone backup folder path.");
    const t0 = startLiveTelemetry("Hardening Check · " + (source === "iphone" ? "iPhone" : "Android"),
      source === "iphone"
        ? [{ id: "plist", label: "Manifest & Info Plist" }, { id: "enc", label: "Backup Encryption" }, { id: "prof", label: "Profiles & Certs" }]
        : [{ id: "adb", label: "USB Handshake" }, { id: "sec", label: "Bootloader & Lock" }, { id: "ca", label: "User CAs & Patch" }]
    );
    try {
      const d = await postSource("/api/tools/hardening", source, path);
      stopLiveTimer();
      const elapsed = formatMs(performance.now() - t0);
      let html = '<div class="res-head"><strong>Hardening Check · ' + (source === "iphone" ? "iPhone" : "Android") + "</strong>" + statusPill(d) + "</div>";
      if (d.message) html += '<div class="item-meta">' + esc(d.message) + "</div>";
      html += deviceStats(d, elapsed);
      html += checkRows(d.checks);
      html += namedGroup("Profiles & certificates", d.profiles);
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  }
  document.getElementById("btn-hard-iphone").addEventListener("click", () => runHardening("iphone"));
  document.getElementById("btn-hard-android").addEventListener("click", () => runHardening("android"));

  // --- Persistence Inspector ---
  bindSourceToggle("data-psrc", (v) => {
    document.getElementById("pers-iphone").classList.toggle("hidden", v !== "iphone");
    document.getElementById("pers-android").classList.toggle("hidden", v !== "android");
  });

  async function runPersistence(source) {
    const path = document.getElementById("pers-path").value.trim();
    if (source === "iphone" && !path) return showError("Enter a local iPhone backup folder path.");
    const t0 = startLiveTelemetry("Persistence Inspector · " + (source === "iphone" ? "iPhone" : "Android"),
      source === "iphone"
        ? [{ id: "prof", label: "Config Profiles" }, { id: "apps", label: "Installed App IDs" }]
        : [{ id: "admins", label: "Device Admins" }, { id: "acc", label: "Accessibility" }, { id: "net", label: "VPN & Proxy" }]
    );
    try {
      const d = await postSource("/api/tools/persistence", source, path);
      stopLiveTimer();
      const elapsed = formatMs(performance.now() - t0);
      let html = '<div class="res-head"><strong>Persistence Inspector · ' + (source === "iphone" ? "iPhone" : "Android") + "</strong>" + statusPill(d) + "</div>";
      if (d.message) html += '<div class="item-meta">' + esc(d.message) + "</div>";
      html += deviceStats(d, elapsed);
      html += checkRows(d.checks);
      if (source === "android") {
        html += namedGroup("Device admins", d.deviceAdmins);
        html += namedGroup("Accessibility services", d.accessibility);
        html += namedGroup("Sideloaded apps", d.sideloaded);
        html += namedGroup("VPN & proxy", d.network);
      } else {
        html += namedGroup("Configuration profiles", d.profiles);
        html += namedGroup("App identifiers", d.apps);
      }
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  }
  document.getElementById("btn-pers-iphone").addEventListener("click", () => runPersistence("iphone"));
  document.getElementById("btn-pers-android").addEventListener("click", () => runPersistence("android"));

  // --- Lockdown Guide (progress stored locally only) ---
  let lockSrc = "ios";
  let lockGuide = null;
  const LOCK_KEY = "solwhale.lockdown.v1";

  function readLockState() {
    try { return JSON.parse(localStorage.getItem(LOCK_KEY) || "{}") || {}; } catch (_) { return {}; }
  }
  function writeLockState(st) {
    try { localStorage.setItem(LOCK_KEY, JSON.stringify(st)); } catch (_) {}
  }

  bindSourceToggle("data-lsrc", (v) => {
    lockSrc = v;
    renderLockdown();
  });

  async function renderLockdown() {
    if (!lockGuide) {
      try {
        const r = await fetch("/api/tools/lockdown-guide");
        lockGuide = await r.json();
      } catch (_) {
        return;
      }
    }
    const steps = (lockSrc === "ios" ? lockGuide.ios : lockGuide.android) || [];
    const st = readLockState();
    const done = steps.filter((s) => st[s.id]).length;
    document.getElementById("lock-progress").textContent = done + " / " + steps.length;
    document.getElementById("lock-bar-fill").style.width = (steps.length ? Math.round((done / steps.length) * 100) : 0) + "%";
    const list = document.getElementById("lock-list");
    list.innerHTML = steps.map((s) =>
      '<label class="lock-row' + (st[s.id] ? " done" : "") + '"><input type="checkbox" data-lock="' + esc(s.id) + '"' + (st[s.id] ? " checked" : "") + ">" +
      '<span class="lock-text"><span class="item-title">' + esc(s.title) + '</span><span class="item-meta">' + esc(s.where) + "</span></span></label>"
    ).join("");
    list.querySelectorAll("input[data-lock]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const cur = readLockState();
        if (cb.checked) cur[cb.dataset.lock] = true; else delete cur[cb.dataset.lock];
        writeLockState(cur);
        renderLockdown();
      });
    });
  }

  function openHashTab() {
    const tab = (location.hash || "").replace("#", "");
    if (tab === "backup" || tab === "ndjson" || tab === "adb") {
      activateTab("spyware", tab);
    } else if (tab && panels[tab]) {
      activateTab(tab);
    }
  }
  window.addEventListener("hashchange", openHashTab);
  openHashTab();

  loadMeta();
})();
