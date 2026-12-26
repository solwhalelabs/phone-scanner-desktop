(function () {
  const navRows = document.querySelectorAll(".nav-row");
  const panels = {
    backup: document.getElementById("panel-backup"),
    ndjson: document.getElementById("panel-ndjson"),
    adb: document.getElementById("panel-adb"),
    roomsweep: document.getElementById("panel-roomsweep"),
    passgen: document.getElementById("panel-passgen"),
    scamshield: document.getElementById("panel-scamshield"),
    photoclean: document.getElementById("panel-photoclean"),
  };
  const resultsEl = document.getElementById("results");

  let selectedNDJSON = null;
  let passMode = "password";

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function clearResults() {
    resultsEl.classList.add("hidden");
    resultsEl.innerHTML = "";
  }

  function showLoading(label) {
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML =
      '<div class="res-head"><strong>' + esc(label) + '</strong><span class="pill pill-warn">Running</span></div>';
  }

  function showError(msg) {
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML =
      '<div class="res-head"><strong>Error</strong><span class="pill pill-danger">Failed</span></div>' +
      '<div class="item-meta">' + esc(msg) + "</div>";
  }

  navRows.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      navRows.forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      });
      Object.entries(panels).forEach(([k, el]) => {
        el.classList.toggle("active", k === target);
      });
      clearResults();
      if (target === "passgen" && document.getElementById("pass-output").textContent === "Click Generate") {
        runPassGen();
      }
    });
  });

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
      const detectedEl = document.getElementById("detected-backups");
      const backupPathEl = document.getElementById("backup-path");
      if (detectedEl && Array.isArray(meta.detectedBackups) && meta.detectedBackups.length > 0) {
        detectedEl.innerHTML = "";
        meta.detectedBackups.forEach((b) => {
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

  // --- 1. iPhone Backup ---
  document.getElementById("btn-scan-backup").addEventListener("click", async () => {
    const path = document.getElementById("backup-path").value.trim();
    if (!path) return showError("Enter a local iPhone backup folder path.");
    showLoading("Scanning iPhone backup...");
    try {
      const r = await fetch("/api/scan/iphone-backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path }),
      });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "Backup scan failed.");
      let pill = '<span class="pill pill-clean">No Matches</span>';
      if (d.status === "encrypted") pill = '<span class="pill pill-warn">Encrypted</span>';
      else if (d.status === "matches") pill = '<span class="pill pill-danger">Matches Detected</span>';

      let html = '<div class="res-head"><strong>iPhone Backup</strong>' + pill + "</div>";
      if (d.message) {
        html += '<div class="item-meta">' + esc(d.message) + "</div>";
      } else {
        html +=
          '<div class="stats">' +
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

  // --- 2. App Privacy (.ndjson) ---
  const ndjsonInput = document.getElementById("ndjson-file");
  const ndjsonLabel = document.getElementById("ndjson-file-label");
  const ndjsonDrop = document.getElementById("dropzone-ndjson");

  ndjsonInput.addEventListener("change", () => {
    selectedNDJSON = ndjsonInput.files && ndjsonInput.files[0] ? ndjsonInput.files[0] : null;
    ndjsonLabel.textContent = selectedNDJSON ? "Selected: " + selectedNDJSON.name : "Settings -> Privacy & Security -> App Privacy Report";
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
    showLoading("Checking domains...");
    try {
      let r;
      if (selectedNDJSON) {
        const fd = new FormData();
        fd.append("file", selectedNDJSON);
        r = await fetch("/api/scan/ndjson", { method: "POST", body: fd });
      } else {
        r = await fetch("/api/scan/ndjson", { method: "POST", headers: { "Content-Type": "text/plain" }, body: pasted });
      }
      const d = await r.json();
      if (!r.ok) return showError(d.error || "Check failed.");
      const pill = d.status === "matches" ? '<span class="pill pill-danger">Matches Detected</span>' : '<span class="pill pill-clean">No Matches</span>';
      let html =
        '<div class="res-head"><strong>App Privacy</strong>' + pill + "</div>" +
        '<div class="stats">' +
        "<span>Lines: <strong>" + d.linesParsed + "</strong></span>" +
        "<span>Unique domains: <strong>" + d.uniqueDomains + "</strong></span>" +
        "<span>Matches: <strong>" + (d.matches ? d.matches.length : 0) + "</strong></span>" +
        "</div>";
      if ((d.matches || []).length) {
        html += '<div class="list-group">' + d.matches.map((m) =>
          '<div class="list-item"><div class="list-item-top"><span class="item-title">' + esc(m.indicator) + '</span><span class="pill pill-danger">Match</span></div>' +
          '<div class="item-meta">' + esc(m.domain) + (m.bundleId ? " · " + esc(m.bundleId) : "") + "</div></div>"
        ).join("") + "</div>";
      }
      if (d.status === "clean") html += '<div class="scope-note">No match does not prove a device is uncompromised.</div>';
      resultsEl.classList.remove("hidden");
      resultsEl.innerHTML = html;
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- 3. Android USB (ADB) ---
  document.getElementById("btn-scan-adb").addEventListener("click", async () => {
    showLoading("Scanning connected Android...");
    try {
      const r = await fetch("/api/scan/adb", { method: "POST" });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "ADB scan failed.");
      let pill = '<span class="pill pill-clean">No Alerts</span>';
      if (d.status === "matches") pill = '<span class="pill pill-danger">Alerts Detected</span>';
      else if (d.status !== "clean") pill = '<span class="pill pill-warn">Action Needed</span>';
      let html = '<div class="res-head"><strong>Android USB</strong>' + pill + "</div>";
      if (d.message) {
        html += '<div class="item-meta">' + esc(d.message) + "</div>";
      } else {
        html +=
          '<div class="stats">' +
          "<span>Device: <strong>" + esc(d.deviceSerial) + "</strong></span>" +
          "<span>Total apps: <strong>" + d.totalPackages + "</strong></span>" +
          "<span>Sideloaded: <strong>" + d.sideloadedCount + "</strong></span>" +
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

  // --- 4. Room Sweep ---
  document.getElementById("btn-room-sweep").addEventListener("click", async () => {
    const subnet = document.getElementById("sweep-subnet").value.trim();
    showLoading("Sweeping local LAN...");
    try {
      const r = await fetch("/api/tools/room-sweep", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subnet }),
      });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "Room Sweep failed.");
      const hosts = d.hosts || [];
      let html =
        '<div class="res-head"><strong>Room Sweep · ' + esc(d.subnet) + '</strong><span class="pill pill-info">' + hosts.length + ' devices</span></div>' +
        '<div class="stats">' +
        "<span>Local IP: <strong>" + esc(d.localIP || "—") + "</strong></span>" +
        "<span>Gateway: <strong>" + esc(d.gatewayIP || "—") + "</strong></span>" +
        "<span>Time: <strong>" + (d.durationMs / 1000).toFixed(1) + "s</strong></span>" +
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
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  // --- 5. PassGen ---
  const pgModes = document.querySelectorAll("[data-pgmode]");
  const pgLen = document.getElementById("pg-length");
  const pgWords = document.getElementById("pg-words");
  pgLen.addEventListener("input", () => { document.getElementById("pg-len-val").textContent = pgLen.value; });
  pgWords.addEventListener("input", () => { document.getElementById("pg-words-val").textContent = pgWords.value; });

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

  // --- 6. Scam Shield ---
  document.getElementById("btn-scam-check").addEventListener("click", async () => {
    const input = document.getElementById("scam-input").value.trim();
    if (!input) return showError("Enter a URL or domain to inspect.");
    showLoading("Inspecting link...");
    try {
      const r = await fetch("/api/tools/scam-shield", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input, live: document.getElementById("scam-live").checked }),
      });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "Link check failed.");
      const pill = d.verdict === "high"
        ? '<span class="pill pill-danger">High Risk (' + d.score + '/100)</span>'
        : d.verdict === "caution"
          ? '<span class="pill pill-warn">Caution (' + d.score + '/100)</span>'
          : '<span class="pill pill-clean">Clean (' + d.score + '/100)</span>';

      let html = '<div class="res-head"><strong>' + esc(d.host) + "</strong>" + pill + "</div>";
      const stats = [];
      if (d.dnsIPs && d.dnsIPs.length) stats.push("<span>DNS: <strong>" + esc(d.dnsIPs.join(", ")) + "</strong></span>");
      if (d.tlsValid !== undefined && d.tlsValid !== null) {
        stats.push("<span>TLS: <strong>" + (d.tlsValid ? (esc(d.tlsIssuer || "Valid") + (d.tlsExpiresIn != null ? " (" + d.tlsExpiresIn + "d)" : "")) : "Invalid") + "</strong></span>");
      }
      if (d.finalURL) stats.push("<span>Final URL: <strong>" + esc(d.finalURL) + "</strong></span>");
      if (stats.length) html += '<div class="stats">' + stats.join("") + "</div>";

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

  // --- 7. Photo Cleaner ---
  const photoInput = document.getElementById("photo-file");
  const photoDrop = document.getElementById("dropzone-photo");
  const photoLabel = document.getElementById("photo-file-label");

  async function processPhoto(file) {
    if (!file) return;
    photoLabel.textContent = "Cleaning " + file.name + "...";
    showLoading("Stripping EXIF & GPS locally...");
    try {
      const fd = new FormData();
      fd.append("file", file);
      const r = await fetch("/api/tools/photo-clean", { method: "POST", body: fd });
      const d = await r.json();
      if (!r.ok) return showError(d.error || "Could not clean photo.");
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

  loadMeta();
})();
