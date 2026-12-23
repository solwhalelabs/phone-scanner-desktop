(function () {
  const tabs = document.querySelectorAll(".seg-btn");
  const panels = {
    backup: document.getElementById("panel-backup"),
    ndjson: document.getElementById("panel-ndjson"),
    adb: document.getElementById("panel-adb"),
  };
  const resultsEl = document.getElementById("results");
  const detectedEl = document.getElementById("detected-backups");
  const backupPathEl = document.getElementById("backup-path");
  const fileInput = document.getElementById("ndjson-file");
  const fileLabel = document.getElementById("file-label");
  const dropzone = document.getElementById("dropzone");
  const textInput = document.getElementById("ndjson-text");

  let selectedFile = null;

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      tabs.forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      });
      Object.entries(panels).forEach(([k, el]) => {
        el.classList.toggle("active", k === target);
      });
      document.body.dataset.mode = target === "adb" ? "android" : "iphone";
    });
  });

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showLoading(label) {
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = '<div class="res-head"><strong>' + esc(label) + '</strong><span class="pill pill-warn">Running</span></div>';
  }

  function showError(msg) {
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML =
      '<div class="res-head"><strong>Check Error</strong><span class="pill pill-danger">Error</span></div>' +
      '<div class="alert-meta">' + esc(msg) + "</div>";
  }

  async function loadMeta() {
    try {
      const r = await fetch("/api/meta");
      if (!r.ok) return;
      const meta = await r.json();
      const metaLine = document.getElementById("meta-line");
      if (metaLine && meta.indicatorsCount) {
        metaLine.textContent =
          meta.indicatorsCount.toLocaleString() +
          " Amnesty Tech NSO Pegasus indicators (" +
          meta.indicatorsDate +
          ") · Runs 100% on your computer.";
      }
      if (Array.isArray(meta.detectedBackups) && meta.detectedBackups.length > 0) {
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

  document.getElementById("btn-scan-backup").addEventListener("click", async () => {
    const path = backupPathEl.value.trim();
    if (!path) {
      showError("Enter a local iPhone backup folder path first.");
      return;
    }
    showLoading("Scanning iPhone backup...");
    try {
      const r = await fetch("/api/scan/iphone-backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path }),
      });
      const data = await r.json();
      if (!r.ok) return showError(data.error || "Backup scan failed.");
      renderBackupReport(data);
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  function renderBackupReport(d) {
    let pill = '<span class="pill pill-clean">No Indicator Matches</span>';
    if (d.status === "encrypted") {
      pill = '<span class="pill pill-warn">Encrypted Backup</span>';
    } else if (d.status === "matches") {
      pill = '<span class="pill pill-danger">Matches Detected</span>';
    }

    let html = '<div class="res-head"><strong>iPhone Backup Result</strong>' + pill + "</div>";
    if (d.message) {
      html += '<p class="alert-meta">' + esc(d.message) + "</p>";
    } else {
      html +=
        '<div class="stats">' +
        "<span>SMS checked: <strong>" + d.smsChecked + "</strong></span>" +
        "<span>Safari URLs: <strong>" + d.historyChecked + "</strong></span>" +
        "<span>Profiles: <strong>" + d.profilesChecked + "</strong></span>" +
        "<span>Domain matches: <strong>" + (d.matches ? d.matches.length : 0) + "</strong></span>" +
        "<span>Profile alerts: <strong>" + (d.profileAlerts ? d.profileAlerts.length : 0) + "</strong></span>" +
        "</div>";
    }

    html += '<div class="alert-list">';
    (d.matches || []).forEach((m) => {
      html +=
        '<div class="alert-item high">' +
        '<div class="alert-title">' + esc(m.indicator) + " (" + esc(m.source) + ")</div>" +
        '<div class="alert-meta">Host: ' + esc(m.domain) + (m.excerpt ? " · " + esc(m.excerpt) : "") + "</div>" +
        "</div>";
    });
    (d.profileAlerts || []).forEach((p) => {
      html +=
        '<div class="alert-item ' + esc(p.severity) + '">' +
        '<div class="alert-title">Profile: ' + esc(p.displayName) + "</div>" +
        '<div class="alert-meta">' + esc((p.reasons || []).join(" · ")) +
        (p.organization ? " · Org: " + esc(p.organization) : "") +
        "</div></div>";
    });
    if (d.status === "clean") {
      html += '<div class="alert-meta">No match does not prove a device is uncompromised.</div>';
    }
    if ((d.notes || []).length > 0) {
      html += '<div class="alert-meta">' + d.notes.map(esc).join("<br>") + "</div>";
    }
    html += "</div>";
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = html;
  }

  fileInput.addEventListener("change", () => {
    selectedFile = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
    fileLabel.textContent = selectedFile ? "Selected: " + selectedFile.name : "Matches locally against 1,438 Amnesty NSO Pegasus indicators";
  });

  ["dragenter", "dragover"].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add("drag");
    });
  });
  ["dragleave", "drop"].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove("drag");
    });
  });
  dropzone.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      selectedFile = e.dataTransfer.files[0];
      fileLabel.textContent = "Selected: " + selectedFile.name;
    }
  });

  document.getElementById("btn-scan-ndjson").addEventListener("click", async () => {
    const pasted = textInput.value.trim();
    if (!selectedFile && !pasted) {
      showError("Select an .ndjson file or paste domains to check.");
      return;
    }
    showLoading("Checking domains locally...");
    try {
      let r;
      if (selectedFile) {
        const fd = new FormData();
        fd.append("file", selectedFile);
        r = await fetch("/api/scan/ndjson", { method: "POST", body: fd });
      } else {
        r = await fetch("/api/scan/ndjson", {
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: pasted,
        });
      }
      const data = await r.json();
      if (!r.ok) return showError(data.error || "Check failed.");
      renderNDJSONReport(data);
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  function renderNDJSONReport(d) {
    const pill =
      d.status === "matches"
        ? '<span class="pill pill-danger">Matches Detected</span>'
        : '<span class="pill pill-clean">No Indicator Matches</span>';
    let html =
      '<div class="res-head"><strong>App Privacy Result</strong>' + pill + "</div>" +
      '<div class="stats">' +
      "<span>Lines parsed: <strong>" + d.linesParsed + "</strong></span>" +
      "<span>Unique domains: <strong>" + d.uniqueDomains + "</strong></span>" +
      "<span>Matches: <strong>" + (d.matches ? d.matches.length : 0) + "</strong></span>" +
      '</div><div class="alert-list">';
    if (d.status === "clean") {
      html += '<div class="alert-meta">No match does not prove a device is uncompromised.</div>';
    }
    (d.matches || []).forEach((m) => {
      html +=
        '<div class="alert-item high">' +
        '<div class="alert-title">' + esc(m.indicator) + "</div>" +
        '<div class="alert-meta">Host: ' + esc(m.domain) +
        (m.bundleId ? " · App: " + esc(m.bundleId) : "") +
        (m.timestamp ? " · " + esc(m.timestamp) : "") +
        "</div></div>";
    });
    html += "</div>";
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = html;
  }

  document.getElementById("btn-scan-adb").addEventListener("click", async () => {
    showLoading("Scanning connected Android via ADB...");
    try {
      const r = await fetch("/api/scan/adb", { method: "POST" });
      const data = await r.json();
      if (!r.ok) return showError(data.error || "ADB scan failed.");
      renderADBReport(data);
    } catch (e) {
      showError(e.message || "Request failed.");
    }
  });

  function renderADBReport(d) {
    let pill = '<span class="pill pill-clean">No Alerts</span>';
    if (d.status === "matches") {
      pill = '<span class="pill pill-danger">Alerts Detected</span>';
    } else if (d.status !== "clean") {
      pill = '<span class="pill pill-warn">Action Needed</span>';
    }
    let html = '<div class="res-head"><strong>Android ADB Result</strong>' + pill + "</div>";
    if (d.message) {
      html += '<p class="alert-meta">' + esc(d.message) + "</p>";
    } else {
      html +=
        '<div class="stats">' +
        "<span>Device: <strong>" + esc(d.deviceSerial) + "</strong></span>" +
        "<span>Total apps: <strong>" + d.totalPackages + "</strong></span>" +
        "<span>User apps: <strong>" + d.userPackages + "</strong></span>" +
        "<span>Sideloaded: <strong>" + d.sideloadedCount + "</strong></span>" +
        "<span>Alerts: <strong>" + (d.alerts ? d.alerts.length : 0) + "</strong></span>" +
        "</div>";
    }
    html += '<div class="alert-list">';
    if (d.status === "clean") {
      html += '<div class="alert-meta">No match does not prove a device is uncompromised.</div>';
    }
    (d.alerts || []).forEach((a) => {
      html +=
        '<div class="alert-item ' + esc(a.severity) + '">' +
        '<div class="alert-title">' + esc(a.package) + "</div>" +
        '<div class="alert-meta">' + esc((a.reasons || []).join(" · ")) +
        (a.sensitivePermissions && a.sensitivePermissions.length
          ? "<br>Permissions: " + esc(a.sensitivePermissions.join(", "))
          : "") +
        "</div></div>";
    });
    html += "</div>";
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = html;
  }

  loadMeta();
})();
