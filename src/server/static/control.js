/* UniThreat start console — mode selection, launch and browser shutdown. */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const modeInputs = Array.from(document.querySelectorAll('input[name="mode"]'));
  let confirming = false;
  let starting = false;
  let running = false;

  async function api(path, opts) {
    const res = await fetch(path, opts);
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (!res.ok) {
      const detail = body && body.detail ? body.detail : (path + " -> " + res.status);
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    return body;
  }

  function showError(message) {
    const banner = $("error-banner");
    banner.textContent = message;
    banner.hidden = false;
  }

  function clearError() {
    $("error-banner").hidden = true;
    $("error-banner").textContent = "";
  }

  function setMode(mode) {
    modeInputs.forEach((input) => {
      const selected = input.value === mode;
      input.checked = selected;
      const option = $("option-" + input.value);
      option.classList.toggle("is-selected", selected);
    });
    $("replay-settings").hidden = mode !== "replay";
    $("live-settings").hidden = mode !== "live";
  }

  function updateNetwork(status) {
    $("network-value").textContent = status.network || "not detected";
  }

  function applyUpdate(data) {
    if (!data) return;
    $("app-version").textContent = "v" + data.current;
    const info = data.update;
    if (!data.frozen || !info) {
      $("update-banner").hidden = true;
      return;
    }
    $("update-text").textContent = "UniThreat v" + info.version +
      " is available (" + info.size_mb + " MB).";
    $("update-banner").hidden = false;
  }

  function updateRunning(status) {
    running = Boolean(status.running);
    const pill = $("sensor-status");
    pill.textContent = running ? "SENSOR LIVE" : "SENSOR IDLE";
    pill.classList.toggle("live", running);
    $("start-label").textContent = running ? "Open dashboard" : "Start detection";
  }

  async function hydrate() {
    try {
      const [status, cfg] = await Promise.all([
        api("/api/app/status"), api("/api/config"),
      ]);
      const mode = status.running && status.mode === "live" ? "live" : "replay";
      setMode(mode);
      $("pcap-path").value = status.pcap ||
        (cfg.capture && cfg.capture.replay && cfg.capture.replay.pcap_path) ||
        "data/demo/demo_traffic.pcap";
      if (cfg.capture && cfg.capture.interface) {
        $("interface").value = cfg.capture.interface;
      }
      if (cfg.capture && cfg.capture.direction) {
        $("direction").value = cfg.capture.direction;
      }
      updateNetwork(status);
      updateRunning(status);
    } catch (e) {
      showError("Could not read sensor status: " + e.message);
    }
    try { applyUpdate(await api("/api/app/update")); }
    catch (e) { /* update check is best-effort */ }
  }

  modeInputs.forEach((input) => {
    input.addEventListener("change", () => {
      clearError();
      setMode(input.value);
    });
  });

  $("refresh-network").addEventListener("click", async () => {
    const button = $("refresh-network");
    button.disabled = true;
    button.textContent = "Refreshing…";
    try {
      const report = await api("/api/network/refresh", { method: "POST" });
      $("network-value").textContent = report.network;
      clearError();
    } catch (e) {
      showError("Network refresh failed: " + e.message);
    } finally {
      button.disabled = false;
      button.textContent = "Refresh";
    }
  });

  $("start-detection").addEventListener("click", async () => {
    if (starting) return;
    if (running) { window.location.href = "/"; return; }
    clearError();
    const mode = $("option-replay").classList.contains("is-selected")
      ? "replay" : "live";
    const body = {
      mode: mode,
      pcap: $("pcap-path").value.trim(),
      interface: $("interface").value.trim(),
      direction: $("direction").value,
    };
    starting = true;
    const button = $("start-detection");
    button.disabled = true;
    $("start-label").textContent = "Starting…";
    try {
      const status = await api("/api/app/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      updateRunning(status);
      $("start-label").textContent = "Opening dashboard…";
      for (const w of status.warnings || []) showError(w);
      window.setTimeout(() => { window.location.href = "/"; }, 450);
    } catch (e) {
      showError("Could not start detection: " + e.message);
      $("start-label").textContent = "Start detection";
      starting = false;
      button.disabled = false;
    }
  });

  let updateConfirm = false;
  $("update-now").addEventListener("click", async () => {
    const btn = $("update-now");
    if (!updateConfirm) {
      updateConfirm = true;
      btn.textContent = "Click again to install";
      btn.classList.add("confirm");
      window.setTimeout(() => {
        updateConfirm = false;
        btn.textContent = "Update now";
        btn.classList.remove("confirm");
      }, 5000);
      return;
    }
    updateConfirm = false;
    btn.disabled = true;
    btn.textContent = "Downloading…";
    clearError();
    try {
      await api("/api/app/update/install", { method: "POST" });
    } catch (e) {
      showError("Update failed: " + e.message);
      btn.disabled = false;
      btn.textContent = "Update now";
      return;
    }
    $("start-view").hidden = true;
    $("stopped-title").textContent = "Updating UniThreat";
    $("stopped-body").textContent =
      "The new version will open automatically. You can close this tab.";
    $("stopped-view").hidden = false;
  });

  $("shutdown-app").addEventListener("click", async () => {
    const button = $("shutdown-app");
    if (!confirming) {
      confirming = true;
      button.textContent = "Click again to confirm shut down";
      button.classList.add("confirm");
      window.setTimeout(() => {
        if (confirming) {
          confirming = false;
          button.textContent = "Shut down app";
          button.classList.remove("confirm");
        }
      }, 5000);
      return;
    }
    confirming = false;
    button.disabled = true;
    button.textContent = "Shutting down…";
    try {
      await api("/api/app/shutdown", { method: "POST" });
    } catch (e) {
      if (e.message.indexOf("409") === -1) {
        showError("Could not shut down: " + e.message);
        button.disabled = false;
        button.textContent = "Shut down app";
        return;
      }
      showError(e.message);
      button.disabled = false;
      button.textContent = "Shut down app";
      return;
    }
    $("start-view").hidden = true;
    $("stopped-view").hidden = false;
  });

  hydrate();
  window.setInterval(async () => {
    try { updateRunning(await api("/api/app/status")); } catch (e) { /* offline */ }
  }, 2500);
})();
