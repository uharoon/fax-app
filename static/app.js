(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf"]').content;
  const MAX_BYTES = 20 * 1024 * 1024;
  const ALLOWED = ["pdf", "tif", "tiff", "jpg", "jpeg", "png", "doc", "docx", "rtf", "txt"];

  const state = { data: null, filter: "all", query: "", file: null, openId: null, sending: false };

  // ---------- helpers ----------
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function prettyNumber(n) {
    if (!n) return "Unknown number";
    const m = /^\+1(\d{3})(\d{3})(\d{4})$/.exec(n);
    return m ? `(${m[1]}) ${m[2]}-${m[3]}` : n;
  }

  function ago(isoStamp) {
    if (!isoStamp) return "";
    const secs = Math.max(0, (Date.now() - new Date(isoStamp).getTime()) / 1000);
    if (secs < 45) return "just now";
    if (secs < 3600) return `${Math.round(secs / 60)} min ago`;
    if (secs < 86400) return `${Math.round(secs / 3600)} hr ago`;
    const d = new Date(isoStamp);
    const sameYear = d.getFullYear() === new Date().getFullYear();
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: sameYear ? undefined : "numeric" });
  }

  const fullTime = (isoStamp) => (isoStamp ? new Date(isoStamp).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");
  const clock = (isoStamp) => (isoStamp ? new Date(isoStamp).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", second: "2-digit" }) : "");

  function fileSize(bytes) {
    return bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }

  const ICON = {
    check: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    cross: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>',
    warn: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M12 6v8M12 18v.5"/></svg>',
    dash: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M7 12h10"/></svg>',
    spin: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M12 3a9 9 0 1 0 9 9"/></svg>',
    clock: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    out: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17 17 7"/><path d="M9 7h8v8"/></svg>',
    in: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 7 7 17"/><path d="M15 17H7V9"/></svg>',
  };

  const STATUS = {
    queued: { label: "Queued", tone: "active", step: 1 },
    initiated: { label: "Starting", tone: "active", step: 1 },
    "media.processed": { label: "Preparing", tone: "active", step: 2 },
    originated: { label: "Dialing", tone: "active", step: 3 },
    sending: { label: "Sending", tone: "active", step: 3 },
    delivered: { label: "Delivered", tone: "good", step: 4 },
    receiving: { label: "Receiving", tone: "active", step: 1 },
    "media.processing": { label: "Processing", tone: "active", step: 2 },
    received: { label: "Received", tone: "good", step: 3 },
    failed: { label: "Failed", tone: "critical", step: 0 },
    retry_wait: { label: "Will try again", tone: "waiting", step: 0 },
    retrying: { label: "Trying again", tone: "active", step: 1 },
  };
  const statusOf = (fax) => STATUS[fax.status] || { label: fax.status, tone: "active", step: 1 };
  const isActive = (fax) => ["active", "waiting"].includes(statusOf(fax).tone);
  const shortTime = (isoStamp) => (isoStamp ? new Date(isoStamp).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }) : "");

  const EVENT_LABEL = {
    "app.submitted": "Handed to Telnyx",
    "fax.queued": "Queued",
    "fax.media.processed": "Document prepared",
    "fax.sending.started": "Dialing and sending",
    "fax.delivered": "Delivered",
    "fax.failed": "Failed",
    "fax.receiving.started": "Incoming fax started",
    "fax.media.processing.started": "Processing the document",
    "fax.received": "Received",
    "app.retry_scheduled": "Did not go through, will try again",
    "app.retry_sent": "Trying again",
    "app.retry_cancelled": "You stopped further attempts",
  };

  function toast(message) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    $("toasts").appendChild(el);
    setTimeout(() => el.remove(), 5000);
  }

  async function getJSON(url) {
    const resp = await fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin" });
    if (resp.status === 401) {
      location.href = "login";
      throw new Error("signed out");
    }
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  function setHTML(el, html) {
    if (el._html !== html) { el.innerHTML = html; el._html = html; }
  }

  // ---------- rendering ----------
  function badge(fax) {
    const s = statusOf(fax);
    const icon = s.tone === "good" ? ICON.check : s.tone === "critical" ? ICON.cross : s.tone === "waiting" ? ICON.clock : ICON.spin;
    return `<span class="badge" data-tone="${s.tone}">${icon}${esc(s.label)}</span>`;
  }

  function steps(fax) {
    const total = fax.direction === "inbound" ? 3 : 4;
    const on = statusOf(fax).step;
    let html = '<span class="steps" aria-hidden="true">';
    for (let i = 1; i <= total; i++) html += `<i class="${i <= on ? "on" : ""}"></i>`;
    return html + "</span>";
  }

  function renderHealth(health) {
    const pill = $("health-pill");
    pill.dataset.state = health.overall;
    $("health-pill-text").textContent =
      health.overall === "good" ? "Everything is working" : health.overall === "warning" ? "Needs attention" : "Problem found";
    pill.title = $("health-pill-text").textContent;

    setHTML($("health-list"), health.items
      .map((item) => {
        const icon = { good: ICON.check, warning: ICON.warn, critical: ICON.cross, off: ICON.dash }[item.state] || ICON.dash;
        const when = item.at ? ` ${esc(ago(item.at))}` : "";
        return `<li><span class="health-icon" data-state="${esc(item.state)}">${icon}</span>
          <div><div class="health-label">${esc(item.label)}</div><div class="health-text">${esc(item.text)}${when}</div></div></li>`;
      })
      .join(""));
  }

  function renderStats(s) {
    const rate = s.success_rate == null ? "No finished faxes yet" : `${s.success_rate}% delivered successfully`;
    const tiles = [
      ["Sent", s.sent, s.in_progress ? `${s.in_progress} in progress` : "Outgoing faxes"],
      ["Delivered", s.delivered, rate],
      ["Failed", s.failed, s.failed ? "Open one to see why" : "None"],
      ["Received", s.received, "Incoming faxes"],
      ["Pages", s.pages, "Sent and received"],
    ];
    setHTML($("stats"), tiles
      .map(([label, value, note]) => `<div class="stat"><div class="stat-label">${label}</div><div class="stat-value">${Number(value).toLocaleString()}</div><div class="stat-note">${esc(note)}</div></div>`)
      .join(""));
  }

  function matches(fax) {
    const f = state.filter;
    if (f === "active" && !isActive(fax)) return false;
    if (f === "sent" && fax.direction !== "outbound") return false;
    if (f === "received" && fax.direction !== "inbound") return false;
    if (f === "failed" && fax.status !== "failed") return false;
    if (!state.query) return true;
    const q = state.query.toLowerCase();
    const digits = q.replace(/\D/g, "");
    const hay = `${fax.to || ""} ${fax.from || ""} ${fax.filename || ""}`.toLowerCase();
    return hay.includes(q) || (digits.length >= 3 && hay.replace(/\D/g, "").includes(digits));
  }

  function renderList() {
    const faxes = state.data.faxes;
    const active = faxes.filter(isActive).length;
    const failed = faxes.filter((f) => f.status === "failed").length;
    $("count-active").textContent = active || "";
    $("count-failed").textContent = failed || "";

    const shown = faxes.filter(matches);
    setHTML($("list"), shown
      .map((fax) => {
        const inbound = fax.direction === "inbound";
        const other = inbound ? fax.from : fax.to;
        const parts = [inbound ? "Received" : fax.filename || "Sent"];
        if (fax.pages) parts.push(`${fax.pages} page${fax.pages === 1 ? "" : "s"}`);
        if (fax.max_attempts > 1 && (fax.attempt > 1 || fax.status === "retry_wait")) parts.push(`Attempt ${fax.attempt} of ${fax.max_attempts}`);
        const extra = fax.status === "retry_wait"
          ? `<span class="row-reason">${esc(fax.failure_text || "It did not go through.")} Next try at ${esc(shortTime(fax.next_retry_at))}.</span>`
          : fax.status === "failed" && fax.failure_text
          ? `<span class="row-reason">${esc(fax.failure_text)}</span>`
          : isActive(fax) ? steps(fax) : "";
        return `<li class="fax-row" tabindex="0" role="button" data-id="${esc(fax.id)}">
          <span class="dir" title="${inbound ? "Received" : "Sent"}">${inbound ? ICON.in : ICON.out}</span>
          <div class="row-main"><div class="row-number">${esc(prettyNumber(other))}</div><div class="row-sub">${esc(parts.join(" · "))}</div></div>
          <div class="row-status">${badge(fax)}${extra}</div>
          <div class="row-time" title="${esc(fullTime(fax.created_at))}">${esc(ago(fax.created_at))}</div>
        </li>`;
      })
      .join(""));

    const empty = $("empty");
    empty.hidden = shown.length > 0;
    if (!shown.length) {
      empty.innerHTML = faxes.length
        ? "<strong>Nothing matches</strong>Try a different filter or search."
        : "<strong>No faxes yet</strong>Send your first fax with the form above. Incoming faxes will appear here too.";
    }
  }

  function render() {
    renderHealth(state.data.health);
    renderStats(state.data.stats);
    renderList();
    $("refreshed").textContent = `Updated ${clock(new Date().toISOString())}`;
  }

  // ---------- live updates ----------
  let timer = null;
  async function refresh() {
    clearTimeout(timer);
    try {
      state.data = await getJSON("api/overview");
      render();
      if (state.openId) loadDrawer(state.openId, true);
    } catch (err) {
      if (err.message !== "signed out") {
        $("health-pill").dataset.state = "critical";
        $("health-pill-text").textContent = "Cannot reach the fax server";
      }
    }
    const busy = state.data && state.data.faxes.some(isActive);
    if (!document.hidden) timer = setTimeout(refresh, busy ? 4000 : 15000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

  // ---------- details drawer ----------
  async function loadDrawer(id, quiet) {
    let detail;
    try {
      detail = await getJSON(`api/fax/${encodeURIComponent(id)}`);
    } catch (err) {
      if (!quiet) toast("Could not load that fax.");
      return;
    }
    if (state.openId !== id) return;
    const fax = detail.fax;
    const inbound = fax.direction === "inbound";
    $("drawer-title").textContent = inbound ? "Received fax" : "Sent fax";

    const rows = [
      [inbound ? "From" : "To", prettyNumber(inbound ? fax.from : fax.to)],
      [inbound ? "To" : "From", prettyNumber(inbound ? fax.to : fax.from)],
      ["Started", fullTime(fax.created_at)],
    ];
    if (fax.pages) rows.push(["Pages", fax.pages]);
    if (fax.filename && !inbound && fax.has_file) rows.push(["Document", fax.filename]);
    if (fax.max_attempts > 1) rows.push(["Attempts", `${fax.attempt} of up to ${fax.max_attempts}`]);
    if (fax.status === "retry_wait") {
      rows.push(["Last attempt", fax.failure_text || "It did not go through."]);
      rows.push(["Next attempt", fullTime(fax.next_retry_at)]);
    }
    if (fax.status === "failed") rows.push(["Why it failed", fax.failure_text || "No reason was given."]);
    if (!fax.has_file && fax.file_note) rows.push(["Document", fax.file_note]);

    const events = detail.events.length
      ? `<ul class="timeline">${detail.events
          .map((e) => {
            const tone = e.type === "fax.failed" ? "critical" : e.type === "fax.delivered" || e.type === "fax.received" ? "good" : "";
            const detail = e.detail && e.type !== "app.retry_scheduled" ? `<small>${esc(e.detail)}</small>` : "";
            return `<li data-tone="${tone}"><span>${esc(EVENT_LABEL[e.type] || e.type)}${detail}</span><time title="${esc(fullTime(e.at))}">${esc(clock(e.at))}</time></li>`;
          })
          .join("")}</ul>`
      : '<p class="muted small">No step-by-step history was recorded for this fax.</p>';

    const actions = [];
    if (fax.has_file) actions.push(`<a class="btn" href="fax/${encodeURIComponent(fax.id)}/file" target="_blank" rel="noopener">Open document</a>`);
    if (fax.has_report) actions.push(`<a class="btn" href="fax/${encodeURIComponent(fax.id)}/report" target="_blank" rel="noopener">${fax.status === "delivered" ? "Proof of delivery" : "Transmission report"}</a>`);
    if (fax.will_retry && fax.status !== "delivered") actions.push(`<button class="btn btn-danger" data-stop="${esc(fax.id)}">Stop retrying</button>`);
    if (!inbound && fax.to) actions.push(`<button class="btn" data-again="${esc(fax.to)}">Send another to this number</button>`);
    if (inbound && fax.from) actions.push(`<button class="btn" data-again="${esc(fax.from)}">Fax this number back</button>`);

    setHTML($("drawer-body"), `
      <div><div class="detail-number">${esc(prettyNumber(inbound ? fax.from : fax.to))}</div></div>
      <div>${badge(fax)}</div>
      <dl class="kv">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
      <div class="drawer-actions">${actions.join("")}</div>
      <div><h2>Step by step</h2></div>
      ${events}`);
  }

  function openDrawer(id) {
    state.openId = id;
    $("drawer-body").innerHTML = '<p class="muted">Loading…</p>';
    $("drawer").hidden = false;
    $("scrim").hidden = false;
    loadDrawer(id, false);
  }

  function closeDrawer() {
    state.openId = null;
    $("drawer").hidden = true;
    $("scrim").hidden = true;
  }

  $("list").addEventListener("click", (e) => {
    const row = e.target.closest(".fax-row");
    if (row) openDrawer(row.dataset.id);
  });
  $("list").addEventListener("keydown", (e) => {
    const row = e.target.closest(".fax-row");
    if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDrawer(row.dataset.id); }
  });
  $("drawer-close").addEventListener("click", closeDrawer);
  $("scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && state.openId) closeDrawer(); });
  $("drawer-body").addEventListener("click", async (e) => {
    const stop = e.target.closest("[data-stop]");
    if (stop) {
      stop.disabled = true;
      try {
        const resp = await fetch(`api/fax/${encodeURIComponent(stop.dataset.stop)}/stop-retry`, {
          method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf, Accept: "application/json" },
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        toast("No further attempts will be made.");
      } catch (err) {
        toast("Could not stop the retries. Please try again.");
      }
      refresh();
      return;
    }
    const again = e.target.closest("[data-again]");
    if (!again) return;
    closeDrawer();
    $("to").value = prettyNumber(again.dataset.again);
    window.scrollTo({ top: 0, behavior: "smooth" });
    $("to").focus();
  });

  // ---------- filters ----------
  $("tabs").addEventListener("click", (e) => {
    const tab = e.target.closest("button[data-filter]");
    if (!tab) return;
    state.filter = tab.dataset.filter;
    for (const b of $("tabs").querySelectorAll("button")) b.setAttribute("aria-selected", String(b === tab));
    if (state.data) renderList();
  });
  $("search").addEventListener("input", (e) => {
    state.query = e.target.value.trim();
    if (state.data) renderList();
  });

  // ---------- send form ----------
  function showError(message) {
    const box = $("form-error");
    box.textContent = message || "";
    box.hidden = !message;
  }

  function setFile(file) {
    if (file) {
      const ext = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "";
      if (!ALLOWED.includes(ext)) return showError("That file type cannot be faxed. Use a PDF, image or Word document.");
      if (file.size > MAX_BYTES) return showError("That file is larger than 20 MB. Choose a smaller one.");
      showError("");
    }
    state.file = file || null;
    $("drop-empty").hidden = !!file;
    $("drop-file").hidden = !file;
    if (file) {
      $("file-name").textContent = file.name;
      $("file-size").textContent = fileSize(file.size);
    } else {
      $("file").value = "";
    }
  }

  const drop = $("drop");
  $("file").addEventListener("change", (e) => setFile(e.target.files[0]));
  $("file-clear").addEventListener("click", (e) => { e.preventDefault(); setFile(null); });
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("file").click(); } });
  for (const name of ["dragenter", "dragover"]) drop.addEventListener(name, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const name of ["dragleave", "drop"]) drop.addEventListener(name, (e) => { e.preventDefault(); drop.classList.remove("over"); });
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); });

  function validNumber(raw) {
    const cleaned = raw.replace(/[\s\-().]/g, "");
    return /^\+?[1-9]\d{6,14}$/.test(cleaned);
  }

  function setSending(on) {
    state.sending = on;
    $("send-btn").disabled = on;
    $("send-btn").textContent = on ? "Sending…" : "Send fax";
    $("progress").hidden = !on;
    if (!on) $("progress-bar").style.width = "0";
  }

  $("send-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (state.sending) return;
    const to = $("to").value.trim();
    if (!validNumber(to)) { showError("Enter the fax number, including the area code."); $("to").focus(); return; }
    if (!state.file) return showError("Choose a document to send.");
    showError("");

    const form = new FormData();
    form.append("to", to);
    form.append("document", state.file);
    if ($("retry").checked) {
      form.append("retry", "1");
      form.append("max_attempts", $("max-attempts").value);
    }

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "api/send");
    xhr.setRequestHeader("X-CSRF-Token", csrf);
    xhr.setRequestHeader("Accept", "application/json");
    xhr.upload.addEventListener("progress", (ev) => {
      if (ev.lengthComputable) $("progress-bar").style.width = `${Math.round((ev.loaded / ev.total) * 90)}%`;
    });
    xhr.addEventListener("load", () => {
      setSending(false);
      let body = {};
      try { body = JSON.parse(xhr.responseText); } catch (err) { /* not JSON */ }
      if (xhr.status === 401) { location.href = "login"; return; }
      if (xhr.status >= 200 && xhr.status < 300 && body.fax) {
        toast(`Fax to ${prettyNumber(body.fax.to)} is on its way. Watch its progress below.`);
        $("to").value = "";
        setFile(null);
        refresh();
      } else if (xhr.status === 413) {
        showError("That file is too large to send. The limit is 20 MB.");
      } else {
        showError(body.error || "The fax could not be sent. Please try again.");
      }
    });
    xhr.addEventListener("error", () => { setSending(false); showError("Could not reach the fax server. Check your connection and try again."); });
    setSending(true);
    xhr.send(form);
  });

  // ---------- start ----------
  refresh();
})();
