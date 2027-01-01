/* dgfs Embedded Web Management Console & Global POSIX File Manager
 * Pure vanilla ES6+ — zero external dependencies, strict CSRF cookie auth,
 * live SSE telemetry charts, dual-pane drag-and-drop cross-backend File Manager. */
(() => {
  "use strict";

  const state = {
    view: "overview",
    user: null,
    csrf: "",
    stats: null,
    rbac: null,
    sse: null,
    dualPane: false,
    activePane: 0,
    panes: [
      { path: "/", entries: [] },
      { path: "/", entries: [] },
    ],
    inspector: { path: null, entry: null, dirty: false },
    history: [], // rolling 60s { fuseRate, peerRate }
    prevCounters: null,
  };

  const $ = (id) => document.getElementById(id);

  // -------------------------------------------------------------------------
  // Formatting & UI Utilities
  // -------------------------------------------------------------------------
  function fmtBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n.toFixed(n >= 100 ? 0 : 1)) + " " + units[i];
  }

  function fmtInt(n) {
    return (Number(n) || 0).toLocaleString("en-US");
  }

  function fmtMode(mode) {
    const p = mode & 0o7777;
    const oct = p.toString(8).padStart(4, "0");
    const bits = "rwxrwxrwx";
    let sym = "";
    for (let i = 0; i < 9; i++) {
      sym += (p & (1 << (8 - i))) ? bits[i] : "-";
    }
    return { oct, sym };
  }

  function escHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("toasts").appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  function backendBadge(kind, name) {
    const cls = kind === "s3" ? "badge-violet" : (kind === "mounted" && name.includes("nfs") ? "badge-amber" : kind === "mounted" ? "badge-cyan" : "badge-muted");
    return `<span class="badge ${cls}">${escHtml(name || kind)}</span>`;
  }

  function syncBadge(sync) {
    if (sync === "wal_staged") return `<span class="badge badge-amber">WAL Staged</span>`;
    if (sync === "rename_pending") return `<span class="badge badge-violet">Move Pending</span>`;
    if (sync === "cow_shared") return `<span class="badge badge-cyan">CoW Shared</span>`;
    return `<span class="badge badge-emerald">Synced</span>`;
  }

  // -------------------------------------------------------------------------
  // Authenticated API Wrapper (HttpOnly Cookie + X-CSRF-Token)
  // -------------------------------------------------------------------------
  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.csrf && opts.method && opts.method !== "GET" && opts.method !== "HEAD") {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const resp = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { headers }));
    if (resp.status === 401) {
      showAuthModal();
      throw new Error("Authentication required");
    }
    const ctype = resp.headers.get("content-type") || "";
    const data = ctype.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      throw new Error((data && data.error) || `HTTP ${resp.status}`);
    }
    return data;
  }

  // -------------------------------------------------------------------------
  // Authentication Flow
  // -------------------------------------------------------------------------
  function showAuthModal() {
    $("auth-modal").classList.remove("hidden");
    setTimeout(() => $("auth-token").focus(), 40);
  }

  function hideAuthModal() {
    $("auth-modal").classList.add("hidden");
    $("auth-error").classList.add("hidden");
    $("auth-token").value = "";
  }

  function applySession(user, csrf) {
    state.user = user;
    if (csrf) state.csrf = csrf;
    $("user-name").textContent = user.username + (user.is_admin ? " (admin)" : "");
    $("user-uid").textContent = `uid=${user.uid} gid=${user.gid}` + (user.read_only ? " · RO" : "");
    $("user-avatar").textContent = (user.username || "U").slice(0, 1).toUpperCase();
  }

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const token = $("auth-token").value.trim();
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Invalid token");
      applySession(data.user, data.csrf_token);
      hideAuthModal();
      toast(`Signed in as ${data.user.username} (uid=${data.user.uid})`);
      bootstrapLive();
    } catch (err) {
      $("auth-error").textContent = err.message;
      $("auth-error").classList.remove("hidden");
    }
  });

  $("btn-logout").addEventListener("click", async () => {
    await fetch("/api/v1/auth/logout", { method: "POST", credentials: "same-origin" });
    if (state.sse) { state.sse.close(); state.sse = null; }
    state.user = null;
    state.csrf = "";
    showAuthModal();
  });

  // -------------------------------------------------------------------------
  // Live SSE Telemetry Stream & Canvas Chart
  // -------------------------------------------------------------------------
  function startSse() {
    if (state.sse) state.sse.close();
    const ind = $("sse-indicator");
    const lbl = $("sse-label");
    ind.className = "sse-status";
    lbl.textContent = "Connecting…";

    const es = new EventSource("/api/v1/events", { withCredentials: true });
    state.sse = es;
    es.addEventListener("stats", (ev) => {
      ind.className = "sse-status live";
      lbl.textContent = "Live SSE · 1s";
      try {
        const snap = JSON.parse(ev.data);
        ingestStats(snap);
      } catch (_) {}
    });
    es.onerror = () => {
      ind.className = "sse-status err";
      lbl.textContent = "Reconnecting…";
    };
  }

  function ingestStats(s) {
    const prev = state.prevCounters;
    let fuseRate = 0, peerRate = 0;
    if (prev && s.mount.ts_s > prev.ts_s) {
      const dt = Math.max(1, s.mount.ts_s - prev.ts_s);
      fuseRate = Math.max(0, (s.fuse.requests - prev.fuse) / dt);
      const curPeer = s.coherence.wire_frames_tx + s.coherence.wire_frames_rx + s.tikv.one_pc_commits + s.tikv.async_commits;
      peerRate = Math.max(0, (curPeer - prev.peer) / dt);
    }
    state.prevCounters = {
      ts_s: s.mount.ts_s,
      fuse: s.fuse.requests,
      peer: s.coherence.wire_frames_tx + s.coherence.wire_frames_rx + s.tikv.one_pc_commits + s.tikv.async_commits,
    };
    state.history.push({ fuseRate, peerRate });
    if (state.history.length > 60) state.history.shift();
    state.stats = s;
    renderStats();
  }

  function renderStats() {
    const s = state.stats;
    if (!s) return;

    $("brand-mount").textContent = s.mount.mountpoint;
    $("mount-meta-pill").textContent = `member=${s.mount.member_id} · peer=${s.mount.peer_addr} · up ${s.mount.uptime_s}s`;
    $("nav-backend-count").textContent = String(s.backends.length);

    // Tripwires
    const tw = s.tripwires.total;
    const tp = $("tripwire-pill");
    const tb = $("tripwire-banner");
    if (tw === 0) {
      tp.className = "tripwire-pill ok";
      tp.innerHTML = `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="20 6 9 17 4 12"/></svg><span>0 Tripwires</span>`;
      tb.classList.add("hidden");
    } else {
      tp.className = "tripwire-pill fired";
      tp.textContent = `${tw} Tripwire(s) Fired!`;
      tb.textContent = `ALERT: ${tw} invariant tripwire(s) fired (wire_tamper=${s.tripwires.wire_auth_tamper}, rbac_unauth=${s.tripwires.security_unauthorized_control_record}, tikv_unsorted=${s.tripwires.tikv_unsorted_pessimistic_locks})`;
      tb.classList.remove("hidden");
    }

    // Hero KPIs
    const last = state.history[state.history.length - 1] || { fuseRate: 0, peerRate: 0 };
    $("kpi-fuse-ops").textContent = fmtInt(s.fuse.requests);
    $("kpi-fuse-sub").textContent = `${last.fuseRate.toFixed(1)} ops/s · ${fmtInt(s.fuse.uring_commits)} ring commits · ${fmtInt(s.fuse.errors)} err`;

    const tikvTot = s.tikv.one_pc_commits + s.tikv.async_commits + s.tikv.two_pc_fallbacks;
    const pct1pc = tikvTot > 0 ? Math.round((s.tikv.one_pc_commits * 100) / tikvTot) : 100;
    $("kpi-tikv-ratio").textContent = `1PC ${pct1pc}%`;
    $("kpi-tikv-total").textContent = fmtInt(tikvTot);
    $("kpi-tikv-sub").textContent = `${fmtInt(s.tikv.one_pc_commits)} 1PC · ${fmtInt(s.tikv.async_commits)} Async · ${fmtInt(s.tikv.pessimistic_locks)} Pess`;

    $("kpi-partcopy").textContent = fmtBytes(s.materializer.part_copy_bytes);
    $("kpi-wal-sub").textContent = `${fmtInt(s.wal.fsyncs)} WAL fsyncs · ${fmtBytes(s.wal.bytes_written)} staged`;

    $("kpi-tokens").textContent = fmtInt(s.coherence.token_active);
    $("kpi-locks-sub").textContent = `${fmtInt(s.coherence.token_recalls)} recalls · ${fmtInt(s.coherence.lock_fcntl_acquires)} fcntl · ${fmtInt(s.coherence.lock_flock_acquires)} flock`;

    drawChart();
    renderTopology(s);
    renderBackends(s);
    renderCoherence(s);
    renderSecurityConfig(s);
  }

  function drawChart() {
    const canvas = $("live-chart");
    if (!canvas || !canvas.offsetParent) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (w === 0 || h === 0) return;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const pad = { l: 44, r: 10, t: 12, b: 22 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;
    const maxV = Math.max(10, ...state.history.map((p) => Math.max(p.fuseRate, p.peerRate)));

    // Gridlines
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.fillStyle = "rgba(148, 163, 184, 0.72)";
    ctx.font = "11px ui-monospace, monospace";
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      const val = Math.round(maxV * (1 - i / 4));
      ctx.fillText(String(val), 4, y + 4);
    }

    const plotSeries = (key, stroke, fillTop) => {
      if (state.history.length < 2) return;
      const step = pw / 59;
      ctx.beginPath();
      state.history.forEach((pt, idx) => {
        const x = pad.l + (60 - state.history.length + idx) * step;
        const y = pad.t + ph - (pt[key] / maxV) * ph;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2;
      ctx.stroke();

      const lastX = pad.l + 59 * step;
      const firstX = pad.l + (60 - state.history.length) * step;
      ctx.lineTo(lastX, pad.t + ph);
      ctx.lineTo(firstX, pad.t + ph);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ph);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = grad;
      ctx.fill();
    };

    plotSeries("peerRate", "#a78bfa", "rgba(167, 139, 250, 0.22)");
    plotSeries("fuseRate", "#38bdf8", "rgba(56, 189, 248, 0.28)");
  }

  function renderTopology(s) {
    const bes = s.backends || [];
    const peerTxt = s.mount.peer_addr || "standalone";
    const peerShort = peerTxt.length > 22 ? peerTxt.slice(0, 21) + "…" : peerTxt;
    const count = Math.max(1, bes.length);
    const boxH = 44;
    const gap = count > 3 ? 10 : 14;
    const totalH = count * boxH + (count - 1) * gap;
    const startY = Math.max(14, Math.round((220 - totalH) / 2));

    const beNodes = bes.map((b, i) => {
      const y = startY + i * (boxH + gap);
      const cy = y + boxH / 2;
      const col = b.kind === "s3" ? "#a78bfa" : (b.mount_class === "nfs" || b.name.includes("nfs") ? "#f59e0b" : "#38bdf8");
      const label = b.mount_class && b.mount_class !== "other" ? b.mount_class : b.kind;
      return `
        <path d="M 342 110 C 368 110, 368 ${cy}, 394 ${cy}" fill="none" stroke="${col}" stroke-opacity="0.55" stroke-width="1.6" stroke-dasharray="4 3"/>
        <circle cx="342" cy="110" r="2.6" fill="#10b981"/>
        <circle cx="394" cy="${cy}" r="2.6" fill="${col}"/>
        <g clip-path="url(#be-clip-${i})">
          <rect x="394" y="${y}" width="158" height="${boxH}" rx="9" fill="rgba(20,26,36,0.9)" stroke="${col}" stroke-opacity="0.6"/>
          <text x="406" y="${y + 18}" fill="currentColor" font-size="11.5" font-weight="600">${escHtml(b.name)}</text>
          <text x="406" y="${y + 34}" fill="#7c8aa0" font-size="9.5" font-family="monospace">${escHtml(b.prefix)} · ${escHtml(label)}</text>
        </g>
      `;
    }).join("");

    const beClips = bes.map((_, i) => {
      const y = startY + i * (boxH + gap);
      return `<clipPath id="be-clip-${i}"><rect x="394" y="${y}" width="158" height="${boxH}" rx="9"/></clipPath>`;
    }).join("");

    $("topology-diagram").innerHTML = `
      <svg viewBox="0 0 560 220" preserveAspectRatio="xMidYMid meet">
        <defs>
          <clipPath id="daemon-clip"><rect x="156" y="46" width="186" height="128" rx="10"/></clipPath>
          ${beClips}
        </defs>

        <rect x="8" y="76" width="122" height="68" rx="10" fill="rgba(56,189,248,0.12)" stroke="#38bdf8" stroke-opacity="0.55"/>
        <text x="20" y="100" fill="currentColor" font-size="11.5" font-weight="650">Linux 7.4 FUSE</text>
        <text x="20" y="116" fill="#38bdf8" font-size="9.5" font-family="monospace">io_uring pools</text>
        <text x="20" y="132" fill="#7c8aa0" font-size="9.5" font-family="monospace">${fmtInt(s.fuse.requests)} ops</text>

        <line x1="130" y1="110" x2="156" y2="110" stroke="#38bdf8" stroke-width="1.8"/>
        <circle cx="130" cy="110" r="2.6" fill="#38bdf8"/>
        <circle cx="156" cy="110" r="2.6" fill="#10b981"/>

        <rect x="156" y="46" width="186" height="128" rx="10" fill="rgba(16,185,129,0.10)" stroke="#10b981" stroke-opacity="0.55"/>
        <g clip-path="url(#daemon-clip)">
          <text x="168" y="70" fill="currentColor" font-size="12" font-weight="700">dgfs Daemon</text>
          <text x="168" y="89" fill="#10b981" font-size="9.5" font-family="monospace">TiKV 1PC + PD</text>
          <text x="168" y="107" fill="#a78bfa" font-size="9.5" font-family="monospace"><title>Peer Mesh: ${escHtml(peerTxt)}</title>Peer: ${escHtml(peerShort)}</text>
          <text x="168" y="125" fill="#f59e0b" font-size="9.5" font-family="monospace">WAL: ${s.mount.wal_dir ? "NVMe Active" : "Off"}</text>
          <text x="168" y="143" fill="#38bdf8" font-size="9.5" font-family="monospace">Web: ${s.webui.tls ? "TLS 1.3 HTTPS" : "HTTP"}</text>
          <text x="168" y="161" fill="#7c8aa0" font-size="9" font-family="monospace">${fmtInt(s.coherence.token_active)} tok · ${fmtInt(s.coherence.lock_fcntl_acquires)} lk</text>
        </g>

        ${beNodes}
      </svg>
    `;
  }

  function renderBackends(s) {
    const miniHtml = s.backends.map((b) => `
      <div class="be-card" data-jump="${escHtml(b.prefix)}">
        <div class="be-card-top">
          <span class="be-card-title">${escHtml(b.name)}</span>
          ${backendBadge(b.kind, b.kind.toUpperCase())}
        </div>
        <div class="mono small">${escHtml(b.prefix)}</div>
        <div class="be-card-target mono">${escHtml(b.target)}</div>
      </div>
    `).join("");
    $("overview-backends").innerHTML = miniHtml || `<div class="muted">No backends attached</div>`;

    $("backends-cards").innerHTML = s.backends.map((b) => `
      <div class="be-card" data-jump="${escHtml(b.prefix)}">
        <div class="be-card-top">
          <span class="be-card-title">#${b.id} · ${escHtml(b.name)}</span>
          ${backendBadge(b.kind, b.mount_class)}
        </div>
        <div class="mono small">Namespace Prefix: <strong>${escHtml(b.prefix)}</strong></div>
        <div class="be-card-target mono">Target: ${escHtml(b.target)}</div>
        ${b.mount_source ? `<div class="be-card-target mono small muted">Source: ${escHtml(b.mount_source)}</div>` : ""}
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px">
          <span class="badge badge-emerald">${escHtml(b.state)}</span>
          ${b.uuid ? `<span class="badge badge-muted mono" title="Cryptographic .dgfs-backend-id UUID: ${escHtml(b.uuid)}">uuid: ${escHtml(b.uuid.slice(0, 8))}</span>` : ""}
          <span class="badge badge-muted">conflict: ${escHtml(b.conflict_policy)}</span>
          <span class="badge badge-muted">${b.supports_random_write ? "random-rw" : "WAL + UploadPartCopy"}</span>
        </div>
      </div>
    `).join("");

    document.querySelectorAll(".be-card[data-jump]").forEach((el) => {
      el.onclick = () => jumpToFiles(el.dataset.jump);
    });

    // Materializer bar
    const cp = s.materializer.part_copy_bytes;
    const up = s.materializer.part_upload_bytes;
    const tot = cp + up;
    const cpPct = tot > 0 ? Math.round((cp * 100) / tot) : 50;
    $("mat-copy-lbl").textContent = `${fmtBytes(cp)} (${fmtInt(s.materializer.part_copy_parts)} parts)`;
    $("mat-up-lbl").textContent = `${fmtBytes(up)} (${fmtInt(s.materializer.part_upload_parts)} parts)`;
    $("mat-copy-seg").style.width = `${cpPct}%`;
    $("mat-up-seg").style.width = `${100 - cpPct}%`;

    $("wal-metrics-grid").innerHTML = [
      ["WAL Appends", fmtInt(s.wal.appends)],
      ["WAL Bytes Staged", fmtBytes(s.wal.bytes_written)],
      ["Materialized Inodes", fmtInt(s.materializer.inodes_done)],
      ["Cross-Backend Moves", fmtInt(s.materializer.cross_moves)],
    ].map(([k, v]) => `<div class="kv-item"><div class="kv-k">${k}</div><div class="kv-v mono">${v}</div></div>`).join("");

    if (s.external) {
      const conflicts = (s.external.conflicts_gfs_wins || 0) + (s.external.conflicts_external_wins || 0) + (s.external.conflicts_quarantined || 0);
      $("ext-metrics-grid").innerHTML = [
        ["External Ingested", fmtInt(s.external.ingested)],
        ["External Invalidated", fmtInt(s.external.invalidated)],
        ["External Deleted", fmtInt(s.external.deleted)],
        ["Dual-Write Conflicts", fmtInt(conflicts)],
      ].map(([k, v]) => `<div class="kv-item"><div class="kv-k">${k}</div><div class="kv-v mono">${v}</div></div>`).join("");
    }
  }

  function renderCoherence(s) {
    const kvHtml = (pairs) => pairs.map(([k, v]) => `<div class="kv-item"><div class="kv-k">${k}</div><div class="kv-v mono">${v}</div></div>`).join("");
    $("tikv-kv-grid").innerHTML = kvHtml([
      ["1PC Single-Region Commits", fmtInt(s.tikv.one_pc_commits)],
      ["Async Commits", fmtInt(s.tikv.async_commits)],
      ["2PC Fallbacks", fmtInt(s.tikv.two_pc_fallbacks)],
      ["Pessimistic Locks", fmtInt(s.tikv.pessimistic_locks)],
      ["PD TSO Batches", fmtInt(s.tikv.tso_batches)],
      ["Region Epoch Retries", fmtInt(s.tikv.region_retries)],
    ]);
    $("wire-kv-grid").innerHTML = kvHtml([
      ["Peer Endpoint", escHtml(s.mount.peer_addr)],
      ["Handshakes OK / Refused", `${fmtInt(s.coherence.wire_handshakes_ok)} / ${fmtInt(s.coherence.wire_handshakes_refused)}`],
      ["Encrypted Frames TX", fmtInt(s.coherence.wire_frames_tx)],
      ["Encrypted Frames RX", fmtInt(s.coherence.wire_frames_rx)],
      ["Peer RPCs TX / RX", `${fmtInt(s.coherence.peer_rpcs_tx)} / ${fmtInt(s.coherence.peer_rpcs_rx)}`],
      ["Auth Tamper Tripwires", fmtInt(s.tripwires.wire_auth_tamper)],
    ]);
    $("token-kv-grid").innerHTML = kvHtml([
      ["Active Held Tokens", fmtInt(s.coherence.token_active)],
      ["Total Token Grants", fmtInt(s.coherence.token_grants)],
      ["Token Recalls", fmtInt(s.coherence.token_recalls)],
      ["Peer Recalls Sent / Handled", `${fmtInt(s.coherence.peer_recalls_sent)} / ${fmtInt(s.coherence.peer_recalls_handled)}`],
      ["FUSE_NOTIFY_INVAL_INODE", fmtInt(s.fuse.notify_invals)],
      ["Sideband Events", fmtInt(s.fuse.sideband_events)],
    ]);
    $("lock-kv-grid").innerHTML = kvHtml([
      ["POSIX fcntl Acquires", fmtInt(s.coherence.lock_fcntl_acquires)],
      ["BSD flock Acquires", fmtInt(s.coherence.lock_flock_acquires)],
      ["Blocking SETLKW Waits", fmtInt(s.coherence.lock_setlkw_waits)],
      ["FUSE_INTERRUPT Cancels", fmtInt(s.coherence.lock_setlkw_interrupts)],
      ["EDEADLK Cycles Caught", fmtInt(s.coherence.lock_deadlocks)],
      ["Lock Resolutions (TiKV)", fmtInt(s.tikv.lock_resolutions)],
    ]);
  }

  function renderSecurityConfig(s) {
    const kvHtml = (pairs) => pairs.map(([k, v]) => `<div class="kv-item"><div class="kv-k">${k}</div><div class="kv-v mono">${v}</div></div>`).join("");
    $("webui-sec-grid").innerHTML = kvHtml([
      ["R5 Streaming Buffer", `${fmtBytes(s.webui.mem_bytes)} / ${fmtBytes(s.webui.mem_cap_bytes)}`],
      ["Live SSE Clients", fmtInt(s.webui.sse_clients)],
      ["HTTP Requests Served", fmtInt(s.webui.requests)],
      ["Upload / Download", `${fmtBytes(s.webui.upload_bytes)} / ${fmtBytes(s.webui.download_bytes)}`],
      ["Auth Failures / POSIX Denials", `${fmtInt(s.webui.auth_failures)} / ${fmtInt(s.webui.posix_denials)}`],
      ["R5 Shed Throttles", fmtInt(s.webui.shed_throttles)],
    ]);

    const q = ($("knob-filter").value || "").toLowerCase();
    $("knobs-tbody").innerHTML = (s.knobs || [])
      .filter((k) => !q || k.key.toLowerCase().includes(q) || k.doc.toLowerCase().includes(q))
      .map((k) => `<tr><td class="mono">${escHtml(k.key)}</td><td class="mono">${escHtml(k.default)}</td><td><span class="badge badge-muted">${escHtml(k.class)}</span></td><td class="muted">${escHtml(k.doc)}</td></tr>`)
      .join("");
  }

  async function loadRbac() {
    try {
      const r = await api("/api/v1/rbac");
      state.rbac = r;
      $("rbac-epoch-badge").textContent = `Policy Epoch ${r.policy_epoch}`;
      $("rbac-tbody").innerHTML = (r.principals || []).map((p) => {
        const scopes = [];
        if (p.backends && p.backends.length) scopes.push(`be:[${p.backends.join(",")}]`);
        if (p.prefixes && p.prefixes.length) scopes.push(p.prefixes.join(", "));
        return `<tr>
          <td class="mono">${p.id}</td>
          <td><strong>${escHtml(p.name)}</strong></td>
          <td class="mono">0x${p.perms.toString(16)}</td>
          <td class="mono small">${escHtml(scopes.join(" · ") || "global (*)")}</td>
          <td>${p.revoked ? `<span class="badge badge-rose">Revoked</span>` : `<span class="badge badge-emerald">Active</span>`}</td>
        </tr>`;
      }).join("") || `<tr><td colspan="5" class="muted">Root admin only</td></tr>`;
    } catch (_) {}
  }

  // -------------------------------------------------------------------------
  // Global POSIX File Manager (Dual-Pane + Drag-and-Drop + Inspector)
  // -------------------------------------------------------------------------
  function joinPath(base, name) {
    return base === "/" ? `/${name}` : `${base}/${name}`;
  }

  async function loadPane(idx, path) {
    try {
      const data = await api(`/api/v1/fs/list?path=${encodeURIComponent(path)}&limit=500`);
      state.panes[idx].path = data.path;
      state.panes[idx].readOnly = !!data.read_only;
      state.panes[idx].entries = (data.entries || []).sort((a, b) => {
        if (a.type === "dir" && b.type !== "dir") return -1;
        if (a.type !== "dir" && b.type === "dir") return 1;
        return a.name.localeCompare(b.name);
      });
      renderPane(idx);
      updateToolbarState();
    } catch (err) {
      toast(`Failed to list ${path}: ${err.message}`, "err");
    }
  }

  function updateToolbarState() {
    const active = state.panes[state.activePane];
    const ro = !!(active && active.readOnly);
    const tip = ro ? "Namespace root is read-only — select a mounted storage backend to write" : "";
    for (const id of ["btn-fm-upload", "btn-fm-newfile", "btn-fm-mkdir"]) {
      const btn = $(id);
      if (!btn) continue;
      btn.disabled = ro;
      btn.title = tip;
    }
  }

  function renderPane(idx) {
    const pane = state.panes[idx];
    const bc = $(`bc-${idx}`);
    const parts = pane.path === "/" ? [] : pane.path.slice(1).split("/");
    let acc = "";
    const roBadge = pane.readOnly ? `<span class="badge badge-muted" style="margin-left:8px" title="Virtual namespace root — write inside a mounted storage backend">Read-only</span>` : "";
    bc.innerHTML = `<button class="bc-seg" data-p="/">/</button>` + parts.map((seg) => {
      acc += "/" + seg;
      return `<span class="bc-sep">/</span><button class="bc-seg" data-p="${escHtml(acc)}">${escHtml(seg)}</button>`;
    }).join("") + roBadge;
    bc.querySelectorAll(".bc-seg").forEach((b) => {
      b.onclick = () => { state.activePane = idx; updatePaneFocus(); loadPane(idx, b.dataset.p); };
    });

    // Quick backend mount prefix jump pills
    const sc = $(`shortcuts-${idx}`);
    if (state.stats && state.stats.backends) {
      sc.innerHTML = state.stats.backends.map((b) =>
        `<button class="shortcut-pill mono" data-p="${escHtml(b.prefix)}">${escHtml(b.prefix)}</button>`
      ).join("");
      sc.querySelectorAll(".shortcut-pill").forEach((b) => {
        b.onclick = () => { state.activePane = idx; updatePaneFocus(); loadPane(idx, b.dataset.p); };
      });
    }

    const filter = ($("fm-filter").value || "").toLowerCase();
    const list = pane.entries.filter((e) => !filter || e.name.toLowerCase().includes(filter));
    const tbody = $(`tbody-${idx}`);
    if (list.length === 0) {
      const emptyMsg = pane.readOnly
        ? "Read-only namespace root — no storage backends visible in this directory."
        : "Empty directory — drop files here to upload or create a new file.";
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">${emptyMsg}</td></tr>`;
      return;
    }

    tbody.innerHTML = list.map((e) => {
      const full = joinPath(pane.path, e.name);
      const m = fmtMode(e.mode);
      const icon = e.type === "dir"
        ? `<span class="file-icon dir"><svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor" fill-opacity="0.2" stroke="currentColor" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></span>`
        : e.type === "symlink"
        ? `<span class="file-icon symlink"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span>`
        : `<span class="file-icon file"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span>`;
      const symSuffix = e.symlink_target ? ` <span class="muted mono small">→ ${escHtml(e.symlink_target)}</span>` : "";
      const matBtn = (e.sync_state === "wal_staged" || e.sync_state === "rename_pending")
        ? `<button class="btn btn-subtle small" data-act="mat" data-path="${escHtml(full)}" title="Materialize now">Sync</button>` : "";
      const writeActions = pane.readOnly
        ? ""
        : `<button class="btn btn-subtle small" data-act="rename" data-path="${escHtml(full)}">Rename</button>
              <button class="btn btn-danger small" data-act="delete" data-path="${escHtml(full)}">Del</button>`;
      return `
        <tr class="file-row" draggable="${pane.readOnly ? "false" : "true"}" data-path="${escHtml(full)}" data-name="${escHtml(e.name)}" data-type="${e.type}">
          <td><div class="file-name-cell">${icon}<span>${escHtml(e.name)}</span>${symSuffix}</div></td>
          <td>${backendBadge(e.backend_kind, e.backend_name)}</td>
          <td>${syncBadge(e.sync_state)}</td>
          <td class="num mono">${e.type === "dir" ? "—" : fmtBytes(e.size)}</td>
          <td class="mono small muted" title="0${m.oct}">${m.sym}</td>
          <td class="mono small muted">${e.uid}:${e.gid}</td>
          <td class="num">
            <div class="row-actions">
              ${matBtn}
              <button class="btn btn-subtle small" data-act="inspect" data-path="${escHtml(full)}">Inspect</button>
              ${writeActions}
            </div>
          </td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll(".file-row").forEach((tr) => {
      tr.addEventListener("click", (ev) => {
        if (ev.target.closest("button")) return;
        state.activePane = idx;
        updatePaneFocus();
        if (tr.dataset.type === "dir") {
          loadPane(idx, tr.dataset.path);
        } else {
          openInspector(tr.dataset.path);
        }
      });
      tr.addEventListener("dragstart", (ev) => {
        ev.dataTransfer.setData("application/x-dgfs-path", tr.dataset.path);
        ev.dataTransfer.setData("application/x-dgfs-name", tr.dataset.name);
      });
    });

    tbody.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.onclick = async (ev) => {
        ev.stopPropagation();
        const act = btn.dataset.act;
        const p = btn.dataset.path;
        if (act === "inspect") openInspector(p);
        else if (act === "mat") {
          try {
            const r = await api(`/api/v1/fs/materialize?path=${encodeURIComponent(p)}`, { method: "POST" });
            toast(`Materialized ${p} (UploadPartCopy ${fmtBytes(r.part_copy_bytes)})`);
            refreshAllPanes();
          } catch (e) { toast(e.message, "err"); }
        } else if (act === "rename") {
          const next = prompt("Move / Rename to full path:", p);
          if (!next || next === p) return;
          try {
            await api("/api/v1/fs/rename", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ from: p, to: next }) });
            toast(`Moved to ${next}`);
            refreshAllPanes();
          } catch (e) { toast(e.message, "err"); }
        } else if (act === "delete") {
          if (!confirm(`Delete ${p}?`)) return;
          try {
            await api(`/api/v1/fs/remove?path=${encodeURIComponent(p)}&recursive=1`, { method: "DELETE" });
            toast(`Deleted ${p}`);
            refreshAllPanes();
          } catch (e) { toast(e.message, "err"); }
        }
      };
    });
  }

  function updatePaneFocus() {
    $("pane-0").classList.toggle("focused", state.activePane === 0);
    $("pane-1").classList.toggle("focused", state.activePane === 1);
    updateToolbarState();
  }

  function refreshAllPanes() {
    loadPane(0, state.panes[0].path);
    if (state.dualPane) loadPane(1, state.panes[1].path);
  }

  // Drag-and-drop (OS file uploads + cross-pane atomic cross-backend moves!)
  [0, 1].forEach((idx) => {
    const dz = $(`drop-${idx}`);
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag-over"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
    dz.addEventListener("drop", async (e) => {
      e.preventDefault();
      dz.classList.remove("drag-over");
      if (state.panes[idx].readOnly) {
        toast("Namespace root / is read-only — drop files inside a storage backend (/local, /nfs, /s3)", "err");
        return;
      }
      const srcPath = e.dataTransfer.getData("application/x-dgfs-path");
      const srcName = e.dataTransfer.getData("application/x-dgfs-name");
      if (srcPath && srcName) {
        const dst = joinPath(state.panes[idx].path, srcName);
        if (srcPath === dst) return;
        try {
          await api("/api/v1/fs/rename", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ from: srcPath, to: dst }) });
          toast(`Moved ${srcName} → ${state.panes[idx].path}`);
          refreshAllPanes();
        } catch (err) { toast(err.message, "err"); }
        return;
      }
      if (e.dataTransfer.files && e.dataTransfer.files.length) {
        await uploadFiles(idx, e.dataTransfer.files);
      }
    });
  });

  async function uploadFiles(paneIdx, fileList) {
    const bar = $("upload-progress-bar");
    bar.classList.remove("hidden");
    const CHUNK = 1024 * 1024; // 1 MiB chunked uploads!
    for (const file of fileList) {
      const target = joinPath(state.panes[paneIdx].path, file.name);
      $("upload-bar-label").textContent = `Uploading ${file.name} (${fmtBytes(file.size)})…`;
      try {
        if (file.size === 0) {
          await api(`/api/v1/fs/upload?path=${encodeURIComponent(target)}&offset=0&truncate=1`, { method: "PUT", body: new Uint8Array(0) });
        } else {
          let off = 0;
          while (off < file.size) {
            const slice = file.slice(off, Math.min(off + CHUNK, file.size));
            const trunc = off === 0 ? "1" : "0";
            await api(`/api/v1/fs/upload?path=${encodeURIComponent(target)}&offset=${off}&truncate=${trunc}`, { method: "PUT", body: slice });
            off += slice.size;
            const pct = Math.round((off * 100) / file.size);
            $("upload-bar-pct").textContent = `${pct}%`;
            $("upload-bar-fill").style.width = `${pct}%`;
          }
        }
        toast(`Uploaded ${target}`);
      } catch (err) {
        toast(`Upload failed (${file.name}): ${err.message}`, "err");
      }
    }
    bar.classList.add("hidden");
    refreshAllPanes();
  }

  $("btn-fm-upload").onclick = () => $("hidden-file-input").click();
  $("hidden-file-input").onchange = async (e) => {
    if (e.target.files.length) await uploadFiles(state.activePane, e.target.files);
    e.target.value = "";
  };
  $("btn-fm-mkdir").onclick = async () => {
    const name = prompt("New directory name:");
    if (!name) return;
    const p = joinPath(state.panes[state.activePane].path, name.trim());
    try {
      await api("/api/v1/fs/mkdir", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path: p }) });
      toast(`Created folder ${p}`);
      refreshAllPanes();
    } catch (e) { toast(e.message, "err"); }
  };
  $("btn-fm-newfile").onclick = async () => {
    const name = prompt("New file name:");
    if (!name) return;
    const p = joinPath(state.panes[state.activePane].path, name.trim());
    try {
      await api(`/api/v1/fs/upload?path=${encodeURIComponent(p)}&offset=0&truncate=1`, { method: "PUT", body: "" });
      refreshAllPanes();
      openInspector(p);
    } catch (e) { toast(e.message, "err"); }
  };
  $("btn-dual-pane").onclick = () => {
    state.dualPane = !state.dualPane;
    $("btn-dual-pane").classList.toggle("active", state.dualPane);
    $("fm-panes").classList.toggle("dual", state.dualPane);
    $("pane-1").classList.toggle("hidden", !state.dualPane);
    if (state.dualPane) loadPane(1, state.panes[1].path);
  };
  $("btn-fm-refresh").onclick = refreshAllPanes;
  $("fm-filter").oninput = () => { renderPane(0); if (state.dualPane) renderPane(1); };

  // -------------------------------------------------------------------------
  // Deep POSIX Inspector & Inline Editor Drawer
  // -------------------------------------------------------------------------
  async function openInspector(path) {
    try {
      const e = await api(`/api/v1/fs/stat?path=${encodeURIComponent(path)}`);
      state.inspector = { path, entry: e, dirty: false };
      $("ins-name").textContent = e.name;
      $("ins-path").textContent = `${path} · ino #${e.ino} · ${fmtBytes(e.size)}`;
      $("ins-sync-badge").outerHTML = `<span id="ins-sync-badge">${syncBadge(e.sync_state)}</span>`;
      $("btn-ins-download").href = `/api/v1/fs/download?path=${encodeURIComponent(path)}&download=1`;
      $("btn-ins-materialize").classList.toggle("hidden", e.sync_state === "synced");

      // Populate chmod matrix & flags
      const modeBits = e.mode & 0o7777;
      document.querySelectorAll("#tab-perms input[data-bit]").forEach((cb) => {
        cb.checked = (modeBits & Number(cb.dataset.bit)) !== 0;
      });
      updateChmodPreview();
      $("attr-uid").value = e.uid;
      $("attr-gid").value = e.gid;
      $("attr-projid").value = e.projid || 0;
      $("flag-immutable").checked = (e.flags & 2) !== 0;
      $("flag-append").checked = (e.flags & 4) !== 0;
      $("flag-projinherit").checked = (e.flags & 8) !== 0;

      // Binding metadata & xattrs
      $("ins-binding-grid").innerHTML = [
        ["Backend", `${e.backend_name} (#${e.backend_id}, ${e.backend_kind})`],
        ["Sync State", e.sync_state],
        ["Physical Key", e.physical_key || "—"],
        ["Desired Path", e.desired_path || "—"],
        ["ETag", e.etag || "—"],
        ["Mat. Gen / Nlink", `gen=${e.materialization_gen ?? 0} · nlink=${e.nlink}`],
      ].map(([k, v]) => `<div class="kv-item"><div class="kv-k">${k}</div><div class="kv-v mono small">${escHtml(v)}</div></div>`).join("");

      renderXattrs(e.xattrs || []);

      // Preview or Inline Editor
      const media = $("preview-media");
      const edWrap = $("editor-wrap");
      media.innerHTML = "";
      media.classList.add("hidden");
      edWrap.classList.remove("hidden");

      const lower = path.toLowerCase();
      const rawUrl = `/api/v1/fs/download?path=${encodeURIComponent(path)}`;
      if (e.type !== "file") {
        edWrap.classList.add("hidden");
      } else if (/\.(png|jpe?g|gif|webp|svg)$/.test(lower)) {
        media.innerHTML = `<img src="${rawUrl}" alt="${escHtml(e.name)}" />`;
        media.classList.remove("hidden");
        edWrap.classList.add("hidden");
      } else if (/\.(mp4|webm)$/.test(lower)) {
        media.innerHTML = `<video controls src="${rawUrl}"></video>`;
        media.classList.remove("hidden");
        edWrap.classList.add("hidden");
      } else if (e.size <= 512 * 1024) {
        const resp = await fetch(rawUrl, { credentials: "same-origin" });
        const txt = await resp.text();
        $("inline-editor").value = txt;
        $("editor-meta").textContent = `UTF-8 · ${fmtBytes(e.size)} · ${txt.split("\n").length} lines`;
      } else {
        $("inline-editor").value = `[File is ${fmtBytes(e.size)} — exceeds 512 KiB inline editor cap. Use Download for streaming Range access.]`;
        $("editor-meta").textContent = `Large file · ${fmtBytes(e.size)}`;
      }

      $("drawer-backdrop").classList.remove("hidden");
      $("inspector-drawer").classList.remove("hidden");
    } catch (err) {
      toast(`Inspect failed: ${err.message}`, "err");
    }
  }

  function closeInspector() {
    $("drawer-backdrop").classList.add("hidden");
    $("inspector-drawer").classList.add("hidden");
  }

  function updateChmodPreview() {
    let bits = 0;
    document.querySelectorAll("#tab-perms input[data-bit]").forEach((cb) => {
      if (cb.checked) bits |= Number(cb.dataset.bit);
    });
    const m = fmtMode(bits);
    $("chmod-preview").textContent = `${m.oct} (${m.sym})`;
    return bits;
  }

  function renderXattrs(list) {
    $("ins-xattrs-list").innerHTML = list.map((x) => `
      <div class="xattr-row">
        <span class="mono"><strong>${escHtml(x.name)}</strong> = ${escHtml(x.value)}</span>
        <button class="btn btn-danger small" data-del-x="${escHtml(x.name)}">Del</button>
      </div>
    `).join("") || `<div class="muted small">No user extended attributes</div>`;
    $("ins-xattrs-list").querySelectorAll("button[data-del-x]").forEach((b) => {
      b.onclick = async () => {
        try {
          await api(`/api/v1/fs/xattr?path=${encodeURIComponent(state.inspector.path)}&name=${encodeURIComponent(b.dataset.delX)}`, { method: "DELETE" });
          toast(`Removed xattr ${b.dataset.delX}`);
          openInspector(state.inspector.path);
        } catch (e) { toast(e.message, "err"); }
      };
    });
  }

  document.querySelectorAll("#tab-perms input[data-bit]").forEach((cb) => { cb.onchange = updateChmodPreview; });
  $("btn-ins-close").onclick = closeInspector;
  $("drawer-backdrop").onclick = closeInspector;

  document.querySelectorAll(".drawer-tabs .tab").forEach((t) => {
    t.onclick = () => {
      document.querySelectorAll(".drawer-tabs .tab").forEach((x) => x.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((x) => x.classList.remove("active"));
      t.classList.add("active");
      $(`tab-${t.dataset.tab}`).classList.add("active");
    };
  });

  async function saveInlineEditor() {
    const p = state.inspector.path;
    if (!p) return;
    try {
      await api(`/api/v1/fs/upload?path=${encodeURIComponent(p)}&offset=0&truncate=1`, {
        method: "PUT",
        body: $("inline-editor").value,
      });
      toast(`Saved ${p}`);
      refreshAllPanes();
      openInspector(p);
    } catch (e) { toast(`Save failed: ${e.message}`, "err"); }
  }
  $("btn-editor-save").onclick = saveInlineEditor;

  $("btn-apply-attrs").onclick = async () => {
    const p = state.inspector.path;
    if (!p) return;
    let flags = 0;
    if ($("flag-immutable").checked) flags |= 2;
    if ($("flag-append").checked) flags |= 4;
    if ($("flag-projinherit").checked) flags |= 8;
    try {
      await api("/api/v1/fs/attrs", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          path: p,
          mode: updateChmodPreview(),
          uid: Number($("attr-uid").value),
          gid: Number($("attr-gid").value),
          flags,
          projid: Number($("attr-projid").value),
        }),
      });
      toast(`Updated POSIX attributes on ${p}`);
      refreshAllPanes();
      openInspector(p);
    } catch (e) { toast(e.message, "err"); }
  };

  $("btn-xattr-add").onclick = async () => {
    const name = $("xattr-name").value.trim();
    const value = $("xattr-val").value;
    if (!name) return;
    try {
      await api("/api/v1/fs/xattr", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: state.inspector.path, name, value }),
      });
      $("xattr-name").value = "";
      $("xattr-val").value = "";
      toast(`Set xattr ${name}`);
      openInspector(state.inspector.path);
    } catch (e) { toast(e.message, "err"); }
  };

  $("btn-ins-clone").onclick = async () => {
    const p = state.inspector.path;
    if (!p) return;
    const dst = prompt("Instant O(1) CoW Clone destination path:", p + ".clone");
    if (!dst || dst === p) return;
    try {
      const r = await api("/api/v1/fs/clone", { method: "POST", body: JSON.stringify({ from: p, to: dst }) });
      toast(`O(1) CoW cloned ${p} → ${dst} (${fmtBytes(r.size)})`);
      refreshAllPanes();
    } catch (e) { toast(e.message, "err"); }
  };

  $("btn-ins-materialize").onclick = async () => {
    const p = state.inspector.path;
    if (!p) return;
    try {
      const r = await api(`/api/v1/fs/materialize?path=${encodeURIComponent(p)}`, { method: "POST" });
      toast(`Materialized ${p} (copy=${fmtBytes(r.part_copy_bytes)}, upload=${fmtBytes(r.part_upload_bytes)})`);
      refreshAllPanes();
      openInspector(p);
    } catch (e) { toast(e.message, "err"); }
  };

  // -------------------------------------------------------------------------
  // Global Navigation, Materialize, Theme & Command Palette (Cmd/Ctrl+K)
  // -------------------------------------------------------------------------
  const TITLES = {
    overview: "Overview",
    files: "Global POSIX File Manager",
    backends: "Backends, NVMe WAL & Materializer",
    coherence: "TiKV, GPFS Tokens & Distributed Locks",
    security: "Ed25519 RBAC & Knob Registry",
  };

  async function loadQuotas() {
    try {
      const q = await api("/api/v1/quotas");
      $("quotas-tbody").innerHTML = (q.quotas || []).map((x) => `<tr>
        <td><span class="badge badge-cyan">${escHtml(x.type)}</span></td>
        <td class="mono">${x.id}</td>
        <td class="num mono">${fmtBytes(x.bytes_used)} / ${x.bytes_hard ? fmtBytes(x.bytes_hard) : "∞"}</td>
        <td class="num mono">${fmtInt(x.inodes_used)} / ${x.inodes_hard ? fmtInt(x.inodes_hard) : "∞"}</td>
      </tr>`).join("") || `<tr><td colspan="4" class="muted">No user/group/project quotas configured</td></tr>`;
    } catch (_) {}
  }

  async function triggerScanBackends() {
    try {
      const r = await api("/api/v1/reconcile", { method: "POST" });
      toast(`Scan done: ingested=${r.ingested} updated=${r.updated} deleted=${r.deleted} conflicts=${r.conflicts_gfs_wins + r.conflicts_external_wins + r.conflicts_quarantined}`);
      refreshAllPanes();
    } catch (e) { toast(e.message, "err"); }
  }

  async function triggerOnlineFsck() {
    try {
      const r = await api("/api/v1/fsck", { method: "POST" });
      $("fsck-result").textContent = `fsck clean=${r.clean} · inodes=${r.inodes_checked} · dentries=${r.dentries_checked} · bindings=${r.bindings_checked} · quotas=${r.quotas_checked} · issues=${r.dangling_dentries + r.nlink_mismatches + r.orphan_anomalies + r.binding_anomalies + r.materialize_q_anomalies + r.quota_mismatches}`;
      toast(r.clean ? "Online fsck PASSED (0 anomalies)" : "Online fsck detected anomalies!", r.clean ? "ok" : "err");
      loadQuotas();
    } catch (e) { toast(e.message, "err"); }
  }

  $("btn-scan-backends").onclick = triggerScanBackends;
  $("btn-run-fsck").onclick = triggerOnlineFsck;

  function switchView(v) {
    state.view = v;
    $("view-title").textContent = TITLES[v] || v;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    document.querySelectorAll(".view").forEach((sec) => sec.classList.toggle("active", sec.id === `view-${v}`));
    if (v === "files") refreshAllPanes();
    if (v === "security") { loadRbac(); loadQuotas(); }
    if (v === "overview") drawChart();
  }

  function jumpToFiles(prefix) {
    switchView("files");
    loadPane(state.activePane, prefix);
  }

  document.querySelectorAll(".nav-item").forEach((b) => { b.onclick = () => switchView(b.dataset.view); });
  $("knob-filter").oninput = () => state.stats && renderSecurityConfig(state.stats);

  async function triggerMaterializeAll() {
    try {
      const r = await api("/api/v1/materialize", { method: "POST" });
      toast(`Materialized ${r.inodes_materialized} inode(s), ${r.cross_backend_moves} move(s) · UploadPartCopy ${fmtBytes(r.part_copy_bytes)}`);
      refreshAllPanes();
    } catch (e) { toast(e.message, "err"); }
  }
  $("btn-materialize-top").onclick = triggerMaterializeAll;
  $("btn-materialize-page").onclick = triggerMaterializeAll;

  // Theme Toggle
  const savedTheme = localStorage.getItem("dgfs-theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("btn-theme").onclick = () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("dgfs-theme", next);
  };

  // Command Palette
  function getCommands() {
    const cmds = [
      { label: "Go to Overview & Live Telemetry", hint: "View", run: () => switchView("overview") },
      { label: "Go to Global POSIX File Manager", hint: "View", run: () => switchView("files") },
      { label: "Go to Backends, WAL & UploadPartCopy", hint: "View", run: () => switchView("backends") },
      { label: "Go to TiKV, GPFS Tokens & Distributed Locks", hint: "View", run: () => switchView("coherence") },
      { label: "Go to Ed25519 RBAC & Knob Registry", hint: "View", run: () => switchView("security") },
      { label: "Toggle Dual-Pane Cross-Backend Explorer", hint: "Action", run: () => { switchView("files"); $("btn-dual-pane").click(); } },
      { label: "Materialize All Dirty S3 Overlays Now", hint: "Admin", run: triggerMaterializeAll },
      { label: "Scan Federated Backends for External Drift", hint: "Admin", run: triggerScanBackends },
      { label: "Run Online Cluster fsck Integrity Check", hint: "Admin", run: triggerOnlineFsck },
      { label: "Toggle Dark / Light Theme", hint: "UI", run: () => $("btn-theme").click() },
    ];
    if (state.stats && state.stats.backends) {
      for (const b of state.stats.backends) {
        cmds.push({ label: `Browse ${b.prefix} (${b.name} · ${b.kind})`, hint: "Backend", run: () => jumpToFiles(b.prefix) });
      }
    }
    return cmds;
  }

  function openCmdK() {
    $("cmdk-modal").classList.remove("hidden");
    $("cmdk-input").value = "";
    renderCmdK("");
    setTimeout(() => $("cmdk-input").focus(), 20);
  }
  function closeCmdK() { $("cmdk-modal").classList.add("hidden"); }

  function renderCmdK(q) {
    const lq = q.toLowerCase();
    const list = getCommands().filter((c) => !lq || c.label.toLowerCase().includes(lq));
    $("cmdk-list").innerHTML = list.map((c, i) =>
      `<button class="cmdk-item ${i === 0 ? "active" : ""}" data-idx="${i}"><span>${escHtml(c.label)}</span><span class="badge badge-muted">${escHtml(c.hint)}</span></button>`
    ).join("");
    $("cmdk-list").querySelectorAll(".cmdk-item").forEach((b) => {
      b.onclick = () => { closeCmdK(); list[Number(b.dataset.idx)].run(); };
    });
  }

  $("btn-cmdk").onclick = openCmdK;
  $("cmdk-modal").addEventListener("click", (e) => { if (e.target === $("cmdk-modal")) closeCmdK(); });
  $("cmdk-input").oninput = (e) => renderCmdK(e.target.value);
  $("cmdk-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const first = $("cmdk-list").querySelector(".cmdk-item");
      if (first) first.click();
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if ($("cmdk-modal").classList.contains("hidden")) openCmdK(); else closeCmdK();
    } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s" && !$("inspector-drawer").classList.contains("hidden")) {
      e.preventDefault();
      saveInlineEditor();
    } else if (e.key === "Escape") {
      closeCmdK();
      closeInspector();
    }
  });

  // -------------------------------------------------------------------------
  // Bootstrap
  // -------------------------------------------------------------------------
  async function bootstrapLive() {
    try {
      const snap = await api("/api/v1/stats");
      ingestStats(snap);
      startSse();
      loadRbac();
    } catch (_) {}
  }

  (async function init() {
    try {
      const me = await fetch("/api/v1/auth/me", { credentials: "same-origin" });
      if (me.ok) {
        const data = await me.json();
        applySession(data.user, data.csrf_token || "");
        bootstrapLive();
      } else {
        showAuthModal();
      }
    } catch (_) {
      showAuthModal();
    }
  })();
})();
