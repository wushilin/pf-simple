"use strict";

// The Relay hub tab, three levels deep: each serve token is a group; under
// it are the backends it is serving right now, each shown as its word and
// the target that word leads to; and under each backend are its open
// connections with live speeds and a state: active (green), half closed
// (yellow, one side has finished sending) or closed (red). The server only
// reports open connections, so a closed one is a row this page keeps for
// 30 seconds after it left the push. A backend is listed from the moment it
// registers, connections or not, and a token that is serving opens on its
// own. Words bound to the token that nobody is serving follow in a list of
// their own. Above all that is a Settings card with the hub's two switches:
// the hub itself, and serving without a token. With the hub off the page
// shows nothing else. The data arrives with each console push as
// state.relay, which is absent only on a server without a hub.
//
// The server calls a token's holder a tenant (state.relay.tenants, and
// "tenant" in the API paths); the page calls it a token.

const RELAY_ROWS = 200; // most connections drawn per word
const RELAY_LINGER = 30000; // a closed connection stays listed this long, in ms
const RELAY_ORPHANS = "\u0000orphans"; // group for words whose token is gone
const RELAY_ANONYMOUS = "anonymous"; // the server's name for serving without a token

const rl = {
  groups: new Map(), // token name -> group refs
  words: new Map(), // word id -> card refs
  open: new Map(), // token name -> expanded; absent until it serves or is clicked
  meters: new Map(), // "wu1", "wd1", "su7", "sd7" -> RateMeter
  armed: new Map(), // "action:id" -> disarm timer
  busy: new Set(),
};

function relayMeter(key) {
  let m = rl.meters.get(key);
  if (!m) { m = new RateMeter(); rl.meters.set(key, m); }
  return m;
}

// relayFeed records the byte counters of one push, whether or not the tab
// is showing, so the speeds are right the moment it opens.
function relayFeed(relay, now) {
  const seen = new Set();
  for (const w of relay ? relay.words : []) {
    if (!w.live) continue;
    seen.add("wu" + w.id).add("wd" + w.id);
    relayMeter("wu" + w.id).add(now, w.bytesUp);
    relayMeter("wd" + w.id).add(now, w.bytesDown);
    for (const p of w.sessions) {
      seen.add("su" + p.id).add("sd" + p.id);
      relayMeter("su" + p.id).add(now, p.pfToUpstream);
      relayMeter("sd" + p.id).add(now, p.pfToClient);
    }
  }
  for (const key of rl.meters.keys()) if (!seen.has(key)) rl.meters.delete(key);
}

function relayArmed(key, btn, label, run) {
  if (rl.busy.has(key)) return;
  if (!rl.armed.has(key)) {
    btn.classList.add("armed");
    setText(btn, "Confirm");
    rl.armed.set(key, setTimeout(() => {
      rl.armed.delete(key);
      btn.classList.remove("armed");
      setText(btn, label);
    }, ARM_MS));
    return;
  }
  clearTimeout(rl.armed.get(key));
  rl.armed.delete(key);
  btn.classList.remove("armed");
  setText(btn, label);
  rl.busy.add(key);
  btn.disabled = true;
  run().finally(() => { rl.busy.delete(key); btn.disabled = false; });
}

function relayButton(label, title, danger) {
  const b = el("button", danger ? "act danger" : "act", label);
  b.type = "button";
  b.title = title;
  return b;
}

function relayFact(parent, label, cls) {
  const wrap = el("span", "", label + " ");
  const value = el("b", "num" + (cls ? " " + cls : ""));
  wrap.append(value);
  parent.append(wrap);
  return { wrap, value };
}

// ---------- transports ----------

// How a side of a tunnel reaches the hub: its short name, what it is called in
// a sentence, and its icon (a bolt, two arrows, a chip).
const RELAY_VIA = {
  quic: { name: "QUIC", long: "over QUIC", path: "M9 1.8 3.4 9.2h4L7 14.2l5.6-7.4h-4z" },
  ws: { name: "WS", long: "over WebSocket", path: "M2.5 5.5h11M10.5 2.5l3 3-3 3M13.5 10.5h-11M5.5 7.5l-3 3 3 3" },
  local: { name: "Local", long: "in memory, as a listener of this server", path: "M4.5 4.5h7v7h-7zM6.5 1.8v2.7M9.5 1.8v2.7M6.5 11.5v2.7M9.5 11.5v2.7M1.8 6.5h2.7M1.8 9.5h2.7M11.5 6.5h2.7M11.5 9.5h2.7" },
};

// relayVia is one transport's icon and name.
function relayVia(via) {
  const v = RELAY_VIA[via];
  if (!v) return el("span", "via", "\u2014");
  const wrap = el("span", "via via-" + via);
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path");
  p.setAttribute("d", v.path);
  p.setAttribute("fill", via === "quic" ? "currentColor" : "none");
  p.setAttribute("stroke", "currentColor");
  p.setAttribute("stroke-width", "1.5");
  p.setAttribute("stroke-linecap", "round");
  p.setAttribute("stroke-linejoin", "round");
  svg.append(p);
  wrap.append(svg, el("span", "", v.name));
  return wrap;
}

// paintRelayVia fills a row's cell: the connecting side's transport, then the
// serving side's.
function paintRelayVia(cell, client, serve) {
  const key = `${client || ""}/${serve || ""}`;
  if (cell.dataset.via === key) return;
  cell.dataset.via = key;
  const slash = el("span", "via-sep", "/");
  cell.replaceChildren(relayVia(client), slash, relayVia(serve));
  const say = (side, via) => RELAY_VIA[via] ? `${side} reaches the hub ${RELAY_VIA[via].long}` : "";
  cell.title = [say("The connecting side", client), say("The serving side", serve)].filter(Boolean).join(".\n");
}

// ---------- token groups ----------

function relayGroup(name) {
  const orphans = name === RELAY_ORPHANS;
  const card = el("div", "relay-group");
  const head = el("div", "relay-group-head");
  const toggle = el("button", "relay-toggle");
  toggle.type = "button";
  const anonymous = name === RELAY_ANONYMOUS;
  toggle.append(chevron(), el("span", "relay-group-name", orphans ? "Deleted tokens" : anonymous ? "Anonymous (no token)" : name));
  const facts = el("span", "relay-group-facts");
  toggle.append(facts);
  const refs = {
    card, toggle,
    summary: el("span", ""),
    tx: el("span", "relay-rate tx num"), rx: el("span", "relay-rate rx num"),
    body: el("div", "relay-group-body"),
    note: el("div", "relay-none"),
    liveLabel: el("div", "relay-section", "Serving now"),
    live: el("div"),
    idleLabel: el("div", "relay-section", "Not served"),
    idle: el("div"),
  };
  refs.idleLabel.title = "Words bound to this token that nobody is serving right now";
  facts.append(refs.summary, refs.tx, refs.rx);
  const actions = el("div", "relay-actions");
  if (!orphans && !anonymous) {
    refs.rotate = relayButton("New token", "Replace this serve token; the old one stops working and its tunnels end");
    refs.del = relayButton("Delete", "Delete this token, end its tunnels and free its words", true);
    actions.append(refs.rotate, refs.del);
    refs.rotate.addEventListener("click", () => relayArmed("rotate:" + name, refs.rotate, "New token", () =>
      api(`api/relay/tenants/${encodeURIComponent(name)}/rotate`).then((r) => r.json())
        .then((t) => showRelayToken(t, "has a new serve token. The old one no longer works."))
        .catch((e) => toast(`Could not replace token ${name}: ${e.message}`, true))));
    refs.del.addEventListener("click", () => relayArmed("del:" + name, refs.del, "Delete", () =>
      api(`api/relay/tenants/${encodeURIComponent(name)}/delete`).then(() => toast(`Deleted token ${name}`))
        .catch((e) => toast(`Could not delete ${name}: ${e.message}`, true))));
  }
  head.append(toggle, actions);
  refs.body.append(refs.liveLabel, refs.live, refs.idleLabel, refs.idle, refs.note);
  card.append(head, refs.body);
  toggle.addEventListener("click", () => {
    rl.open.set(name, !rl.open.get(name));
    if (ui.state) relayPaint(ui.state.relay);
  });
  return refs;
}

// ---------- backends (served words) and their connections ----------

function relayCard(w) {
  const card = el("div", "relay-word");
  const head = el("div", "relay-head");
  const chip = el("span", "relay-chip");
  const route = el("span", "relay-route");
  const word = el("span", "relay-route-word", w.word);
  word.title = "The secret word both sides type";
  const arrow = el("span", "relay-route-arrow", "\u2192");
  const target = el("span", "relay-route-target");
  target.title = "The backend: where the serving side sends this word's connections";
  route.append(word, arrow, target);
  const title = el("span", "relay-word-title");
  title.title = "The name the serving side gave this tunnel";
  const locked = el("span", "relay-chip locked", "Client token");
  locked.title = "The serving side asks for a client token: connecting needs it as well as the word";
  const reuseChip = el("span", "relay-chip reuse", "Reuse");
  reuseChip.title = "The serving side's connections are reused: when a connection ends cleanly, its connection to the serving side stays open and carries the next one (tunnel protocol 2)";
  const viaChip = el("span", "relay-chip reuse relay-via");
  const actions = el("div", "relay-actions");
  const limits = relayButton("Reuse limits", "This word's own limits on idle connections to its serving side");
  const reset = relayButton("Reset", "End this tunnel and its connections; the serving side registers again on its own");
  const clear = relayButton("Clear binding", "Remove the binding of this word to its token, and end its tunnel", true);
  actions.append(limits, reset, clear);
  head.append(chip, route, viaChip, locked, reuseChip, title, actions);

  const meta = el("div", "relay-meta");
  const refs = {
    card, chip, locked, reuseChip, viaChip, limits, title, arrow, target, reset, clear, sessions: new Map(), idleRows: new Map(),
    owner: relayFact(meta, "Token"),
    from: relayFact(meta, "Served from"),
    client: relayFact(meta, "By"),
    since: relayFact(meta, ""),
    conns: relayFact(meta, "Connections"),
    tx: relayFact(meta, "To serving side", "tx"),
    rx: relayFact(meta, "To connecting side", "rx"),
    up: relayFact(meta, "Sent"),
    down: relayFact(meta, "Received"),
    failed: relayFact(meta, "Failed"),
    idle: relayFact(meta, "Idle connections"),
    reused: relayFact(meta, "Reused"),
  };
  refs.idle.wrap.title = "Connections to the serving side kept open for this tunnel's next connections, and the tunnel's limits on them";
  refs.reused.wrap.title = "Connections that ran on a reused connection to the serving side, of all accepted";
  refs.limitsForm = relayLimitsForm(w, refs);
  const rows = el("div", "relay-rows");
  const cols = el("div", "r-cols r-head");
  for (const [text, cls] of [["Connection", ""], ["State", ""], ["Transport", ""], ["Connecting side", ""], ["Serving side", ""], ["Opened", "r"], ["Age", "r"], ["To serving", "r"], ["To connecting", "r"], ["", ""]]) {
    cols.append(el("span", cls, text));
  }
  refs.rows = rows;
  refs.body = el("div");
  refs.note = el("div", "relay-none");
  rows.append(cols, refs.body);
  card.append(head, meta, refs.limitsForm.wrap, rows, refs.note);
  limits.addEventListener("click", () => {
    refs.limitsForm.wrap.hidden = !refs.limitsForm.wrap.hidden;
    if (!refs.limitsForm.wrap.hidden) refs.limitsForm.fill(ui.state && ui.state.relay.words.find((x) => x.id === w.id), true);
  });

  reset.addEventListener("click", () => relayArmed("reset:" + w.id, reset, "Reset", () =>
    api(`api/relay/${w.id}/reset`).then(() => toast(`Reset the tunnel ${w.name || w.word}`))
      .catch((e) => toast(`Could not reset: ${e.message}`, true))));
  clear.addEventListener("click", () => relayArmed("clear:" + w.id, clear, "Clear binding", () =>
    api(`api/relay/${w.id}/clear`).then(() => toast(`Cleared the binding of ${w.name || w.word}`))
      .catch((e) => toast(`Could not clear: ${e.message}`, true))));
  return refs;
}

function relaySpeed(rate, total) {
  const cell = el("span", "r r-speed");
  const refs = { cell, rate: el("span", "num " + rate), total: el("span", "num r-total") };
  cell.append(refs.rate, refs.total);
  return refs;
}

function relaySessionRow(p) {
  const row = el("div", "r-cols");
  const refs = {
    row,
    id: el("span", "mono"), state: el("span", "r-state"), mark: el("span", "r-reused"), via: el("span", "r-via"), client: el("span", "mono"), serve: el("span", "mono"),
    opened: el("span", "r num"), age: el("span", "r num"), up: relaySpeed("tx"), down: relaySpeed("rx"),
    stop: relayButton("Stop", "Reset this connection", true),
  };
  const last = el("span", "r");
  last.append(refs.stop);
  const stateCell = el("span");
  stateCell.append(refs.state, refs.mark);
  row.append(refs.id, stateCell, refs.via, refs.client, refs.serve, refs.opened, refs.age, refs.up.cell, refs.down.cell, last);
  refs.stop.addEventListener("click", () => relayArmed("stop:" + p.id, refs.stop, "Stop", () =>
    api(`api/pipes/${p.id}/stop`).catch((e) => toast(`Could not stop #${p.id}: ${e.message}`, true))));
  return refs;
}

// relayIdleRow is an idle connection to the serving side, kept for reuse.
function relayIdleRow(w, il) {
  const row = el("div", "r-cols idle-leg");
  const refs = {
    row, id: el("span", "mono", `Leg ${il.leg}`), state: el("span", "r-state idle"), via: el("span", "r-via"),
    client: el("span", "mono", "\u2014"), serve: el("span", "mono"),
    opened: el("span", "r num"), age: el("span", "r num"),
    carried: el("span", "r num"), closes: el("span", "r num"),
    close: relayButton("Close", "Close this idle connection to the serving side"),
  };
  refs.id.title = "A connection to the serving side, kept open for reuse";
  const last = el("span", "r");
  last.append(refs.close);
  paintRelayVia(refs.via, "", w.transport);
  row.append(refs.id, refs.state, refs.via, refs.client, refs.serve, refs.opened, refs.age, refs.carried, refs.closes, last);
  refs.close.addEventListener("click", () => {
    if (refs.close.disabled) return;
    refs.close.disabled = true;
    api(`api/relay/${w.id}/legs/${il.leg}/close`)
      .then(() => toast(`Closed idle leg ${il.leg} of ${w.name || w.word}`))
      .catch((e) => { refs.close.disabled = false; toast(`Could not close it: ${e.message}`, true); });
  });
  return refs;
}

// relayLimitsForm edits a word's own limits on idle connections; empty
// fields use the hub's.
function relayLimitsForm(w, card) {
  const wrap = el("div", "relay-reuse-word");
  wrap.hidden = true;
  const form = el("form", "reuse-form");
  form.autocomplete = "off";
  const field = (label, title, min, max) => {
    const l = el("label", "", label + " ");
    const input = el("input");
    input.type = "number"; input.min = min; if (max) input.max = max;
    l.title = title;
    l.append(input);
    form.append(l);
    return input;
  };
  const idle = field("Idle limit (s)", "This word's idle limit; empty uses the hub's", 1, 3600);
  const minI = field("Min idle", "This word's min idle; empty uses the hub's", 0, 1024);
  const maxI = field("Max idle", "This word's max idle; empty uses the hub's", 0, 1024);
  const save = el("button", "btn btn-primary", "Save");
  save.type = "submit";
  const hub = el("button", "btn btn-quiet", "Use the hub's");
  hub.type = "button";
  const error = el("span", "tenant-error");
  form.append(save, hub, error);
  wrap.append(form);
  let dirty = false;
  form.addEventListener("input", () => { dirty = true; });
  const send = (body) => {
    save.disabled = hub.disabled = true;
    setText(error, "");
    api(`api/relay/${w.id}/reuse`, body).then(() => { dirty = false; toast(`Saved the limits of ${w.name || w.word}`); })
      .catch((e) => setText(error, e.message))
      .finally(() => { save.disabled = hub.disabled = false; });
  };
  const num = (input) => input.value === "" ? null : Number(input.value);
  form.addEventListener("submit", (ev) => { ev.preventDefault(); send({ idleSeconds: num(idle), minIdle: num(minI), maxIdle: num(maxI) }); });
  hub.addEventListener("click", () => { idle.value = minI.value = maxI.value = ""; send({}); });
  const fill = (word, force) => {
    if (!word || (!force && (dirty || form.contains(document.activeElement)))) return;
    const own = word.wordReuse || {};
    idle.value = own.idleSeconds ?? ""; minI.value = own.minIdle ?? ""; maxI.value = own.maxIdle ?? "";
    const r = (ui.state && ui.state.relay.reuse) || {};
    idle.placeholder = r.idleSeconds ?? ""; minI.placeholder = r.minIdle ?? ""; maxI.placeholder = r.maxIdle ?? "";
    if (force) dirty = false;
  };
  return { wrap, fill };
}

function paintRelayWord(c, w, now) {
  setText(c.chip, w.live ? "Serving" : "Offline");
  c.chip.className = w.live ? "relay-chip live" : "relay-chip";
  c.card.classList.toggle("idle", !w.live);
  setText(c.title, w.name || "(unnamed)");
  c.locked.hidden = !(w.live && w.clientToken);
  c.reuseChip.hidden = !(w.live && w.reuse);
  c.viaChip.hidden = !w.live || !RELAY_VIA[w.transport];
  if (!c.viaChip.hidden && c.viaChip.dataset.via !== w.transport) {
    c.viaChip.dataset.via = w.transport;
    c.viaChip.replaceChildren(relayVia(w.transport));
    c.viaChip.title = w.transport === "quic"
      ? "The serving side reaches the hub over QUIC (tunnel protocol 3): each connection is a new stream on its one QUIC connection, so there are no idle connections to reuse"
      : "The serving side reaches the hub over WebSocket";
  }
  // Over QUIC nothing is pooled, so the word's reuse limits do not apply.
  c.limits.hidden = w.live && w.transport === "quic";
  if (c.limits.hidden) c.limitsForm.wrap.hidden = true;
  const idle = w.idle || [];
  c.idle.wrap.hidden = !(w.live && w.reuse);
  setText(c.idle.value, `${idle.length} (min ${w.minIdle} · max ${w.maxIdle} · idle limit ${w.idleSeconds} s)`);
  c.reused.wrap.hidden = !(w.live && w.reused > 0);
  setText(c.reused.value, `${w.reused || 0} of ${w.accepted}`);
  c.limitsForm.fill(w, false);
  c.arrow.hidden = c.target.hidden = !w.live;
  setText(c.target, w.live ? w.target || "(target not given)" : "");
  c.reset.hidden = !w.live;
  c.owner.wrap.hidden = !w.orphan; // inside its token's group otherwise
  setText(c.owner.value, `${w.owner} (deleted)`);
  c.from.wrap.hidden = !w.live;
  setText(c.from.value, w.live ? w.serveAddr : "");
  c.client.wrap.hidden = !w.live || !w.client;
  // The server leaves proto out when it is 0: a pf-client from before
  // 0.14.0, which announces no tunnel protocol.
  setText(c.client.value, w.live && w.client ? `${w.client} · protocol ${w.proto || 0}` : "");
  c.client.wrap.title = "The serving side's program, and the tunnel protocol in use with it: 2 for pf-client 0.15.0 or later and the SDKs (its connections can be reused), 1 for 0.14.0, 0 for an older one that announces none (plain tunnels only)";
  setText(c.since.wrap.firstChild, w.live ? "Up " : "Last served ");
  setText(c.since.value, w.live ? fmtAge(now - w.since) : fmtClock(w.lastServed));
  for (const f of [c.conns, c.tx, c.rx, c.up, c.down]) f.wrap.hidden = !w.live;
  setText(c.conns.value, String(w.conns));
  setText(c.tx.value, fmtRate(w.live ? relayMeter("wu" + w.id).rate(now) : 0));
  setText(c.rx.value, fmtRate(w.live ? relayMeter("wd" + w.id).rate(now) : 0));
  setText(c.up.value, fmtBytes(w.bytesUp));
  setText(c.down.value, fmtBytes(w.bytesDown));
  c.failed.wrap.hidden = !w.live || !w.failed;
  setText(c.failed.value, String(w.failed));

  const sessions = w.sessions.slice(-RELAY_ROWS).reverse(); // newest first
  const keep = new Set();
  let anchor = null;
  for (const p of sessions) {
    keep.add(p.id);
    let r = c.sessions.get(p.id);
    if (!r) { r = relaySessionRow(p); c.sessions.set(p.id, r); }
    const next = anchor ? anchor.nextSibling : c.body.firstChild;
    if (next !== r.row) c.body.insertBefore(r.row, next);
    anchor = r.row;
    r.closedAt = 0;
    const half = p.upDone || p.downDone;
    setText(r.state, half ? "Half closed" : "Active");
    r.state.className = half ? "r-state half" : "r-state active";
    r.state.title = half ? (p.upDone && p.downDone ? "Both sides have finished sending; closing"
      : p.upDone ? "The connecting side has finished sending; the serving side may still send"
      : "The serving side has finished sending; the connecting side may still send") : "Open in both directions";
    const reused = (p.carried || 0) > 1;
    setText(r.mark, reused ? "\u21bb" : "");
    r.mark.title = reused ? `On a reused connection to the serving side (leg ${p.leg}), which has carried ${p.carried} connections` : "";
    setText(r.id, p.connId || "#" + p.id);
    r.id.title = `Connection ${p.connId}, #${p.id} in the flow log`;
    paintRelayVia(r.via, p.clientTransport, w.transport);
    setText(r.client, p.clientRemote);
    setText(r.serve, p.upstreamRemote);
    setText(r.opened, fmtClock(p.started));
    r.opened.title = "Opened " + new Date(p.started).toLocaleString();
    setText(r.age, fmtAge(now - p.started));
    setText(r.up.rate, fmtRate(relayMeter("su" + p.id).rate(now)));
    setText(r.up.total, fmtBytes(p.pfToUpstream));
    setText(r.down.rate, fmtRate(relayMeter("sd" + p.id).rate(now)));
    setText(r.down.total, fmtBytes(p.pfToClient));
  }
  // A connection that left the push has closed. Its row stays, below the
  // open ones and as it last looked, for RELAY_LINGER.
  const wall = Date.now();
  for (const [id, r] of c.sessions) {
    if (keep.has(id)) continue;
    if (!r.closedAt) {
      r.closedAt = wall;
      setText(r.state, "Closed");
      r.state.className = "r-state closed";
      r.state.title = "This connection has ended; the row goes away 30 seconds after it did";
      r.row.classList.add("closed");
      r.stop.hidden = true;
      setText(r.up.rate, fmtRate(0));
      setText(r.down.rate, fmtRate(0));
    }
    if (wall - r.closedAt >= RELAY_LINGER) { r.row.remove(); c.sessions.delete(id); continue; }
    const next = anchor ? anchor.nextSibling : c.body.firstChild;
    if (next !== r.row) c.body.insertBefore(r.row, next);
    anchor = r.row;
  }
  // Idle connections to the serving side, after the connections.
  const seen = new Set();
  for (const il of idle) {
    seen.add(il.leg);
    let r = c.idleRows.get(il.leg);
    if (!r) { r = relayIdleRow(w, il); c.idleRows.set(il.leg, r); }
    const next = anchor ? anchor.nextSibling : c.body.firstChild;
    if (next !== r.row) c.body.insertBefore(r.row, next);
    anchor = r.row;
    const past = now - il.since >= w.idleSeconds * 1000;
    setText(r.state, il.kept && past ? "Idle \u00b7 kept" : "Idle");
    r.state.title = il.kept
      ? (w.minIdle === 1 ? "The most recently idle" : `One of the ${w.minIdle} most recently idle`) +
        (past ? ", kept open by min idle past the idle limit" : ": min idle keeps it open past the idle limit")
      : "Open and unused, waiting for this tunnel's next connection";
    setText(r.serve, il.serveAddr);
    setText(r.opened, fmtClock(il.since));
    r.opened.title = "Idle since " + new Date(il.since).toLocaleString();
    setText(r.age, fmtAge(now - il.since));
    setText(r.carried, `${il.carried} carried`);
    const left = il.closesAt - now;
    setText(r.closes, il.kept ? "kept by min idle" : left > 0 ? `closes in ${fmtAge(left)}` : "closing");
  }
  for (const [leg, r] of c.idleRows) {
    if (!seen.has(leg)) { r.row.remove(); c.idleRows.delete(leg); }
  }
  c.rows.hidden = c.sessions.size === 0 && idle.length === 0;
  c.note.hidden = !w.live || c.sessions.size > sessions.length || (sessions.length > 0 && w.conns <= sessions.length);
  setText(c.note, sessions.length === 0 ? "No open connections. They show up here when someone connects with this word."
    : `Showing the newest ${sessions.length} of ${w.conns} connections.`);
}

// ---------- the new-token panel ----------

// The server keeps only a hash of the token, so this is the one time it can
// be shown.
function showRelayToken(t, what) {
  setText($("tenant-token-text"), `Token ${t.name} ${what} Copy it now: it is not stored and cannot be shown again.`);
  setText($("tenant-token-value"), t.token);
  $("tenant-token").hidden = false;
}

$("tenant-add").addEventListener("click", () => {
  $("tenant-form").hidden = false;
  setText($("tenant-error"), "");
  $("tenant-name").focus();
});
$("tenant-cancel").addEventListener("click", () => { $("tenant-form").hidden = true; $("tenant-form").reset(); });
$("tenant-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const btn = $("tenant-create");
  btn.disabled = true;
  api("api/relay/tenants", { name: $("tenant-name").value.trim() }).then((r) => r.json())
    .then((t) => {
      $("tenant-form").hidden = true;
      $("tenant-form").reset();
      showRelayToken(t, "was created. This is its serve token.");
    })
    .catch((e) => setText($("tenant-error"), e.message))
    .finally(() => { btn.disabled = false; });
});
$("tenant-token-done").addEventListener("click", () => { $("tenant-token").hidden = true; setText($("tenant-token-value"), ""); });
$("tenant-token-copy").addEventListener("click", () => {
  const value = $("tenant-token-value").textContent;
  // The clipboard API needs https or localhost; otherwise select the text.
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(value).then(() => toast("Copied the serve token"), () => {});
  } else {
    getSelection().selectAllChildren($("tenant-token-value"));
    toast("Selected the token; copy it with your keyboard");
  }
});

// ---------- settings: https on this listener ----------

// The console's own TLS: off, self-signed (pf-simple is its own CA) or a
// directory with the user's certificate. Changing it switches the very
// listener this page is served from, so after a change between http and
// https the page moves to the other scheme.
const tlsUI = { synced: "", busy: false, armed: 0 };

// direct says whether the browser talks to pf-simple itself. Behind a TLS
// proxy the page is https while pf-simple speaks plain http.
function tlsDirect(tls) {
  return (location.protocol === "https:") === (tls.mode !== "off");
}

function tlsForm() {
  return {
    mode: $("tls-mode").value,
    dir: $("tls-dir").value.trim(),
    names: $("tls-names").value.split(/[\s,]+/).filter(Boolean),
  };
}

function tlsPaint(tls) {
  $("tls-row").hidden = !tls;
  if (!tls) return;
  // Fill the form from the server when its settings change, not on every
  // push: the viewer may be typing.
  const key = JSON.stringify([tls.mode, tls.dir, tls.names]);
  if (key !== tlsUI.synced) {
    tlsUI.synced = key;
    $("tls-mode").value = tls.mode;
    $("tls-dir").value = tls.dir;
    $("tls-names").value = tls.names.join(", ");
  }
  const mode = $("tls-mode").value;
  for (const id of ["tls-mode", "tls-dir", "tls-names", "tls-apply"]) $(id).disabled = !tls.manage || tlsUI.busy;
  $("tls-dir").hidden = mode === "off";
  $("tls-names").hidden = mode !== "self_signed";
  $("tls-apply").hidden = !tls.manage;
  const proxied = !tlsDirect(tls);
  setText($("tls-note"), !tls.manage ? "Set on the command line. Start pf-simple from a config file to change it here."
    : mode === "off" ? "pf-simple speaks plain http and needs a TLS reverse proxy in front for the relay hub, which answers over https only."
    : mode === "self_signed" ? "pf-simple makes a CA and a server certificate in the directory and renews both on its own; the keys never change. Give ca.pem to clients: pf-client --ca ca.pem."
    : "pf-simple serves server.pem with server.key from the directory, and reads them again when they change.");
  const on = tls.mode !== "off";
  setText($("tls-cert"), !on ? (proxied ? "This page reached pf-simple through a TLS proxy. Turning https on here would cut that proxy off unless it is changed to speak https to pf-simple." : "")
    : `Serving from ${tls.path}: certificate ${tls.fingerprint || "(none)"}, issued by ${tls.issuer || "?"}, valid until ${tls.notAfter ? new Date(tls.notAfter).toISOString().slice(0, 10) : "?"}, for ${(tls.certNames || []).join(", ")}.`);
  $("tls-cert").className = !on && proxied ? "tls-warn" : "";
}

$("tls-mode").addEventListener("change", () => { if (ui.state) tlsPaint(ui.state.tls); });
$("tls-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const tls = ui.state && ui.state.tls;
  if (!tls || tlsUI.busy) return;
  const want = tlsForm();
  const btn = $("tls-apply");
  // Behind a proxy, turning TLS on locks this page out: ask twice.
  if (!tlsDirect(tls) && want.mode !== "off" && Date.now() - tlsUI.armed > ARM_MS) {
    tlsUI.armed = Date.now();
    setText(btn, "Confirm");
    btn.classList.add("armed");
    setTimeout(() => { setText(btn, "Apply"); btn.classList.remove("armed"); }, ARM_MS);
    return;
  }
  tlsUI.armed = 0;
  setText(btn, "Apply");
  btn.classList.remove("armed");
  setText($("tls-error"), "");
  const moves = tlsDirect(tls) && (tls.mode === "off") !== (want.mode === "off");
  tlsUI.busy = true;
  tlsPaint(tls);
  api("api/tls", want).then(() => {
    if (!moves) { toast("Saved the HTTPS settings"); return; }
    const scheme = want.mode === "off" ? "http:" : "https:";
    toast(`The console now speaks ${scheme.slice(0, -1)}; reloading there`);
    setTimeout(() => { location.href = `${scheme}//${location.host}${location.pathname}${location.hash}`; }, 1200);
  }).catch((e) => setText($("tls-error"), e.message))
    .finally(() => { tlsUI.busy = false; if (ui.state) tlsPaint(ui.state.tls); });
});

// ---------- settings: the hub ----------

function relaySetting(id, field, done) {
  const box = $(id);
  box.addEventListener("change", () => {
    const on = box.checked;
    box.disabled = true;
    api("api/relay/settings", { [field]: on }).then(() => toast(done(on)))
      .catch((e) => { box.checked = !on; toast(`Could not change the setting: ${e.message}`, true); })
      .finally(() => { box.disabled = false; if (ui.state) relayPaint(ui.state.relay); });
  });
}
relaySetting("relay-enabled", "enabled", (on) => on ? "The relay hub is on" : "The relay hub is off; its tunnels were closed");
relaySetting("relay-anonymous", "anonymous", (on) => on ? "Anyone can serve without a token now" : "Serving needs a token again; anonymous tunnels were closed");

// ---------- settings: reusing connections ----------

function reuseFromForm() {
  return {
    enabled: $("relay-reuse").checked,
    idleSeconds: Number($("reuse-idle").value), minIdle: Number($("reuse-min").value), maxIdle: Number($("reuse-max").value),
    tenantCap: Number($("reuse-tenant").value), hubCap: Number($("reuse-hub").value),
  };
}

function saveReuse(reuse, done) {
  $("reuse-save").disabled = $("relay-reuse").disabled = true;
  setText($("reuse-error"), "");
  api("api/relay/settings", { reuse }).then(() => { ui.reuseDirty = false; toast(done); })
    .catch((e) => { setText($("reuse-error"), e.message); $("relay-reuse").checked = !reuse.enabled; })
    .finally(() => { $("reuse-save").disabled = $("relay-reuse").disabled = false; if (ui.state) relayPaint(ui.state.relay); });
}

$("relay-reuse").addEventListener("change", () => {
  const reuse = { ...((ui.state && ui.state.relay.reuse) || {}), enabled: $("relay-reuse").checked };
  saveReuse(reuse, reuse.enabled ? "Connections to serving sides are reused" : "Connections to serving sides are no longer reused; the idle ones were closed");
});
$("reuse-form").addEventListener("input", () => { ui.reuseDirty = true; });
$("reuse-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  saveReuse(reuseFromForm(), "Saved the limits on reusing connections");
});

function relayPaintSettings(relay) {
  const enabled = $("relay-enabled"), anonymous = $("relay-anonymous");
  // A switch being changed keeps what the viewer chose until the answer.
  if (!enabled.disabled || !relay.manage) enabled.checked = relay.enabled;
  if (!anonymous.disabled || !relay.manage) anonymous.checked = relay.anonymous;
  if (!relay.manage) enabled.disabled = anonymous.disabled = true;
  $("relay-settings-fixed").hidden = relay.manage;
  $("relay-anonymous-row").hidden = !relay.enabled;
  setText($("relay-anonymous-note"), relay.anonymous
    ? "On: pf-client serve needs no serve token, so anyone who can reach this server can relay through it. Their tunnels are listed under Anonymous."
    : "Off: pf-client serve needs a serve token from the list below. Turn this on to let anyone who can reach this server serve without one.");
  $("relay-anonymous-row").classList.toggle("warn", relay.anonymous);
  $("relay-details").hidden = !relay.enabled;

  const reuse = relay.reuse || {};
  const box = $("relay-reuse");
  if (!box.disabled || relay.reuseFixed) box.checked = !!reuse.enabled;
  const inputs = ["reuse-idle", "reuse-min", "reuse-max", "reuse-tenant", "reuse-hub"].map((id) => $(id));
  for (const i of inputs) i.disabled = relay.reuseFixed;
  if (relay.reuseFixed) box.disabled = true;
  $("reuse-save").hidden = relay.reuseFixed;
  if (!ui.reuseDirty && !$("reuse-form").contains(document.activeElement)) {
    [reuse.idleSeconds, reuse.minIdle, reuse.maxIdle, reuse.tenantCap, reuse.hubCap].forEach((v, i) => { inputs[i].value = v ?? ""; });
  }
  $("relay-reuse-row").hidden = !relay.enabled;
  $("reuse-form").hidden = !reuse.enabled;
  relayPaintQUIC(relay);
}

// ---------- settings: the QUIC listener ----------

function quicFromForm(enabled) {
  return {
    enabled,
    listen: $("quic-listen").value.trim(), advertiseHost: $("quic-host").value.trim(),
    advertisePort: Number($("quic-port").value) || 0,
    maxConnections: Number($("quic-conns").value), maxBufferedMiB: Number($("quic-buffered").value),
  };
}

function saveQUIC(quic, done) {
  $("quic-save").disabled = $("relay-quic").disabled = true;
  setText($("quic-error"), "");
  api("api/relay/settings", { quic }).then(() => { ui.quicDirty = false; toast(done); })
    .catch((e) => { setText($("quic-error"), e.message); $("relay-quic").checked = !quic.enabled; })
    .finally(() => { $("quic-save").disabled = $("relay-quic").disabled = false; if (ui.state) relayPaint(ui.state.relay); });
}

$("relay-quic").addEventListener("change", () => {
  const on = $("relay-quic").checked;
  saveQUIC(quicFromForm(on), on ? "The QUIC listener is on" : "The QUIC listener is off; its connections were closed");
});
$("quic-form").addEventListener("input", () => { ui.quicDirty = true; });
$("quic-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  saveQUIC(quicFromForm($("relay-quic").checked), "Saved the QUIC listener's settings");
});
$("quic-cert").addEventListener("click", () => {
  $("quic-cert").disabled = true;
  api("api/relay/quic/certificate", {}).then(() => toast("Made a new QUIC certificate; clients pick it up at their next connection"))
    .catch((e) => setText($("quic-error"), e.message))
    .finally(() => { $("quic-cert").disabled = false; });
});

function relayPaintQUIC(relay) {
  const q = relay.quic;
  $("relay-quic-row").hidden = !relay.enabled || !q;
  if (!q) return;
  const box = $("relay-quic");
  if (!box.disabled || q.fixed) box.checked = !!q.enabled;
  const ids = ["quic-listen", "quic-host", "quic-port", "quic-conns", "quic-buffered"];
  for (const id of ids) $(id).disabled = q.fixed;
  if (q.fixed) box.disabled = true;
  $("quic-save").hidden = $("quic-cert").hidden = q.fixed;
  if (!ui.quicDirty && !$("quic-form").contains(document.activeElement)) {
    [q.listen, q.advertiseHost, q.advertisePort || "", q.maxConnections, q.maxBufferedMiB].forEach((v, i) => { $(ids[i]).value = v ?? ""; });
  }
  let state = "";
  if (q.enabled && q.listening) {
    state = `Listening on udp ${q.listening}, ${q.connections} connection${q.connections === 1 ? "" : "s"}.`;
    if (!q.advertiseHost) state += " No advertised host yet: clients cannot find it until one is set.";
    if (q.fingerprints && q.fingerprints.length) {
      state += ` Certificate ${q.fingerprints[0].slice(0, 16)}…, valid until ${new Date(q.validUntil).toLocaleDateString()}; renewed when 15 days are left.`;
    }
  } else if (q.enabled && q.error) {
    state = "Not listening: " + q.error;
  }
  setText($("relay-quic-state"), state);
  $("relay-quic-state").hidden = !state;
}

// ---------- paint ----------

function relayPaint(relay) {
  $("tab-btn-relay").hidden = !relay;
  if (!relay) {
    if (!$("tab-relay").hidden) showTab("listeners");
    return;
  }
  if ($("tab-relay").hidden) return;
  relayPaintSettings(relay);
  if (!relay.enabled) return;
  const now = serverNow();

  // Group the words by token; words whose token is gone get their own group.
  const names = relay.tenants.map((t) => t.name);
  const byGroup = new Map(names.map((n) => [n, []]));
  for (const w of relay.words) {
    const key = w.orphan ? RELAY_ORPHANS : w.owner;
    if (!byGroup.has(key)) { byGroup.set(key, []); names.push(key); }
    byGroup.get(key).push(w);
  }

  const box = $("relay-groups");
  const seenWords = new Set();
  let anchor = null, liveAll = 0, connsAll = 0;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  for (const name of names) {
    let g = rl.groups.get(name);
    if (!g) { g = relayGroup(name); rl.groups.set(name, g); }
    const next = anchor ? anchor.nextSibling : box.firstChild;
    if (next !== g.card) box.insertBefore(g.card, next);
    anchor = g.card;

    const words = byGroup.get(name);
    let live = 0, conns = 0, tx = 0, rx = 0;
    let liveAt = null, idleAt = null; // the last card placed in each list
    for (const w of words) {
      seenWords.add(w.id);
      if (w.live) {
        live++; conns += w.conns;
        tx += relayMeter("wu" + w.id).rate(now);
        rx += relayMeter("wd" + w.id).rate(now);
      }
      let c = rl.words.get(w.id);
      if (!c) { c = relayCard(w); rl.words.set(w.id, c); }
      // Keep each list in the server's order as words move between them.
      const list = w.live ? g.live : g.idle;
      const at = w.live ? liveAt : idleAt;
      const want = at ? at.nextSibling : list.firstChild;
      if (want !== c.card) list.insertBefore(c.card, want);
      if (w.live) liveAt = c.card; else idleAt = c.card;
    }
    liveAll += live; connsAll += conns;
    const idle = words.length - live;
    // A token that is serving opens on its own, so a backend shows before
    // anyone has connected to it; after that the choice is the viewer's.
    if (live > 0 && !rl.open.has(name)) rl.open.set(name, true);
    const open = !!rl.open.get(name);
    g.toggle.setAttribute("aria-expanded", String(open));
    g.body.hidden = !open;
    setText(g.summary, (live ? `Serving ${plural(live, "backend")}` : "Not serving")
      + (idle ? ` · ${plural(idle, "word")} not served` : "")
      + (live ? ` · ${plural(conns, "connection")}` : ""));
    g.tx.hidden = g.rx.hidden = live === 0;
    setText(g.tx, "↑ " + fmtRate(tx));
    setText(g.rx, "↓ " + fmtRate(rx));
    if (g.rotate) g.rotate.hidden = g.del.hidden = !relay.manage;
    if (name === RELAY_ANONYMOUS) g.toggle.title = "Tunnels served without a serve token";
    g.liveLabel.hidden = live === 0;
    g.idleLabel.hidden = idle === 0;
    g.note.hidden = live > 0;
    setText(g.note, words.length ? "Not serving anything right now. A backend appears here as soon as pf-client serve registers it."
      : name === RELAY_ANONYMOUS ? "No words yet. One appears when pf-client serve registers it without a serve token."
      : "No words yet. One appears when pf-client serve registers it with this token.");
    if (open) for (const w of words) paintRelayWord(rl.words.get(w.id), w, now);
  }
  for (const [id, c] of rl.words) {
    if (!seenWords.has(id)) { c.card.remove(); rl.words.delete(id); }
  }
  for (const [name, g] of rl.groups) {
    if (!byGroup.has(name)) { g.card.remove(); rl.groups.delete(name); rl.open.delete(name); }
  }

  $("tenant-add").hidden = !relay.manage;
  if (!relay.manage) $("tenant-form").hidden = true;
  setText($("tenant-note"), relay.manage ? "Each token lets one holder run pf-client serve. Under a token are the backends it serves, and under each its connections."
    : "Set with --tunnel. Start pf-simple from a config file to manage tokens here.");
  $("relay-empty").hidden = names.length > 0;
  const count = relay.tenants.filter((t) => !t.anonymous).length;
  const idleAll = relay.words.length - liveAll;
  setText($("relay-note"), `${plural(count, "token")} · ${plural(liveAll, "backend")} serving · ${plural(connsAll, "open connection")}`
    + (idleAll ? ` · ${plural(idleAll, "word")} not served` : ""));
}

// Ages and speeds tick between pushes.
setInterval(() => { if (ui.state) relayPaint(ui.state.relay); }, 1000);
