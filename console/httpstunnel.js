"use strict";

// The HTTPS tunnel tab: a switch, and one card per token group. A group has
// the list of targets its tokens may reach, edited whole in a dialog, and
// its tokens, each with its open connections under it. The server resets
// connections a change no longer allows. The data arrives with each console
// push as state.httpsTunnel.

const HT_ROWS = 100; // most connections drawn per token

const ht = {
  groups: new Map(), // group name -> card refs
  meters: new Map(), // "u7", "d7" (connection id) -> RateMeter
  editing: "", // the group whose targets the dialog edits; "" adds a group
};

const htPath = (group, token) => `api/https-tunnel/groups/${encodeURIComponent(group)}` + (token === undefined ? "" : `/tokens/${encodeURIComponent(token)}`);
const htPlural = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;

function htMeter(key) {
  let m = ht.meters.get(key);
  if (!m) { m = new RateMeter(); ht.meters.set(key, m); }
  return m;
}

// htFeed records the byte counters of one push, whether or not the tab is
// showing.
function htFeed(state, now) {
  const seen = new Set();
  for (const g of state ? state.groups : []) {
    for (const t of g.tokens) {
      for (const p of t.sessions) {
        seen.add("u" + p.id).add("d" + p.id);
        htMeter("u" + p.id).add(now, p.pfToUpstream);
        htMeter("d" + p.id).add(now, p.pfToClient);
      }
    }
  }
  for (const key of ht.meters.keys()) if (!seen.has(key)) ht.meters.delete(key);
}

// htLink is the tunnel link clients are given: this server as the browser
// reaches it. The endpoint only answers over https.
function htLink() {
  return location.origin.replace(/^http:/, "https:") + ui.state.httpsTunnel.path;
}

// ---------- the new-token panel ----------

// The server keeps only a hash, so this is the one time a token is shown.
function htShowToken(group, r, what) {
  setText($("ht-token-text"), `Token ${group}/${r.name} ${what} Copy it now: it is not stored and cannot be shown again.`);
  setText($("ht-token-value"), r.token);
  const g = ui.state && ui.state.httpsTunnel.groups.find((x) => x.name === group);
  // An example that works as it is, where the first target is one host and port.
  const first = g && g.targets[0];
  const plain = first && first.host !== "*" && !first.host.includes("/");
  const port = first && /^\d+$/.test(first.ports) ? first.ports : "PORT";
  const host = plain ? (first.host.includes(":") ? `[${first.host}]` : first.host) : "HOST";
  setText($("ht-token-example"), `PF_TUNNEL_TOKEN=${r.token} pf-client connect-raw -c ${htLink()} -h ${host}:${port} -b 127.0.0.1:${port}`);
  $("ht-token").hidden = false;
  $("ht-token").scrollIntoView({ block: "nearest" });
}

function htCopy(id, what) {
  const node = $(id);
  // The clipboard API needs https or localhost; otherwise select the text.
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(node.textContent).then(() => toast(`Copied the ${what}`), () => {});
  } else {
    getSelection().selectAllChildren(node);
    toast(`Selected the ${what}; copy it with your keyboard`);
  }
}
$("ht-token-copy").addEventListener("click", () => htCopy("ht-token-value", "token"));
$("ht-example-copy").addEventListener("click", () => htCopy("ht-token-example", "command"));
$("ht-token-done").addEventListener("click", () => {
  $("ht-token").hidden = true;
  setText($("ht-token-value"), "");
  setText($("ht-token-example"), "");
});

// ---------- the group dialog ----------

function htTargetRow(target) {
  const row = el("div", "ht-edit-row");
  const input = (cls, label, placeholder, value) => {
    const i = el("input", cls);
    i.placeholder = placeholder;
    i.setAttribute("aria-label", label);
    i.spellcheck = false;
    i.value = value || "";
    row.append(i);
    return i;
  };
  input("ht-host", "Host", "vpn.example.com", target.host);
  input("ht-ports", "Ports", "1194", target.ports);
  input("ht-address", "Address", "from DNS", target.address);
  const remove = relayButton("Remove", "Remove this target", true);
  remove.addEventListener("click", () => row.remove());
  row.append(remove);
  $("ht-edit-rows").append(row);
  return row;
}

function htOpenEditor(group) {
  ht.editing = group ? group.name : "";
  setText($("ht-editor-title"), group ? `Targets of ${group.name}` : "Add group");
  $("ht-name-field").hidden = !!group;
  $("ht-name").value = "";
  setText($("ht-editor-save"), group ? "Save targets" : "Add group");
  setText($("ht-editor-error"), "");
  $("ht-edit-rows").replaceChildren();
  const targets = group && group.targets.length ? group.targets : [{}];
  for (const t of targets) htTargetRow(t);
  const m = (ui.state && ui.state.manage) || {};
  const fences = [m.allowTargetHosts && `hosts ${m.allowTargetHosts}`, m.allowTargetPorts && `ports ${m.allowTargetPorts}`].filter(Boolean);
  $("ht-fences").hidden = fences.length === 0;
  setText($("ht-fences"), `This server's config also limits every target to ${fences.join(" and ")}.`);
  $("ht-editor").showModal();
  if (!group) $("ht-name").focus();
}

$("ht-add").addEventListener("click", () => htOpenEditor(null));
$("ht-target-add").addEventListener("click", () => htTargetRow({}).firstChild.focus());
$("ht-editor-cancel").addEventListener("click", () => $("ht-editor").close());
$("ht-editor-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const targets = [];
  for (const row of $("ht-edit-rows").children) {
    const value = (cls) => row.querySelector(cls).value.trim();
    const t = { host: value(".ht-host"), ports: value(".ht-ports"), address: value(".ht-address") };
    if (t.host || t.ports || t.address) targets.push(t); // an empty row is not a target
  }
  const save = $("ht-editor-save");
  save.disabled = true;
  setText($("ht-editor-error"), "");
  const name = ht.editing || $("ht-name").value.trim();
  const sent = ht.editing ? api(htPath(name) + "/targets", { targets }) : api("api/https-tunnel/groups", { name, targets });
  sent.then(() => {
    $("ht-editor").close();
    toast(ht.editing ? `Saved the targets of ${name}` : `Added group ${name}`);
  }).catch((e) => setText($("ht-editor-error"), e.message))
    .finally(() => { save.disabled = false; });
});

// ---------- cards ----------

function htGroupCard(name) {
  const card = el("div", "relay-word");
  const head = el("div", "relay-head");
  const facts = el("span", "toolbar-note");
  const actions = el("div", "relay-actions");
  const add = relayButton("Add token", "Make a token that may reach this group's targets");
  const edit = relayButton("Edit targets", "Change what this group's tokens may reach");
  const del = relayButton("Delete group", "Delete the group and its tokens, and reset their connections", true);
  actions.append(add, edit, del);
  head.append(el("span", "relay-title", name), facts, actions);

  const targets = el("div", "ht-targets");
  const form = el("form", "tenant-form");
  form.hidden = true;
  form.autocomplete = "off";
  const input = el("input", "ht-token-name");
  input.maxLength = 32;
  input.required = true;
  input.placeholder = "Name for the token, e.g. alice-laptop";
  input.setAttribute("aria-label", "Token name");
  const create = el("button", "btn btn-primary", "Create and show token");
  create.type = "submit";
  const cancel = el("button", "btn btn-quiet", "Cancel");
  cancel.type = "button";
  const error = el("span", "tenant-error");
  error.setAttribute("role", "alert");
  form.append(input, create, cancel, error);
  const list = el("div");
  const none = el("div", "relay-none", "No tokens yet, so nobody can use this group.");
  card.append(head, targets, form, list, none);

  add.addEventListener("click", () => { form.hidden = false; setText(error, ""); input.focus(); });
  cancel.addEventListener("click", () => { form.hidden = true; form.reset(); });
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    create.disabled = true;
    api(htPath(name) + "/tokens", { name: input.value.trim() }).then((r) => r.json())
      .then((r) => { form.hidden = true; form.reset(); htShowToken(name, r, "was created."); })
      .catch((e) => setText(error, e.message))
      .finally(() => { create.disabled = false; });
  });
  edit.addEventListener("click", () => {
    const g = ui.state.httpsTunnel.groups.find((x) => x.name === name);
    if (g) htOpenEditor(g);
  });
  del.addEventListener("click", () => relayArmed("ht-del:" + name, del, "Delete group", () =>
    api(htPath(name) + "/delete").then(() => toast(`Deleted group ${name}`), (e) => toast(e.message, true))));
  return { card, facts, actions, targets, targetsKey: "", form, list, none, tokens: new Map() };
}

function htPaintTargets(g, targets) {
  const key = JSON.stringify(targets);
  if (key === g.targetsKey) return;
  g.targetsKey = key;
  if (!targets.length) {
    g.targets.replaceChildren(el("span", "ht-none", "No targets: this group's tokens cannot reach anything."));
    return;
  }
  g.targets.replaceChildren(...targets.map((t) => {
    const chip = el("span", "ht-target");
    chip.append(el("b", "", t.host === "*" ? "any host" : t.host), el("span", "", ` port ${t.ports}`));
    if (t.address) chip.append(el("span", "ht-at", ` at ${t.address}`));
    if (t.host === "*" && !t.address) {
      chip.classList.add("warn");
      chip.title = "Everything this server can reach on these ports, itself and its own network included";
    }
    return chip;
  }));
}

function htTokenRow(group, name) {
  const wrap = el("div", "ht-token");
  const head = el("div", "ht-token-head");
  const chip = el("span", "relay-chip");
  const meta = el("div", "relay-meta");
  const conns = relayFact(meta, "Open");
  const opened = relayFact(meta, "Total");
  const failed = relayFact(meta, "Failed");
  const up = relayFact(meta, "↑", "tx");
  const down = relayFact(meta, "↓", "rx");
  const used = relayFact(meta, "Last used");
  const actions = el("div", "relay-actions");
  const rotate = relayButton("Replace", "Make a new token under this name; the old one stops working and its connections are reset", true);
  const del = relayButton("Delete", "Delete this token and reset its connections", true);
  actions.append(rotate, del);
  head.append(el("b", "ht-token-title", name), chip, meta, actions);
  const rows = el("div");
  wrap.append(head, rows);
  const key = group + "/" + name;
  rotate.addEventListener("click", () => relayArmed("ht-rot:" + key, rotate, "Replace", () =>
    api(htPath(group, name) + "/rotate").then((r) => r.json())
      .then((r) => htShowToken(group, r, "was replaced; the old one no longer works."), (e) => toast(e.message, true))));
  del.addEventListener("click", () => relayArmed("ht-tok:" + key, del, "Delete", () =>
    api(htPath(group, name) + "/delete").then(() => toast(`Deleted token ${key}`), (e) => toast(e.message, true))));
  return { wrap, chip, conns, opened, failed, up, down, used, actions, rows, sessions: new Map() };
}

function htSessionRow(p) {
  const row = el("div", "ht-cols");
  const client = el("span", "mono", p.clientRemote);
  const target = el("span", "mono", "→ " + p.target);
  target.title = `Connected to ${p.upstreamRemote}`;
  const age = el("span", "num");
  const up = el("span", "num tx");
  const down = el("span", "num rx");
  const stop = relayButton("Stop", "Reset this connection", true);
  stop.addEventListener("click", () => relayArmed("ht-stop:" + p.id, stop, "Stop", () =>
    api(`api/pipes/${p.id}/stop`).catch((e) => toast(e.message, true))));
  row.append(el("span", "p-id", "#" + p.id), client, target, age, up, down, stop);
  return { row, age, up, down };
}

// htSync keeps refs, a map of key -> refs with a node, in the order of items
// inside box, making and removing nodes as needed.
function htSync(box, refs, items, keyOf, nodeOf, make, paint) {
  const seen = new Set();
  let at = box.firstChild;
  for (const item of items) {
    const key = keyOf(item);
    seen.add(key);
    let r = refs.get(key);
    if (!r) { r = make(item); refs.set(key, r); }
    if (nodeOf(r) !== at) box.insertBefore(nodeOf(r), at); else at = at.nextSibling;
    paint(r, item);
  }
  for (const [key, r] of refs) if (!seen.has(key)) { nodeOf(r).remove(); refs.delete(key); }
}

function htPaintToken(r, t, now, manage) {
  setText(r.chip, t.conns ? "Connected" : "Idle");
  r.chip.className = t.conns ? "relay-chip live" : "relay-chip locked";
  setText(r.conns.value, String(t.conns));
  setText(r.opened.value, String(t.opened));
  r.failed.wrap.hidden = !t.failed;
  setText(r.failed.value, String(t.failed));
  setText(r.up.value, fmtBytes(t.bytesUp));
  setText(r.down.value, fmtBytes(t.bytesDown));
  setText(r.used.value, t.lastUsed ? fmtClock(t.lastUsed) : "not since the last start");
  r.actions.hidden = !manage;
  htSync(r.rows, r.sessions, t.sessions.slice(-HT_ROWS).reverse(), (p) => p.id, (s) => s.row, htSessionRow, (s, p) => {
    setText(s.age, fmtAge(now - p.started));
    setText(s.up, "↑ " + fmtRate(htMeter("u" + p.id).rate(now)));
    setText(s.down, "↓ " + fmtRate(htMeter("d" + p.id).rate(now)));
  });
}

function htPaint(state) {
  $("tab-btn-https-tunnel").hidden = !state;
  if (!state || $("tab-https-tunnel").hidden) return;
  const now = serverNow();
  const box = $("ht-enabled");
  if (!box.disabled || !state.manage) box.checked = state.enabled;
  if (!state.manage) box.disabled = true;
  $("ht-fixed").hidden = state.manage;
  $("ht-details").hidden = !state.manage;
  $("ht-off").hidden = state.enabled || state.groups.length === 0;
  setText($("ht-endpoint"), htLink());
  htSync($("ht-groups"), ht.groups, state.groups, (g) => g.name, (g) => g.card, (g) => htGroupCard(g.name), (r, g) => {
    const open = g.tokens.reduce((n, t) => n + t.conns, 0);
    setText(r.facts, `${htPlural(g.tokens.length, "token")} · ${htPlural(open, "open connection")}`);
    r.actions.hidden = !state.manage;
    r.none.hidden = g.tokens.length > 0;
    htPaintTargets(r, g.targets);
    htSync(r.list, r.tokens, g.tokens, (t) => t.name, (t) => t.wrap, (t) => htTokenRow(g.name, t.name), (tr, t) => htPaintToken(tr, t, now, state.manage));
  });
  $("ht-empty").hidden = state.groups.length > 0;
}

$("ht-enabled").addEventListener("change", () => {
  const box = $("ht-enabled"), on = box.checked;
  box.disabled = true;
  api("api/https-tunnel/settings", { enabled: on })
    .then(() => toast(on ? "The HTTPS tunnel is on" : "The HTTPS tunnel is off; its connections were reset"))
    .catch((e) => { box.checked = !on; toast(`Could not change the setting: ${e.message}`, true); })
    .finally(() => { box.disabled = false; if (ui.state) htPaint(ui.state.httpsTunnel); });
});

// Ages and speeds tick between pushes.
setInterval(() => { if (ui.state) htPaint(ui.state.httpsTunnel); }, 1000);
