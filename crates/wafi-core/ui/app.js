"use strict";
// WaFi console: a client of the admin API (no build step, no framework).
// Values from the API are shown as text only (events carry attacker input).

const ROLES = { reader: 1, operator: 2, security_admin: 3 };
const state = {
  token: sessionStorage.getItem("wafi-token"),
  operator: null,
  tab: (location.hash || "#overview").slice(1).split("&")[0] || "overview",
  timer: null,
  last: null,
};

// A token handed over in the fragment (#events&token=...) is taken and
// removed from the address.
(function takeToken() {
  const parts = location.hash.slice(1).split("&");
  const given = parts.find((p) => p.startsWith("token="));
  if (!given) return;
  state.token = decodeURIComponent(given.slice(6));
  sessionStorage.setItem("wafi-token", state.token);
  state.tab = parts.find((p) => p && !p.includes("=")) || "overview";
  history.replaceState(null, "", location.pathname + "#" + state.tab);
})();

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "class") node.className = v;
    else if (v === true) node.setAttribute(k, "");
    else if (v !== false && v != null) node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function toast(message, error) {
  const t = document.getElementById("toast");
  t.textContent = message;
  t.className = error ? "error" : "";
  t.hidden = false;
  clearTimeout(t.timer);
  t.timer = setTimeout(() => (t.hidden = true), error ? 8000 : 3000);
}

class Unauthorized extends Error {}

async function api(method, path, body, raw) {
  const headers = { Accept: "application/json", "X-WaFi-CSRF": "1" };
  if (state.token) headers.Authorization = "Bearer " + state.token;
  const init = { method, headers, credentials: "same-origin" };
  if (body !== undefined) {
    if (raw) {
      init.body = body;
      headers["Content-Type"] = "text/plain";
    } else {
      init.body = JSON.stringify(body);
      headers["Content-Type"] = "application/json";
    }
  }
  const response = await fetch(path, init);
  if (response.status === 401) throw new Unauthorized();
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!response.ok) {
    const message = (data && data.error) || text || response.statusText;
    throw new Error(response.status + ": " + message);
  }
  return data;
}

const can = (role) => state.operator && ROLES[state.operator.role] >= ROLES[role];
const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "");
const left = (until) => {
  const s = Math.max(0, Math.round(until - Date.now() / 1000));
  return s > 3600 ? Math.round(s / 3600) + " h" : s > 60 ? Math.round(s / 60) + " min" : s + " s";
};

async function act(what, fn) {
  try {
    await fn();
    toast(what);
    render();
  } catch (e) {
    if (e instanceof Unauthorized) return login();
    toast(e.message, true);
  }
}

const TABS = [
  ["overview", "Overview"],
  ["reputation", "Reputation"],
  ["enforcement", "Enforcement"],
  ["events", "Events"],
  ["rules", "Rules & WAF"],
  ["policy", "Policy"],
  ["patches", "Virtual patches"],
  ["apis", "APIs"],
];

function nav() {
  const n = document.getElementById("nav");
  n.replaceChildren(
    ...TABS.map(([id, label]) =>
      el("a", {
        class: state.tab === id ? "active" : "",
        href: "#" + id,
        onclick: () => { state.tab = id; render(); },
      }, label)
    )
  );
}

function who() {
  const w = document.getElementById("who");
  if (!state.operator) return w.replaceChildren();
  w.replaceChildren(
    state.operator.name + " · " + state.operator.role.replace("_", " "),
    el("button", {
      onclick: async () => {
        sessionStorage.removeItem("wafi-token");
        state.token = null;
        try { await fetch("/admin/ui/logout", { method: "POST" }); } catch (_) {}
        login();
      },
    }, "Sign out")
  );
}

function login() {
  clearInterval(state.timer);
  state.operator = null;
  who();
  document.getElementById("nav").replaceChildren();
  const input = el("input", { type: "password", placeholder: "admin token", size: 34 });
  document.getElementById("main").replaceChildren(
    el("div", { class: "login" },
      el("h1", {}, "Sign in"),
      el("p", {}, el("a", { class: "button", href: "/admin/ui/login" }, "Sign in with your identity provider")),
      el("p", { class: "muted" }, "or with the admin token (kept for this tab only):"),
      el("form", {
        onsubmit: (e) => {
          e.preventDefault();
          state.token = input.value.trim();
          sessionStorage.setItem("wafi-token", state.token);
          start();
        },
      }, input, el("button", { class: "primary" }, "Use token"))
    )
  );
}

function table(head, rows, empty) {
  if (!rows.length) return el("p", { class: "muted" }, empty || "Nothing.");
  return el("table", {},
    el("thead", {}, el("tr", {}, head.map((h) => el("th", {}, h)))),
    el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) => (c instanceof Node && c.tagName === "TD" ? c : el("td", {}, c)))))));
}

const mono = (text) => el("td", { class: "mono" }, text);
const tag = (text, cls) => el("span", { class: "tag " + (cls || text) }, text);

// ---- tabs

async function overview(main) {
  const o = await api("GET", "/admin/v1/security/overview");
  const now = Date.now() / 1000;
  let rps = "–", refused = "–";
  if (state.last) {
    const dt = Math.max(1, now - state.last.at);
    rps = Math.round((o.requests_total - state.last.requests) / dt);
    refused = Math.round((o.refusals_total - state.last.refusals) / dt);
  }
  state.last = { at: now, requests: o.requests_total, refusals: o.refusals_total };
  const card = (label, value, alert) => el("div", { class: "card" + (alert ? " alert" : "") }, el("div", { class: "label" }, label), el("div", { class: "value" }, value));
  const e = o.enforcement;
  const attack = o.under_attack;
  main.append(
    el("h1", {}, "Overview"),
    el("div", { class: "cards" },
      card("Requests / s", rps),
      card("Refused / s", refused),
      card("Under attack", attack ? "ON" : "off", !!attack),
      card("Bans", e.bans),
      card("Network bans", e.net_bans),
      card("Throttles", e.throttles),
      card("JA4 bans", e.ja4_bans),
      card("Flagged networks", e.asn_flags),
      card("Clients scored", o.reputation_clients),
      card("Virtual patches", o.patches),
      card("Policy version", o.policy && o.policy.applied ? o.policy.applied.version : "–"),
    ),
    el("h2", {}, "Under-attack mode"),
    el("p", {}, attack ? "On since " + when(attack.since) + " (" + attack.reason + "), " + left(attack.until) + " left." : "Off."),
    can("operator")
      ? el("div", { class: "row" }, attack
          ? el("button", { class: "danger", onclick: () => act("Mode off", () => api("DELETE", "/admin/v1/security/under_attack")) }, "Turn off")
          : el("button", { class: "danger", onclick: () => act("Mode on", () => api("PUT", "/admin/v1/security/under_attack", { reason: "console" })) }, "Turn on"))
      : null,
    el("h2", {}, "XDP guard"),
    o.xdp
      ? table(["Mode", "Streaming", "Deny entries", "Throttled sources", "Counters"], [[
          o.xdp.mode, String(o.xdp.streaming), o.xdp.deny_entries, o.xdp.throttle_entries || 0,
          mono(Object.entries(o.xdp.counters || {}).map(([k, v]) => k + "=" + v).join("  ")),
        ]])
      : el("p", { class: "muted" }, "Not running on this host."),
    el("h2", {}, "Sites"),
    el("p", {}, o.sites.join(", ") || "–"),
    el("p", { class: "muted" }, "WaFi " + o.version + " · refreshed " + new Date().toLocaleTimeString()),
  );
}

async function reputation(main) {
  const r = await api("GET", "/admin/v1/security/reputation?top=100");
  main.append(
    el("h1", {}, "Reputation"),
    el("p", { class: "muted" }, r.tracked + " clients scored on this instance."),
    table(["Client", "Score", "Recent signals", ""], r.clients.map((c) => [
      mono(c.client),
      c.score.toFixed(1),
      mono(c.recent.map((s) => s.signal + " +" + s.points).join(", ")),
      el("td", {},
        can("operator") ? el("button", { onclick: () => act("Banned", () => api("PUT", "/admin/v1/security/bans/" + c.client, { secs: 3600, reason: "console" })) }, "Ban 1 h") : null,
        " ",
        can("security_admin") ? el("button", { onclick: () => act("Reset", () => api("DELETE", "/admin/v1/security/reputation/" + c.client)) }, "Reset") : null),
    ]), "No client has a score."),
  );
}

async function enforcement(main) {
  const [bans, throttles, ja4, asn] = await Promise.all([
    api("GET", "/admin/v1/security/bans"),
    api("GET", "/admin/v1/security/throttles"),
    api("GET", "/admin/v1/security/ja4_bans"),
    api("GET", "/admin/v1/security/asn_flags"),
  ]);
  const ip = el("input", { placeholder: "IP address", required: true });
  const prefix = el("input", { placeholder: "prefix (optional)", size: 10 });
  const secs = el("input", { placeholder: "seconds", value: "3600", size: 8 });
  const reason = el("input", { placeholder: "reason" });
  const tip = el("input", { placeholder: "IP address", required: true });
  const cps = el("input", { placeholder: "conn/s", value: "2", size: 6 });
  const fp = el("input", { placeholder: "JA4 fingerprint", size: 40, required: true });
  const asNum = el("input", { placeholder: "AS number", size: 10, required: true });
  const op = can("operator"), sa = can("security_admin");
  main.append(
    el("h1", {}, "Enforcement"),
    el("h2", {}, "Bans"),
    op ? el("form", {
      onsubmit: (e) => {
        e.preventDefault();
        const body = { secs: Number(secs.value) || 3600, reason: reason.value || "console" };
        if (prefix.value) body.prefix_len = Number(prefix.value);
        act("Banned", () => api("PUT", "/admin/v1/security/bans/" + encodeURIComponent(ip.value.trim()), body));
      },
    }, ip, prefix, secs, reason, el("button", { class: "primary" }, "Ban")) : null,
    table(["Address / network", "Reason", "Until", ""], bans.bans.map((b) => [
      mono(b.ip + (b.prefix_len != null ? "/" + b.prefix_len : "")), b.reason, left(b.until),
      el("td", {}, op ? el("button", {
        onclick: () => act("Lifted", () => api("DELETE", "/admin/v1/security/bans/" + b.ip + (b.prefix_len != null ? "?prefix_len=" + b.prefix_len : ""))),
      }, "Lift") : null),
    ]), "No bans."),
    el("h2", {}, "Throttles"),
    op ? el("form", {
      onsubmit: (e) => {
        e.preventDefault();
        act("Throttled", () => api("PUT", "/admin/v1/security/throttles/" + encodeURIComponent(tip.value.trim()), { connections_per_second: Number(cps.value) || 2, requests_per_second: Number(cps.value) || 2, secs: 600, reason: "console" }));
      },
    }, tip, cps, el("button", { class: "primary" }, "Throttle 10 min")) : null,
    table(["Client", "Conn/s", "Req/s", "Reason", "Until", ""], throttles.throttles.map((t) => [
      mono(t.ip), t.connections_per_second, t.requests_per_second, t.reason, left(t.until),
      el("td", {}, op ? el("button", { onclick: () => act("Unthrottled", () => api("DELETE", "/admin/v1/security/throttles/" + t.ip)) }, "Lift") : null),
    ]), "No throttles."),
    el("h2", {}, "TLS fingerprints (JA4) refused"),
    sa ? el("form", {
      onsubmit: (e) => { e.preventDefault(); act("Fingerprint banned", () => api("PUT", "/admin/v1/security/ja4_bans/" + fp.value.trim(), { secs: 86400, reason: "console" })); },
    }, fp, el("button", { class: "primary" }, "Refuse 24 h")) : null,
    table(["Fingerprint", "Reason", "Until", ""], ja4.bans.map((b) => [
      mono(b.ja4), b.reason, left(b.until),
      el("td", {}, sa ? el("button", { onclick: () => act("Lifted", () => api("DELETE", "/admin/v1/security/ja4_bans/" + b.ja4)) }, "Lift") : null),
    ]).concat(ja4.policy.map((p) => [mono(p), "policy (ja4_deny)", "–", ""])), "None."),
    el("h2", {}, "Flagged networks (AS)"),
    op ? el("form", {
      onsubmit: (e) => { e.preventDefault(); act("Network flagged", () => api("PUT", "/admin/v1/security/asn_flags/" + Number(asNum.value), { secs: 3600, action: "challenge", reason: "console" })); },
    }, asNum, el("button", { class: "primary" }, "Challenge 1 h")) : null,
    table(["AS", "Action", "Reason", "Until", ""], asn.flags.map((f) => [
      "AS" + f.asn, f.action, f.reason, left(f.until),
      el("td", {}, op ? el("button", { onclick: () => act("Cleared", () => api("DELETE", "/admin/v1/security/asn_flags/" + f.asn)) }, "Clear") : null),
    ]), "None."),
  );
}

const filters = { ip: "", source: "", action: "" };

async function events(main) {
  const q = new URLSearchParams({ limit: "200" });
  for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
  const r = await api("GET", "/admin/v1/security/events?" + q);
  const input = (k, placeholder) => el("input", { placeholder, value: filters[k], onchange: (e) => { filters[k] = e.target.value.trim(); render(); } });
  main.append(
    el("h1", {}, "Security events"),
    el("div", { class: "row" }, input("ip", "client IP"), input("source", "source (waf, rule, reputation…)"), input("action", "action (block, detect…)")),
    table(["Time", "Action", "Source", "Rule", "Client", "Request", "Status", "Detail"], r.events.map((e) => [
      when(e.ts), tag(e.action), e.source, mono(e.rule || (e.waf_rules || []).join(",")),
      mono(e.client_ip), mono((e.method || "") + " " + (e.host || "") + (e.path || "")), e.status || "",
      mono(e.operator ? e.operator + (e.detail ? " · " + e.detail : "") : e.detail || ""),
    ]), "No events yet."),
  );
}

async function rules(main) {
  const [stats, suggestions] = await Promise.all([
    api("GET", "/admin/v1/security/rules/stats"),
    api("GET", "/admin/v1/security/waf/suggestions"),
  ]);
  const top = (list) => list.map((x) => x.value + " (" + x.hits + ")").join(", ");
  main.append(
    el("h1", {}, "Rules & WAF"),
    el("h2", {}, "Hits"),
    table(["Kind", "Rule", "Hits", "Blocked", "Detected", "Paths", "Variables", ""], stats.rules.map((r) => [
      r.kind, mono(r.rule), r.hits, r.blocked, r.detected, mono(top(r.paths)), mono(top(r.variables)),
      el("td", {}, r.kind === "rule" && can("security_admin") && r.detected > 0
        ? el("button", { onclick: () => act("Rule turned on", () => api("POST", "/admin/v1/security/rules/" + encodeURIComponent(r.rule) + "/promote")) }, "Turn on")
        : null),
    ]), "No rule has matched yet."),
    el("h2", {}, "Exclusion suggestions"),
    el("p", { class: "muted" }, "If these hits are false positives, add the exclusion to the policy."),
    suggestions.suggestions.length
      ? suggestions.suggestions.map((s) => el("div", { class: "card" },
          el("div", {}, s.site + " " + s.path + " — " + s.variable + " (" + s.hits + " hits, rules " + s.rules.join(", ") + ")"),
          el("pre", {}, s.toml),
          can("security_admin") ? el("button", {
            onclick: () => { state.append = s.toml; state.tab = "policy"; location.hash = "#policy"; render(); },
          }, "Add to the policy…") : null))
      : el("p", { class: "muted" }, "None."),
  );
}

async function policy(main) {
  const [current, versions, status] = await Promise.all([
    api("GET", "/admin/v1/security/policy"),
    api("GET", "/admin/v1/security/policy/versions"),
    api("GET", "/admin/v1/security/policy/status"),
  ]);
  const sa = can("security_admin");
  const text = el("textarea", { spellcheck: "false" });
  text.value = current.text + (state.append ? "\n" + state.append : "");
  state.append = null;
  const stage = el("select", {}, el("option", { value: "all" }, "every instance"), el("option", { value: "canary" }, "canary instances"));
  const comment = el("input", { placeholder: "comment", size: 40 });
  const p = versions.pointers;
  main.append(
    el("h1", {}, "Security policy"),
    el("p", { class: "muted" }, "This instance (" + current.node + ", channel " + current.channel + ") runs version " + ((current.applied && current.applied.version) || "–") + ". Every instance: " + (p.all || "–") + (p.canary ? "; canary: " + p.canary : "") + "."),
    text,
    sa ? el("div", { class: "row" },
      el("button", { onclick: () => act("Valid", () => api("POST", "/admin/v1/security/policy/validate", text.value, true)) }, "Validate"),
      stage, comment,
      el("button", {
        class: "primary",
        onclick: () => act("Published", () => api("POST", "/admin/v1/security/policy?stage=" + stage.value + "&comment=" + encodeURIComponent(comment.value), text.value, true)),
      }, "Publish"),
      p.canary ? el("button", { onclick: () => act("Promoted", () => api("POST", "/admin/v1/security/policy/promote")) }, "Promote canary to all") : null) : null,
    el("h2", {}, "Instances"),
    table(["Instance", "Channel", "Version", "Status", "Seen"], status.nodes.map((n) => [
      mono(n.node), n.channel, n.version || "–", n.ok ? tag("ok", "ok") : tag("error", "block"), when(n.at),
    ]).concat(status.nodes.filter((n) => n.error).map((n) => [mono(n.node), "", "", mono(n.error), ""])), "No instance has reported."),
    el("h2", {}, "Versions"),
    table(["Version", "Stage", "When", "By", "Comment", ""], versions.versions.map((v) => [
      v.version, v.stage, when(v.at), v.author, v.comment,
      el("td", {},
        el("button", { onclick: async () => { const full = await api("GET", "/admin/v1/security/policy/versions/" + v.version); text.value = full.text; toast("Version " + v.version + " loaded into the editor"); } }, "View"),
        " ",
        sa ? el("button", { onclick: () => act("Rolled back", () => api("POST", "/admin/v1/security/policy/rollback/" + v.version)) }, "Roll back to it") : null),
    ]), "No version published yet."),
  );
}

async function patches(main) {
  const r = await api("GET", "/admin/v1/security/patches");
  const sa = can("security_admin");
  const id = el("input", { placeholder: "id (cve-2026-0001)", required: true });
  const description = el("input", { placeholder: "description", size: 30 });
  const kind = el("select", {}, el("option", { value: "when" }, "request conditions (JSON)"), el("option", { value: "seclang" }, "ModSecurity rule"));
  const body = el("textarea", { spellcheck: "false", placeholder: '{"path": ["/api/upload"], "method": ["POST"]}' });
  body.style.minHeight = "90px";
  const expires = el("input", { placeholder: "expires (seconds)", size: 14 });
  main.append(
    el("h1", {}, "Virtual patches"),
    table(["Id", "Mode", "Kind", "Description", "By", "Expires", ""], r.patches.map((p) => [
      mono(p.id), tag(p.mode), p.seclang ? "seclang" : "conditions", p.description, p.author, p.until ? left(p.until) : "never",
      el("td", {},
        sa && p.mode === "detect" ? el("button", { onclick: () => act("Blocking", () => api("POST", "/admin/v1/security/patches/" + p.id + "/promote")) }, "Block") : null,
        " ",
        sa ? el("button", { class: "danger", onclick: () => act("Removed", () => api("DELETE", "/admin/v1/security/patches/" + p.id)) }, "Remove") : null),
    ]), "No patches."),
    sa ? el("div", {},
      el("h2", {}, "New patch (starts in detect mode)"),
      el("div", { class: "row" }, id, description, kind, expires),
      body,
      el("div", { class: "row" }, el("button", {
        class: "primary",
        onclick: () => act("Patch in force", async () => {
          const patch = { id: id.value.trim(), description: description.value, mode: "detect" };
          if (kind.value === "seclang") patch.seclang = body.value.trim();
          else patch.when = JSON.parse(body.value || "{}");
          if (expires.value) patch.expires_secs = Number(expires.value);
          await api("POST", "/admin/v1/security/patches", patch);
        }),
      }, "Put in force"))) : null,
  );
}

async function apis(main) {
  const o = await api("GET", "/admin/v1/security/overview");
  const site = el("select", {}, o.sites.map((s) => el("option", { value: s }, s)));
  const out = el("div", {});
  const load = async () => {
    try {
      const inv = await api("GET", "/admin/v1/api/inventory?site=" + encodeURIComponent(site.value));
      out.replaceChildren(
        table(["Method", "Path", "Calls", "2xx", "4xx", "5xx", "Query parameters", "Last seen"], inv.endpoints.map((e) => [
          e.method, mono(e.path), e.calls, e.statuses["2xx"], e.statuses["4xx"], e.statuses["5xx"], mono(e.query_params.join(", ")), when(e.last_seen),
        ]), "No calls recorded."),
        el("div", { class: "row" }, el("button", {
          onclick: async () => out.append(el("pre", {}, JSON.stringify(await api("GET", "/admin/v1/api/openapi?site=" + encodeURIComponent(site.value)), null, 2))),
        }, "Export as OpenAPI")),
      );
    } catch (e) {
      out.replaceChildren(el("p", { class: "muted" }, "No API discovery on this site ([sites.api] discover = true)."));
    }
  };
  site.addEventListener("change", load);
  main.append(el("h1", {}, "APIs"), el("div", { class: "row" }, "Site:", site), out);
  if (o.sites.length) load();
}

const VIEWS = { overview, reputation, enforcement, events, rules, policy, patches, apis };
const LIVE = new Set(["overview", "events"]);

async function render() {
  if (!VIEWS[state.tab]) state.tab = "overview";
  nav();
  clearInterval(state.timer);
  const main = document.getElementById("main");
  const fresh = el("div", {});
  try {
    await VIEWS[state.tab](fresh);
    main.replaceChildren(fresh);
  } catch (e) {
    if (e instanceof Unauthorized) return login();
    main.replaceChildren(el("p", { class: "muted" }, "Could not load: " + e.message));
  }
  if (LIVE.has(state.tab)) {
    const tab = state.tab;
    state.timer = setInterval(() => { if (state.tab === tab && !document.hidden) render(); }, 5000);
  }
}

async function start() {
  try {
    state.operator = await api("GET", "/admin/v1/whoami");
  } catch (e) {
    return login();
  }
  who();
  render();
}

window.addEventListener("hashchange", () => {
  const tab = location.hash.slice(1);
  if (VIEWS[tab] && tab !== state.tab) { state.tab = tab; render(); }
});
start();
