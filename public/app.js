import { classifySsh, classifyPgp, sshFingerprint, verdict, LEVEL } from "./keys.js";

const API = "https://api.github.com/users/";
const USERNAME = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;

const form = document.getElementById("form");
const input = document.getElementById("user");
const result = document.getElementById("result");
const verdictEl = document.getElementById("verdict");
const iconEl = document.getElementById("icon");
const tbody = document.querySelector("#keys tbody");
const table = document.getElementById("keys");
const guide = document.getElementById("guide");

const PILL = {
  [LEVEL.CURSED]: "cursed",
  [LEVEL.CLOCK]: "not flagged",
  [LEVEL.WEAK]: "below minimum",
  [LEVEL.UNKNOWN]: "unknown",
};

class ApiError extends Error {
  constructor(kind, detail) {
    super(kind);
    this.kind = kind;
    this.detail = detail;
  }
}

async function getJson(path) {
  let res;
  try {
    res = await fetch(API + path, { headers: { Accept: "application/vnd.github+json" } });
  } catch {
    throw new ApiError("network");
  }
  if (res.status === 404) throw new ApiError("notfound");
  if (res.status === 403 || res.status === 429) {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    throw new ApiError("ratelimit", reset ? new Date(reset * 1000) : null);
  }
  if (!res.ok) throw new ApiError("http", res.status);
  return res.json();
}

async function collect(user) {
  const u = encodeURIComponent(user);
  const [auth, signing, gpg] = await Promise.all([
    getJson(`${u}/keys`),
    getJson(`${u}/ssh_signing_keys`),
    getJson(`${u}/gpg_keys`),
  ]);

  const items = [];
  for (const [where, list] of [["SSH auth", auth], ["SSH signing", signing]]) {
    for (const k of list) {
      items.push({ where, ...classifySsh(k.key), id: await sshFingerprint(k.key).catch(() => "") });
    }
  }
  for (const k of gpg) {
    if (k.revoked) continue;
    items.push({ where: "GPG", ...classifyPgp(k.public_key), id: k.key_id });
    for (const sub of k.subkeys ?? []) {
      if (sub.revoked) continue;
      items.push({ where: "GPG subkey", ...classifyPgp(sub.public_key), id: sub.key_id });
    }
  }
  return items;
}

function td(text, className) {
  const el = document.createElement("td");
  el.textContent = text;
  if (className) el.className = className;
  return el;
}

function renderVerdict(user, items) {
  const cursed = items.filter((i) => i.level === LEVEL.CURSED).length;
  const v = verdict(items);
  const headline = {
    cursed: "Cursed.",
    weak: "Not cursed, but below the bar.",
    clock: "Not cursed.",
    empty: "Nothing to curse.",
  }[v];
  const detail = {
    cursed: `${cursed} of ${items.length} key${items.length === 1 ? "" : "s"} on @${user} use${cursed === 1 ? "s" : ""} algorithms the NSA says to move off.`,
    weak: `Nothing on @${user} is named in the NSA advisory, but some keys are under its 3072-bit RSA minimum.`,
    clock: `Nothing on @${user} is flagged by the NSA advisory. Larger keys keep a margin as long as the attack doesn't reach them.`,
    empty: `@${user} has no public SSH or GPG keys on GitHub.`,
  }[v];
  showVerdict(v, headline, detail);
}

const ICON_PATHS = {
  bad: ["M18 6 6 18", "M6 6l12 12"],
  warn: ["M12 8v5", "M12 17h.01"],
  ok: ["M20 6 9 17l-5-5"],
};
const STATE = { cursed: "bad", weak: "warn", clock: "ok", empty: "ok", error: "warn", loading: "" };

function icon(state) {
  if (state === "") {
    const s = document.createElement("div");
    s.className = "spinner";
    return s;
  }
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({
    viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "3",
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
  })) svg.setAttribute(k, v);
  for (const d of ICON_PATHS[state]) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}

function showVerdict(kind, headline, detail) {
  const state = STATE[kind];
  const h = document.createElement("h2");
  h.textContent = headline;
  const d = document.createElement("p");
  d.textContent = detail;
  verdictEl.replaceChildren(h, d);
  iconEl.replaceChildren(icon(state));
  result.className = `result ${state}`;
  // Re-trigger the entry animation on each new result.
  result.hidden = true;
  void result.offsetWidth;
  result.hidden = false;
}

function renderTable(items) {
  tbody.replaceChildren(
    ...items.map((i) => {
      const tr = document.createElement("tr");
      const risk = td("");
      const pill = document.createElement("span");
      pill.className = `pill ${i.level}`;
      pill.textContent = PILL[i.level];
      risk.append(pill);
      tr.append(td(i.where), td(i.label), td(i.id, "mono"), risk);
      return tr;
    }),
  );
  table.hidden = items.length === 0;
}

async function check(user) {
  form.querySelector("button").disabled = true;
  showVerdict("loading", "Checking…", `Fetching public keys for @${user}`);
  table.hidden = true;
  guide.hidden = true;
  try {
    const items = await collect(user);
    renderVerdict(user, items);
    renderTable(items);
    guide.hidden = items.length === 0;
  } catch (e) {
    const msg = {
      notfound: ["No such user.", `GitHub has no account named @${user}.`],
      ratelimit: [
        "GitHub rate limit hit.",
        `GitHub allows 60 anonymous API requests per hour per IP.` +
          (e.detail ? ` Try again after ${e.detail.toLocaleTimeString()}.` : ""),
      ],
      network: ["Couldn't reach GitHub.", "Check your connection or any blocker extensions."],
      http: ["GitHub returned an error.", `HTTP ${e.detail}`],
    }[e.kind] ?? ["Something broke.", String(e)];
    showVerdict("error", ...msg);
  } finally {
    form.querySelector("button").disabled = false;
  }
}

form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const user = input.value.trim().replace(/^@/, "");
  if (!USERNAME.test(user)) return;
  history.replaceState(null, "", `?u=${encodeURIComponent(user)}`);
  check(user);
});

const initial = new URLSearchParams(location.search).get("u");
if (initial && USERNAME.test(initial)) {
  input.value = initial;
  check(initial);
}
