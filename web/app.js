"use strict";

const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const fmt = n => n.toLocaleString("en-US");
const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
  ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"})[c]);
const paths = {
  box: "M12 2 3 7v10l9 5 9-5V7L12 2Zm-9 5 9 5 9-5m-9 5v10M7.5 4.5l9 5",
  key: "M14 13a6 6 0 1 0-3-3L3 18v4h4v-3h3v-3h1l3-3ZM17 7h.1",
  search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5",
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  shield: "M12 2c2 2 6 3.5 9 4v5c0 5-4 9-9 11-5-2-9-6-9-11V6c3-.5 7-2 9-4ZM8.5 12l2.4 2.4 4.8-5",
  cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  monitor: "M4 3h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM12 17v4m-4 0h8",
  down: "m6 9 6 6 6-6", right: "m9 6 6 6-6 6", left: "m15 6-6 6 6 6",
  moon: "M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10Z",
  sun: "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
  sort: "m8 9 4-4 4 4m-8 6 4 4 4-4", asc: "m6 11 6-6 6 6m-6-6v15", desc: "m6 13 6 6 6-6m-6 6V4",
  copy: "M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2ZM15 5q0-2-2-2H5Q3 3 3 5v8q0 2 2 2",
  folder: "M3 19V5q0-1 1-1h6l2 3h8q1 0 1 1v11q0 1-1 1H4q-1 0-1-1ZM3 10h18",
  terminal: "M3 5h18v14H3zM7 9l3 3-3 3m6 0h4",
  code: "M9 3H7q-2 0-2 2v4q0 3-3 3 3 0 3 3v4q0 2 2 2h2m6 0h2q2 0 2-2v-4q0-3 3-3-3 0-3-3V5q0-2-2-2h-2",
  close: "M6 6l12 12M6 18 18 6",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.1M3 12h.1M3 18h.1",
  warning: "M12 3 2 21h20L12 3ZM12 9v5m0 3v.2",
};
const icon = name => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
$$("[data-icon]").forEach(el => el.outerHTML = icon(el.dataset.icon));
const action = (id, symbol, title) =>
  `<button class="square" data-action="${id}" title="${title}" aria-label="${title}">${icon(symbol)}</button>`;
const empty = (text, reset = false) => `<div class="empty">${icon("search")}<span>${esc(text)}</span>
  ${reset ? '<button data-action="reset">Clear search and filters</button>' : ""}</div>`;
const appIcon = b => b.icon ? `<img class="appicon" alt="" src="/api/icon?id=${b.id}">`
  : `<span class="appicon fallback">${icon(b.kind === "Application" ? "grid" : b.kind === "Executable" ? "terminal" : "box")}</span>`;
const badge = status => `<span class="badge" data-status="${esc(status)}">${
  ["Apple", "Signed"].includes(status) ? icon("shield") : status === "Error" ? icon("warning") : ""
}${esc(status)}</span>`;
const fields = pairs => `<dl>${pairs.map(([label, value]) => `<dt>${label}</dt><dd>${esc(value || "—")}</dd>`).join("")}</dl>`;

let view = "binaries", sort = "", desc = false, offset = 0, key = "", rows = [];
let current = -1, binary, signature, tab = "Entitlements", json = false, filter = "";
let listRequest, detailRequest, toastTimer, inputTimer;
const pageSize = 30;
const keys = () => view === "keys";
const mobile = () => matchMedia("(max-width: 880px)").matches;
const filters = () => ({kind: $("#kind").value, arch: $("#arch").value, status: $("#status").value});

async function get(route, params = {}, signal) {
  const res = await fetch(`/api/${route}?${new URLSearchParams(params)}`, {signal});
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

function theme(dark) {
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $("#theme").innerHTML = icon(dark ? "sun" : "moon");
}
theme(localStorage.theme === "dark");
$("#theme").onclick = () => {
  theme(document.documentElement.dataset.theme !== "dark");
  localStorage.theme = document.documentElement.dataset.theme;
};

function scanDetails(data) {
  const sys = data.system;
  const version = sys && [sys.product, sys.version, sys.version_extra].filter(Boolean).join(" ");
  const date = new Date(data.finished * 1000);
  $("#last").textContent = "Last scan: " + date.toLocaleString([], {month:"short", day:"numeric", hour:"numeric", minute:"2-digit"});
  if (sys) {
    $("#system").hidden = false;
    $("#system").textContent = version;
    if (sys.build) $("#system").append(Object.assign(document.createElement("span"), {textContent: ` (${sys.build})`}));
  }
  const timestamp = time => new Date(time * 1000).toLocaleString([], {dateStyle:"medium", timeStyle:"long"});
  const minutes = Math.floor(data.seconds / 60);
  const duration = `${minutes ? minutes + "m " : ""}${fmt(data.seconds % 60)}s`;
  $("#stats").innerHTML = `
    <div class="system-head">
      <span class="big-key">${icon("monitor")}</span>
      <div><strong>${esc(version || "Scanned system")}</strong>
        <small>${sys ? esc(sys.build ? `Build ${sys.build}` : "Build unavailable") : "Not recorded in this snapshot"}</small>
      </div>
      ${action("copy-scan", "copy", "Copy scan metadata as JSON")}
    </div>
    ${sys ? fields([
      ["Kernel", sys.kernel], ["Architecture", sys.architecture],
      ["Hardware model", sys.model], ["Processor", sys.processor]
    ]) : ""}
    <div class="scan-section"><strong>Scan details</strong>${fields([
      ...(data.started ? [["Started", timestamp(data.started)]] : []),
      ["Completed", timestamp(data.finished)], ["Duration", duration],
      ["Scan roots", data.roots.join("\n")], ["Files checked", fmt(data.files)],
      ["Binaries", fmt(data.binaries)], ["Reused", fmt(data.reused)],
      ["Unique keys", fmt(data.keys)], ["Unreadable", fmt(data.unreadable)],
      ["Offline", fmt(data.offline)], ["Signature errors", fmt(data.errors)]
    ])}</div>`;
  $("[data-action=copy-scan]").onclick = () => copy(JSON.stringify(data, null, 2));
}

async function init() {
  try {
    const data = await get("scan");
    scanDetails(data);
    for (const [id, options] of [["kind", data.kinds], ["arch", data.arches], ["status", data.statuses]]) {
      for (const value of options) $(`#${id}`).add(new Option(value, value));
    }
    load();
  } catch (e) {
    $("#rows").innerHTML = empty(e.message);
  }
}

function pagination(start, total, prefix) {
  const end = Math.min(start + pageSize, total);
  return `<span>${total ? `${fmt(start + 1)}–${fmt(end)} of ${fmt(total)}` : "0 results"}</span>
    <button class="square" data-page="${prefix}" data-offset="${start - pageSize}" aria-label="Previous page" ${start ? "" : "disabled"}>${icon("left")}</button>
    <button class="square" data-page="${prefix}" data-offset="${end}" aria-label="Next page" ${end >= total ? "disabled" : ""}>${icon("right")}</button>`;
}

function headings() {
  const cols = keys() ? [["name", "Entitlement"], ["count", "Binaries"]]
    : [["name", "Binary"], ["status", "Signature"], ["count", "Entitlements"]];
  $("#columns").innerHTML = cols.map(([id, label]) => `<button data-sort="${id}">${label}
    ${icon(id === sort ? (desc ? "desc" : "asc") : "sort")}</button>`).join("");
}

function rowMarkup(b, i) {
  const content = b.key !== undefined ?
    `<span class="key-name">${icon("key")}${esc(b.key)}</span><span class="num">${fmt(b.uses)}</span>` :
    `<span class="identity">${appIcon(b)}<span><strong>${esc(b.name)}</strong>
      <small>${esc(b.identifier || b.path)}</small></span></span>
      ${badge(b.status)}<span class="num">${fmt(b.entitlement_count)}</span>`;
  return `<button class="row" data-row="${i}" title="${esc(b.path || b.key)}">${content}${icon("right")}</button>`;
}

async function load(start = 0, selectId = null) {
  clearTimeout(inputTimer);
  listRequest?.abort();
  detailRequest?.abort();
  listRequest = new AbortController();
  offset = start;
  document.body.classList.remove("inspecting");
  $("#results").classList.toggle("keys", keys());
  $("#title").textContent = keys() ? "Entitlements" : "Binaries";
  $(".switch").hidden = keys();
  $("#constraint").hidden = !key;
  $("#constraint").innerHTML = key ? `<button data-action="unpin">${icon("key")}${esc(key)}${icon("close")}</button>` : "";
  headings();
  for (const el of $$(".tools select")) el.closest("label").classList.toggle("filtered", !!el.value);
  try {
    const data = await get(view, {...filters(), key, q: $("#query").value, sort, desc: +desc,
      has: +(!keys() && $("#has").checked), limit: pageSize, offset}, listRequest.signal);
    rows = data.items;
    $("#total").textContent = fmt(data.total);
    $("#rows").innerHTML = rows.length ? rows.map(rowMarkup).join("") : empty("No matches found", true);
    $("#rows").scrollTop = 0;
    $("#pager").innerHTML = pagination(offset, data.total, "main");
    current = -1;
    $("#detail").innerHTML = "";
    if (rows.length) {
      const idx = rows.findIndex(b => b.id === selectId);
      select(Math.max(idx, 0), idx >= 0);
    } else {
      $("#detail").innerHTML = empty("Select a result to inspect it");
    }
  } catch (e) {
    if (e.name !== "AbortError") $("#rows").innerHTML = empty(e.message, true);
  }
}

async function select(index, manual = true, start = 0) {
  if (!rows[index]) return;
  current = index;
  $$("[data-row]").forEach((el, i) => el.setAttribute("aria-pressed", i === index));
  if (manual) {
    document.body.classList.add("inspecting");
    if (!mobile()) $(`[data-row="${index}"]`).scrollIntoView({block:"nearest"});
  }
  detailRequest?.abort();
  detailRequest = new AbortController();
  const row = rows[current];
  try {
    if (keys()) {
      const data = await get("binaries", {...filters(), key: row.key, limit: pageSize, offset: start}, detailRequest.signal);
      $("#detail").innerHTML = `
        <div class="key-head"><span class="big-key">${icon("key")}</span><h2>${esc(row.key)}</h2>${action("copy-key", "copy", "Copy key")}</div>
        <div class="uses"><strong>Binaries with this entitlement</strong><span class="count">${fmt(data.total)}</span></div>
        <div class="scroll">${data.items.map((b, i) => `<button class="related" data-related="${start + i}" data-id="${b.id}">
          ${appIcon(b)}<span><strong>${esc(b.name)}</strong><small>${esc(b.identifier || b.path)}</small></span>
          ${badge(b.status)}${icon("right")}</button>`).join("")}</div>
        <div class="pager">${pagination(start, data.total, "related")}</div>`;
    } else {
      binary = await get("detail", {id: row.id}, detailRequest.signal);
      signature = binary.signatures.find(s => s.id === row.signature_id) || binary.signatures[0];
      tab = signature.error ? "Code signing" : "Entitlements";
      json = false;
      filter = key;
      inspect();
    }
  } catch (e) {
    if (e.name !== "AbortError") $("#detail").innerHTML = empty(e.message);
  }
}

function inspect() {
  const b = binary, s = signature, n = Object.keys(s.entitlements).length;
  const arch = b.signatures.length === 1 ? `<span class="tag">${icon("cpu")}${esc(s.arch)}</span>` :
    `<label class="select tag">${icon("cpu")}<select id="slice" aria-label="Inspect architecture">
      ${b.signatures.map(sig => `<option value="${sig.id}" ${sig.id === s.id ? "selected" : ""}>${esc(sig.arch)}</option>`).join("")}
    </select>${icon("down")}</label>`;
  $("#detail").innerHTML = `
    <div class="summary">
      <div class="identity">${appIcon(b)}<div><h2 title="${esc(b.name)}">${esc(b.name)}</h2>
        <small>${esc(s.identifier || b.kind)}</small></div></div>
      <div class="path">${icon("folder")}<span title="${esc(b.path)}">${esc(b.path)}</span>${action("copy-path","copy","Copy path")}</div>
      <div class="tags">${badge(s.status)}<span class="tag">${icon("box")}${esc(b.kind)}</span>${arch}</div>
    </div>
    <div class="tabs">${["Entitlements","Code signing","File info"].map((t,i) =>
      `<button data-tab="${t}" class="${tab === t ? "active" : ""}">${t}${i === 0 ? `<span class="count">${n}</span>` : ""}</button>`).join("")}</div>
    <div id="body"></div>`;
  if ($("#slice")) $("#slice").onchange = e => {
    signature = b.signatures.find(sig => sig.id === +e.target.value);
    inspect();
  };
  if (tab === "Code signing") {
    $("#body").innerHTML = `<div class="scroll info">
      ${s.error ? `<p class="error">${esc(s.error)}</p>` : ""}
      ${fields([["Signature",s.status],["Identifier",s.identifier],["Team ID",s.team],
        ["Authorities",s.authorities],["CDHash",s.cdhash],["Flags",s.flags]])}
      ${s.raw ? `<details><summary>Raw codesign output</summary><pre>${esc(s.raw)}</pre></details>` : ""}</div>`;
  } else if (tab === "File info") {
    $("#body").innerHTML = `<div class="scroll info">${fields([
      ["Executable",b.path.split("/").pop()],["Type",b.kind],["Path",b.path],["App bundle",b.app],
      ["Bundle ID",b.bundle_id],["App version",b.version],["Architectures",b.signatures.map(sig => sig.arch).join(", ")],
      ["Size",fmt(b.size)+" bytes"],["Modified",new Date(b.modified).toLocaleString()]
    ])}</div>`;
  } else {
    $("#body").innerHTML = `<div class="subtools">
      <label class="search">${icon("search")}<input type="search" id="filter" placeholder="Filter entitlements…" aria-label="Filter entitlements"></label>
      ${action("json",json ? "list" : "code",json ? "Show list" : "Show JSON")}
      ${action("copy-json","copy","Copy entitlements as JSON")}</div>
      <div class="scroll" id="values"></div>`;
    $("#filter").value = filter;
    $("#filter").oninput = () => {
      filter = $("#filter").value;
      showValues();
    };
    showValues();
  }
}

function showValues() {
  const q = filter.trim().toLowerCase();
  const entries = Object.entries(signature.entitlements).filter(([k, v]) =>
    !q || `${k} ${JSON.stringify(v)}`.toLowerCase().includes(q));
  let html = "";
  if (signature.error) html = empty("Could not read entitlements. See Code signing.");
  else if (!entries.length) html = empty(q ? "No matching entitlements" : "No entitlements for this architecture");
  else if (json) html = `<pre>${esc(JSON.stringify(Object.fromEntries(entries), null, 2))}</pre>`;
  else html = entries.map(([k, v]) => {
    const complex = v !== null && typeof v === "object";
    const val = complex ? `<details><summary>${Array.isArray(v) ? "Array" : "Dict"} [${Object.keys(v).length}] ${icon("down")}</summary>
      <pre>${esc(JSON.stringify(v, null, 2))}</pre></details>` : `<span class="value ${typeof v}">${esc(String(v))}</span>`;
    return `<div class="entry"><button data-key="${esc(k)}" title="Find binaries with this entitlement">${esc(k)}</button>${val}</div>`;
  }).join("");
  $("#values").innerHTML = html;
}

function changeView(next, pinned = "", id = null, start = 0) {
  view = next;
  key = pinned;
  $("#query").value = "";
  $("#query").placeholder = keys() ? "Search entitlement keys…" : "Search binaries, paths, entitlements, team IDs…";
  $("#has").checked = false;
  sort = keys() ? "count" : "";
  desc = keys();
  $$("[data-view]").forEach(el => el.classList.toggle("active", el.dataset.view === view));
  load(start, id);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    $("#toast").textContent = "Copied to clipboard";
  } catch {
    $("#toast").textContent = "Clipboard unavailable";
  }
  $("#toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("#toast").hidden = true, 1800);
}

document.addEventListener("click", e => {
  if (!e.target.closest("#scan")) $("#scan").open = false;
  const d = e.target.closest("button")?.dataset;
  if (!d) return;
  if (d.view) changeView(d.view);
  if (d.row !== undefined) select(+d.row);
  if (d.related !== undefined) changeView("binaries", rows[current].key, +d.id, Math.floor(+d.related / pageSize) * pageSize);
  if (d.key) changeView("binaries", d.key);
  if (d.tab) { tab = d.tab; inspect(); }
  if (d.sort) {
    desc = sort === d.sort ? !desc : d.sort === "count";
    sort = d.sort;
    load();
  }
  if (d.page === "main") load(+d.offset);
  if (d.page === "related") select(current, true, +d.offset);
  switch (d.action) {
    case "json": json = !json; inspect(); break;
    case "copy-json": copy(JSON.stringify(signature.entitlements, null, 2)); break;
    case "copy-path": copy(binary.path); break;
    case "copy-key": copy(rows[current].key); break;
    case "unpin": key = ""; load(); break;
    case "reset":
      $$(".tools select").forEach(el => el.value = "");
      changeView(view);
      break;
  }
});
$("#back").onclick = () => document.body.classList.remove("inspecting");
$("#query").oninput = () => {
  clearTimeout(inputTimer);
  inputTimer = setTimeout(() => load(), 200);
};
$$(".tools select, #has").forEach(el => el.onchange = () => load());
document.addEventListener("keydown", e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    document.body.classList.remove("inspecting");
    $("#query").focus();
    $("#query").select();
  }
  if (e.key === "Escape") {
    $("#scan").open = false;
    if (e.target.tagName !== "INPUT") $("#back").click();
  }
  if (e.target.closest("#rows") && ["ArrowUp","ArrowDown"].includes(e.key)) {
    e.preventDefault();
    select(current + (e.key === "ArrowUp" ? -1 : 1));
    $(`[data-row="${current}"]`)?.focus();
  }
});
init();
