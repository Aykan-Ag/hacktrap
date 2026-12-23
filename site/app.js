"use strict";
// Reads data.json every minute and draws the page. It never sees an IP address:
// the server removes them before the file is published.

const REFRESH = 60_000;          // milliseconds between two updates
const ARC_EVERY = 1100;          // milliseconds between two lines on the map
const $ = id => document.getElementById(id);
const number = new Intl.NumberFormat("en-US");
const regionNames = new Intl.DisplayNames(["en"], { type: "region" });
const state = { data: null, trap: "all", paused: false, next: 0, replayTimer: 0 };

const home = [Number(document.body.dataset.lon), Number(document.body.dataset.lat)];
// Fit to the inhabited part of the world, so Antarctica does not waste space.
const projection = d3.geoNaturalEarth1().rotate([-10, 0]).fitExtent([[60, 6], [940, 494]],
  { type: "MultiPoint", coordinates: [[-160, 60], [-125, 45], [178, -40], [180, 62], [0, 78], [-70, -55], [150, -44]] });
const map = d3.select("#map");
const layers = Object.fromEntries(["land", "spots", "arcs", "home"].map(n => [n, map.append("g")]));

// All text goes in with textContent, never as HTML. Attackers write part of it.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function country(code) {
  if (!/^[A-Z]{2}$/.test(code)) return "Unknown country";
  try { return regionNames.of(code); } catch { return code; }
}
function ago(time) {
  const minutes = Math.max(0, Math.round((Date.now() - new Date(time)) / 60_000));
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
}
const shown = row => state.trap === "all" ? row.ssh + row.ai : row[state.trap];
const matches = visit => state.trap === "all" || visit.trap === state.trap;

function tooltip(selection, text) {
  const tip = $("tip");
  const place = (x, y) => {
    tip.style.left = Math.min(x + 14, innerWidth - tip.offsetWidth - 8) + "px";
    tip.style.top = Math.min(y + 14, innerHeight - tip.offsetHeight - 8) + "px";
  };
  selection
    .on("pointerenter", (e, d) => { tip.textContent = text(d); tip.hidden = false; place(e.clientX, e.clientY); })
    .on("pointermove", e => place(e.clientX, e.clientY))
    .on("focus", (e, d) => {
      const box = e.target.getBoundingClientRect();
      tip.textContent = text(d); tip.hidden = false; place(box.left, box.top);
    })
    .on("pointerleave blur", () => { tip.hidden = true; });
}

// --- map ---------------------------------------------------------------------
async function drawLand() {
  const answer = await fetch("https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json",
    { integrity: "sha256-JRbJFYZ8e68Y3exyeuxGwxVUGgfPs9eaZVmwXV6U7ug=" });
  const world = await answer.json();
  const shapes = topojson.feature(world, world.objects.countries).features
    .filter(f => f.properties.name !== "Antarctica");
  layers.land.selectAll("path").data(shapes).join("path").attr("class", "land").attr("d", d3.geoPath(projection));
  const [x, y] = projection(home);
  layers.home.append("circle").attr("class", "home").attr("cx", x).attr("cy", y).attr("r", 6);
  layers.home.append("text").attr("class", "home-label").attr("x", x + 10).attr("y", y + 5).text("The traps");
}

function drawSpots() {
  const rows = state.data.countries.filter(r => COUNTRY_POINTS[r.country] && shown(r) > 0);
  const size = d3.scaleSqrt([0, d3.max(rows, shown) || 1], [0, 26]);
  const spots = layers.spots.selectAll("circle").data(rows, r => r.country).join("circle")
    .attr("class", `spot ${state.trap}`).attr("tabindex", 0)
    .attr("cx", r => projection(COUNTRY_POINTS[r.country])[0])
    .attr("cy", r => projection(COUNTRY_POINTS[r.country])[1])
    .attr("r", r => Math.max(4, size(shown(r))));
  spots.attr("aria-label", r => `${country(r.country)}: ${shown(r)} attacks`);
  spots.sort((a, b) => shown(b) - shown(a));
  tooltip(spots, r => `${country(r.country)}\nLinux server: ${number.format(r.ssh)}\nAI server: ${number.format(r.ai)}`);
}

function drawArc(visit) {
  const from = COUNTRY_POINTS[visit.country];
  if (!from) return;
  const [x1, y1] = projection(from), [x2, y2] = projection(home);
  const lift = Math.min(150, Math.hypot(x2 - x1, y2 - y1) * 0.35);
  const path = layers.arcs.append("path").attr("class", `arc ${visit.trap}`)
    .attr("d", `M${x1},${y1}Q${(x1 + x2) / 2},${Math.min(y1, y2) - lift} ${x2},${y2}`);
  const length = path.node().getTotalLength();
  path.attr("stroke-dasharray", `${length} ${length}`).attr("stroke-dashoffset", length)
    .transition().duration(1400).ease(d3.easeCubicOut).attr("stroke-dashoffset", 0)
    .transition().duration(1400).style("opacity", 0).remove();
}

// Goes through the newest attacks again and again, newest first.
function nextArc() {
  if (state.paused || document.hidden || !state.data) return;
  const visits = state.data.recent.filter(v => matches(v) && v.level === "attack");
  if (!visits.length) return;
  const visit = visits[state.next++ % visits.length];
  drawArc(visit);
  for (const row of $("feed").rows) row.classList.toggle("now", row.dataset.id === visit.id);
}

// --- lists and tables --------------------------------------------------------
const trapName = trap => trap === "ssh" ? "Linux server" : "AI server";

function table(id, head, rows) {
  const isNumber = i => rows.length > 0 && typeof rows[0][i] === "number";
  const thead = el("thead"), top = el("tr"), body = el("tbody");
  head.forEach((title, i) => {
    const cell = el("th", undefined, isNumber(i) ? "num" : "");
    cell.append(el("div", title, "cds--table-header-label"));
    top.append(cell);
  });
  for (const cells of rows) {
    const row = el("tr");
    cells.forEach((c, i) => {
      const cell = el("td", undefined, isNumber(i) ? "num" : "");
      cell.append(typeof c === "number" ? number.format(c) : c);
      row.append(cell);
    });
    body.append(row);
  }
  thead.append(top);
  $(id).replaceChildren(thead, body);
}

function drawFeed() {
  const visits = state.data.recent.filter(matches);
  const tag = v => el("span", v.level === "attack" ? "Attack" : "Scan",
    `cds--tag cds--tag--sm cds--tag--${v.level === "attack" ? "red" : "gray"}`);
  table("feed", ["Time", "Type", "Trap", "Country", "What happened"],
    visits.map(v => [ago(v.time), tag(v), trapName(v.trap), country(v.country), v.what]));
  [...$("feed").tBodies[0].rows].forEach((row, i) => { row.dataset.id = visits[i].id; });
}

function bars(id, rows) {
  const top = Math.max(1, ...rows.map(r => r.n));
  $(id).replaceChildren(...(rows.length ? rows.map(r => {
    const item = el("li"), track = el("span", undefined, "track"), bar = el("span", undefined, "bar");
    bar.style.width = `${82 * r.n / top}%`;
    track.append(bar, el("span", number.format(r.n)));
    item.append(el("span", r.text, "text"), track);
    return item;
  }) : [el("li", "Nothing recorded yet.", "empty")]));
}

function drawDaily() {
  const rows = state.data.daily, svg = d3.select("#daily");
  svg.selectAll("*").remove();
  if (!rows.length) return;
  const x = d3.scaleBand(rows.map(r => r.day), [44, 600]).paddingInner(0.3).paddingOuter(0.15);
  const y = d3.scaleLinear([0, d3.max(rows, shown) || 1], [306, 10]).nice(5);
  const width = Math.min(24, x.bandwidth());
  for (const tick of y.ticks(5).filter(Number.isInteger)) {
    svg.append("line").attr("class", tick ? "grid" : "axis").attr("x1", 44).attr("x2", 600).attr("y1", y(tick)).attr("y2", y(tick));
    svg.append("text").attr("x", 36).attr("y", y(tick) + 4).attr("text-anchor", "end").text(number.format(tick));
  }
  const every = Math.ceil(rows.length / 8);
  rows.forEach((r, i) => {
    const left = x(r.day) + (x.bandwidth() - width) / 2;
    let base = 0;
    ["ssh", "ai"].filter(t => r[t] && (state.trap === "all" || state.trap === t)).forEach((trap, k) => {
      const bottom = y(base) - (k ? 2 : 0), top = Math.min(bottom - 1, y(base + r[trap]));
      svg.append("rect").attr("class", trap).attr("x", left).attr("y", top).attr("width", width).attr("height", bottom - top);
      base += r[trap];
    });
    if (i % every === 0) svg.append("text").attr("x", left + width / 2).attr("y", 328).attr("text-anchor", "middle")
      .text(d3.utcFormat("%b %-d")(new Date(r.day)));
  });
  tooltip(svg.selectAll(".hit").data(rows).join("rect").attr("class", "hit").attr("tabindex", 0)
    .attr("x", r => x(r.day)).attr("y", 8).attr("width", x.bandwidth()).attr("height", 298)
    .attr("aria-label", r => `${r.day}: Linux server ${r.ssh}, AI server ${r.ai}`),
  r => `${r.day}\nLinux server: ${number.format(r.ssh)}\nAI server: ${number.format(r.ai)}`);
  table("daily-table", ["Day", "Linux server", "AI server"], rows.map(r => [r.day, r.ssh, r.ai]));
}

// --- replay ------------------------------------------------------------------
function play(replay, row) {
  clearTimeout(state.replayTimer);
  for (const r of $("replay-list").rows) r.classList.toggle("now", r === row);
  $("replay-title").textContent = `Visitor ${replay.who}, ${country(replay.country)}, ${new Date(replay.time).toLocaleString("en-US")}`;
  const screen = $("replay-screen"), box = screen.parentElement;
  const prompt = replay.trap === "ssh" ? "$ " : "> ";
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (calm) { screen.textContent = replay.steps.map(s => prompt + s.text).join("\n"); return; }
  screen.textContent = prompt;
  let step = 0, letter = 0;
  const type = () => {
    const text = replay.steps[step].text;
    screen.textContent += text[letter++] ?? "";
    box.scrollTop = box.scrollHeight;
    if (letter < text.length) { state.replayTimer = setTimeout(type, 28); return; }
    step += 1; letter = 0;
    if (step === replay.steps.length) { screen.textContent += "\n[session ended]"; box.scrollTop = box.scrollHeight; return; }
    state.replayTimer = setTimeout(() => { screen.textContent += "\n" + prompt; type(); }, replay.steps[step].wait * 1000);
  };
  state.replayTimer = setTimeout(type, 500);
}
function drawReplays() {
  const list = state.data.replays;
  $("replay-section").hidden = !list.length;
  const key = JSON.stringify(list.map(r => r.who + r.time));
  if (key === state.replayKey) return;            // do not restart a running replay
  state.replayKey = key;
  $("replay-list").replaceChildren(...list.map(r => {
    const row = el("tr"), last = el("td"), button = el("button", "Play", "cds--btn cds--btn--ghost cds--btn--sm");
    button.setAttribute("aria-label", `Play session from ${country(r.country)}, ${r.steps.length} steps`);
    button.addEventListener("click", () => play(r, row));
    last.append(button);
    row.append(el("td", trapName(r.trap)), el("td", country(r.country)), el("td", String(r.steps.length)), last);
    return row;
  }));
  if (list.length) play(list[0], $("replay-list").rows[0]);
}

// --- everything together -----------------------------------------------------
const AI_KINDS = { look: "Only looked around", use: "Tried to use the AI for free", change: "Tried to add, copy or delete models", exploit: "Tried a known exploit" };

function draw() {
  const d = state.data, one = state.trap === "all" ? null : d[state.trap];
  $("test-banner").hidden = !d.test_data;
  $("n-attacks").textContent = number.format(one ? one.attacks : d.totals.attacks);
  $("n-ips").textContent = number.format(one ? one.attack_ips : d.totals.attack_ips);
  $("n-days").textContent = number.format(Math.floor(d.days));
  $("n-both").textContent = number.format(d.totals.both_traps);
  $("updated").textContent = `Lines repeat the latest attacks. Data from ${ago(d.generated)}.`;
  document.querySelectorAll("[data-for]").forEach(s => { s.hidden = state.trap !== "all" && s.dataset.for !== state.trap; });
  drawSpots(); drawFeed(); drawDaily(); drawReplays();
  bars("passwords", d.passwords);
  bars("commands", d.commands);
  bars("ai-kinds", Object.keys(AI_KINDS).filter(k => d.ai_kinds[k]).map(k => ({ text: AI_KINDS[k], n: d.ai_kinds[k] })));
  bars("techniques", d.techniques.filter(t => state.trap === "all" || t.id.startsWith("AML") === (state.trap === "ai"))
    .slice(0, 12).map(t => ({ text: `${t.id}  ${t.name}`, n: t.n })));
  table("groups", ["Trap", "Software", "IP addresses", "Attacks", "Countries"],
    d.groups.filter(matches).map(g => [trapName(g.trap), g.client, g.ips, g.visits, g.countries]));
  table("countries", ["Country", "Linux server", "AI server", "IP addresses"],
    d.countries.filter(r => shown(r) > 0).map(r => [country(r.country), r.ssh, r.ai, r.ips]));
}

async function refresh() {
  try {
    const answer = await fetch(document.body.dataset.source, { cache: "no-cache" });
    if (!answer.ok) throw new Error(`status ${answer.status}`);
    state.data = await answer.json();
    $("error").hidden = true;
    draw();
  } catch (error) {
    console.error(error);
    $("error").hidden = false;
  }
}

for (const button of document.querySelectorAll("[data-trap]")) {
  button.addEventListener("click", () => {
    state.trap = button.dataset.trap;
    state.next = 0;
    layers.arcs.selectAll("*").interrupt().remove();
    document.querySelectorAll("[data-trap]").forEach(b => {
      b.setAttribute("aria-pressed", String(b === button));
      b.classList.toggle("cds--content-switcher--selected", b === button);
    });
    if (state.data) draw();
  });
}
$("pause").addEventListener("click", () => {
  state.paused = !state.paused;
  $("pause").setAttribute("aria-pressed", String(state.paused));
  $("pause").textContent = state.paused ? "Play" : "Pause";
});
drawLand().catch(error => console.error("map shapes missing", error));
refresh();
setInterval(refresh, REFRESH);
setInterval(nextArc, ARC_EVERY);
