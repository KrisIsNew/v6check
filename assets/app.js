"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function row(left, right) {
  const li = el("li");
  li.append(el("span", left), el("span", right));
  return li;
}

function section(title, status, rows, notes) {
  const fragment = document.createDocumentFragment();
  const heading = el("h2", title);
  if (status) heading.append(el("span", status, "status"));
  const list = el("ul");
  list.append(...rows);
  fragment.append(heading, list);
  for (const note of notes || []) {
    if (note) fragment.append(typeof note === "string" ? el("p", note, "note") : note);
  }
  return fragment;
}

async function getJson(url, timeoutMs) {
  const started = performance.now();
  const response = await fetch(url, { signal: AbortSignal.timeout(timeoutMs || 15000) });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || "Request failed.");
  body.millis = Math.round(performance.now() - started);
  return body;
}

const configuration = getJson("/api/v1/config");

/* ---- views ---- */

const VIEWS = ["connection", "domain", "address"];

function show(view) {
  for (const name of VIEWS) $(name).hidden = name !== view;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.dataset.view === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
}

function currentView() {
  const name = location.hash.slice(1);
  return VIEWS.includes(name) ? name : "connection";
}

/* ---- address ---- */

const KIND_TEXT = {
  global: "global unicast",
  unspecified: "unspecified",
  loopback: "loopback",
  link_local: "link-local",
  private: "private (RFC 1918)",
  carrier_nat: "shared space behind carrier-grade NAT",
  unique_local: "unique local (private)",
  site_local: "site-local (deprecated)",
  multicast: "multicast",
  documentation: "reserved for documentation",
  benchmarking: "reserved for benchmarking",
  ipv4_mapped: "IPv4-mapped",
  nat64: "NAT64",
  six_to_four: "6to4",
  teredo: "Teredo",
  orchid: "ORCHID (not routable)",
  discard: "discard-only",
  reserved: "reserved",
};

const IID_TEXT = {
  eui64: "EUI-64, built from the hardware address",
  manual: "set by hand or by a server pool",
  opaque: "random or otherwise opaque",
};

function addressRows(info) {
  const rows = [row("Address", info.address), row("Kind", KIND_TEXT[info.kind] || info.kind)];
  rows.push(row("Routable on the Internet", info.public ? "yes" : "no"));
  if (info.expanded) rows.push(row("Expanded", info.expanded));
  rows.push(row(info.family === "ipv6" ? "Enclosing /48" : "Enclosing /24", info.enclosing_prefix));
  if (info.embedded_ipv4) rows.push(row("IPv4 address inside", info.embedded_ipv4));
  if (info.interface_id) rows.push(row("Interface identifier", IID_TEXT[info.interface_id]));
  if (info.mac) rows.push(row("Hardware address", info.mac));
  rows.push(row("Reverse DNS name", info.reverse_name));
  return rows;
}

async function explainAddress(text) {
  const message = $("address-message");
  const result = $("address-result");
  result.replaceChildren();
  try {
    const info = await getJson("/api/v1/address?ip=" + encodeURIComponent(text));
    message.textContent = "";
    const note = info.mac ? "Every network this device joins sees the same last 64 bits. Privacy extensions (RFC 8981) avoid that." : "";
    result.append(section(info.family === "ipv6" ? "IPv6 address" : "IPv4 address", "", addressRows(info), [note]));
  } catch (error) {
    message.textContent = error.name === "TimeoutError" ? "Service unreachable." : error.message;
  }
}

$("address-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const text = $("address-input").value.trim();
  if (!text) return;
  history.replaceState(null, "", "?ip=" + encodeURIComponent(text) + "#address");
  explainAddress(text);
});

/* ---- connection ---- */

function explainLink(address) {
  const note = el("p", undefined, "note");
  const link = el("a", "Explain this address");
  link.href = "?ip=" + encodeURIComponent(address) + "#address";
  note.append(link);
  return note;
}

function protocolSection(title, outcome) {
  if (!outcome) return section(title, "not tested", [], ["This server has no single-protocol host name configured."]);
  if (outcome.error) return section(title, "no connection", [], []);

  const rows = [row("Address", outcome.address)];
  if (outcome.kind !== "global") rows.push(row("Kind", KIND_TEXT[outcome.kind] || outcome.kind));
  if (outcome.network) {
    rows.push(row("Network", "AS" + outcome.network.asn + (outcome.network.name ? " " + outcome.network.name : "")));
    if (outcome.network.prefix) rows.push(row("Announced prefix", outcome.network.prefix));
  }
  if (outcome.ptr) rows.push(row("Reverse DNS", outcome.ptr));
  if (outcome.interface_id) rows.push(row("Interface identifier", IID_TEXT[outcome.interface_id]));
  rows.push(row("Round trip", outcome.millis + " ms"));

  const notes = [];
  if (outcome.tunnel) notes.push("Probably not native. " + outcome.tunnel + ".");
  if (outcome.mac) notes.push("Your address contains your hardware address (" + outcome.mac + "), so this device is recognisable on every network it joins. Turn on IPv6 privacy extensions.");
  notes.push(explainLink(outcome.address));
  return section(title, "works", rows, notes);
}

function verdict(byDefault, v4, v6, separate) {
  if (!separate) {
    return byDefault.family === "ipv6"
      ? ["You reached this page over IPv6", "IPv6 works and your browser used it. IPv4 was not tested separately."]
      : ["You reached this page over IPv4", "That alone does not say whether you have IPv6; this server has no IPv6-only host name configured to test it."];
  }
  const has4 = v4 && !v4.error;
  const has6 = v6 && !v6.error;
  if (has6 && has4) {
    return byDefault.family === "ipv6"
      ? ["Dual stack, IPv6 preferred", "Both protocols work and your browser picks IPv6 when it has the choice. Nothing to fix."]
      : ["Dual stack, but IPv4 preferred", "IPv6 works, yet your browser chose IPv4 for a name that offers both. Usually a slow or tunnelled IPv6 path."];
  }
  if (has6) return ["IPv6 only", "No direct IPv4. Sites without IPv6 reach you through NAT64 or not at all."];
  if (has4) return ["IPv4 only", "No IPv6 connectivity. Sites that are IPv6-only are out of reach."];
  return ["No answer over either protocol", "The single-protocol tests both failed; a content blocker may be stopping them."];
}

async function attempt(url) {
  try {
    return await getJson(url, 6000);
  } catch (error) {
    return { error: true };
  }
}

async function testConnection() {
  const title = $("connection-title");
  const summary = $("connection-summary");
  const result = $("connection-result");
  const again = $("connection-again");
  again.disabled = true;
  result.replaceChildren();
  title.textContent = "Testing your connection";
  summary.textContent = "Asking this server over each protocol in turn.";
  try {
    const config = await configuration;
    const hostUrl = (host) => location.protocol + "//" + host + "/api/v1/whoami";
    const [byDefault, v4, v6] = await Promise.all([
      getJson("/api/v1/whoami"),
      config.ipv4_host ? attempt(hostUrl(config.ipv4_host)) : null,
      config.ipv6_host ? attempt(hostUrl(config.ipv6_host)) : null,
    ]);
    const separate = Boolean(config.ipv4_host && config.ipv6_host);
    const [headline, explanation] = verdict(byDefault, v4, v6, separate);
    title.textContent = headline;
    summary.textContent = explanation;
    if (separate) {
      result.append(protocolSection("IPv6", v6), protocolSection("IPv4", v4));
    } else {
      result.append(protocolSection(byDefault.family === "ipv6" ? "IPv6" : "IPv4", byDefault));
    }
  } catch (error) {
    title.textContent = "Test failed";
    summary.textContent = error.name === "TimeoutError" ? "Service unreachable." : error.message;
  } finally {
    again.disabled = false;
  }
}

$("connection-again").addEventListener("click", testConnection);

/* ---- domain ---- */

const STATUS_TEXT = { pass: "ready", partial: "partly", fail: "not ready", none: "not applicable" };
const PROBE_TEXT = {
  open: "open",
  refused: "refused",
  timeout: "timed out",
  unreachable: "unreachable",
  skipped: "not a public address, not tested",
};

function hostRows(hosts) {
  return hosts.map((h) => row(h.host, h.aaaa.length ? h.aaaa.join(", ") : "no AAAA"));
}

function renderReport(report) {
  const result = $("domain-result");
  const summary = el("div", undefined, "summary");
  summary.append(el("span", report.grade, "grade"), el("span", report.score + " / 100 for " + report.domain, "score"));
  result.append(summary);

  const web = [
    row("AAAA", report.web.aaaa.length ? report.web.aaaa.join(", ") : "none"),
    row("A", report.web.a.length ? report.web.a.join(", ") : "none"),
    ...report.web.probes.map((p) =>
      row("[" + p.address + "]:" + p.port, PROBE_TEXT[p.status] + (p.millis === null ? "" : ", " + p.millis + " ms"))),
  ];
  const webNote = report.prober_has_ipv6 ? "" : "This checker has no IPv6 route, so reachability was not tested.";
  result.append(section("Website", STATUS_TEXT[report.web.status], web, [webNote]));

  const dnsNote = report.dns.zone ? "Zone: " + report.dns.zone : "No name servers found.";
  result.append(section("Name servers", STATUS_TEXT[report.dns.status], hostRows(report.dns.nameservers), [dnsNote]));

  const mailNote = report.mail.mx.length ? "" : "No MX records; mail is left out of the score.";
  result.append(section("Mail", STATUS_TEXT[report.mail.status], hostRows(report.mail.mx), [mailNote]));
}

async function checkDomain(domain) {
  const message = $("domain-message");
  const button = $("domain-form").querySelector("button");
  button.disabled = true;
  $("domain-result").replaceChildren();
  message.textContent = "Checking " + domain + ".";
  try {
    const report = await getJson("/api/v1/check?domain=" + encodeURIComponent(domain));
    message.textContent = "";
    renderReport(report);
  } catch (error) {
    message.textContent = error.name === "TimeoutError" ? "Service unreachable." : error.message;
  } finally {
    button.disabled = false;
  }
}

$("domain-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const domain = $("domain-input").value.trim();
  if (!domain) return;
  history.replaceState(null, "", "?domain=" + encodeURIComponent(domain) + "#domain");
  checkDomain(domain);
});

/* ---- start ---- */

let connectionTested = false;

function route() {
  const view = currentView();
  show(view);
  if (view === "connection" && !connectionTested) {
    connectionTested = true;
    testConnection();
  }
}

for (const host of document.querySelectorAll(".host")) host.textContent = location.host;

// Link the footer to the exact commit this instance was built from.
configuration.then((config) => {
  if (!/^[0-9a-f]{7,40}$/.test(config.commit || "")) return;
  const link = el("a", config.commit.slice(0, 7));
  link.href = "https://github.com/KrisIsNew/v6check/commit/" + config.commit;
  $("build").append(", this instance runs build ", link);
}).catch(() => {});

const query = new URLSearchParams(location.search);
if (query.get("domain")) {
  if (!location.hash) history.replaceState(null, "", location.search + "#domain");
  $("domain-input").value = query.get("domain");
  checkDomain(query.get("domain"));
}
if (query.get("ip")) {
  if (!location.hash) history.replaceState(null, "", location.search + "#address");
  $("address-input").value = query.get("ip");
  explainAddress(query.get("ip"));
}

window.addEventListener("hashchange", route);
route();
