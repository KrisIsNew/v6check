"use strict";

const form = document.getElementById("form");
const input = document.getElementById("domain");
const button = form.querySelector("button");
const message = document.getElementById("message");
const result = document.getElementById("result");

const STATUS_TEXT = { pass: "ready", partial: "partly", fail: "not ready", none: "not applicable" };
const PROBE_TEXT = {
  open: "open",
  refused: "refused",
  timeout: "timed out",
  unreachable: "unreachable",
  skipped: "not a public address, not tested",
};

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

function section(title, status, rows, note) {
  const fragment = document.createDocumentFragment();
  const heading = el("h2", title);
  heading.append(el("span", STATUS_TEXT[status], "status " + status));
  const list = el("ul");
  list.append(...rows);
  fragment.append(heading, list);
  if (note) fragment.append(el("p", note, "note"));
  return fragment;
}

function hostRows(hosts) {
  return hosts.map((h) => row(h.host, h.aaaa.length ? h.aaaa.join(", ") : "no AAAA"));
}

function render(report) {
  result.replaceChildren();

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
  result.append(section("Website", report.web.status, web, webNote));

  const dnsNote = report.dns.zone ? "Zone: " + report.dns.zone : "No name servers found.";
  result.append(section("Name servers", report.dns.status, hostRows(report.dns.nameservers), dnsNote));

  const mailNote = report.mail.mx.length ? "" : "No MX records; mail is left out of the score.";
  result.append(section("Mail", report.mail.status, hostRows(report.mail.mx), mailNote));

  result.hidden = false;
}

function say(text, isError) {
  message.textContent = text;
  message.className = isError ? "error" : "";
}

async function run(domain) {
  button.disabled = true;
  result.hidden = true;
  say("Checking " + domain + ".");
  try {
    const response = await fetch("/api/v1/check?domain=" + encodeURIComponent(domain));
    const body = await response.json();
    if (!response.ok) {
      say(body.error || "Check failed.", true);
      return;
    }
    say("");
    render(body);
  } catch {
    say("Service unreachable.", true);
  } finally {
    button.disabled = false;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const domain = input.value.trim();
  if (!domain) return;
  history.replaceState(null, "", "?domain=" + encodeURIComponent(domain));
  run(domain);
});

const preset = new URLSearchParams(location.search).get("domain");
if (preset) {
  input.value = preset;
  run(preset);
}
