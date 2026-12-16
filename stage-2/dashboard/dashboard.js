"use strict";

const tokenInput = document.getElementById("token");
const refresh = document.getElementById("refresh");
const ecosystem = document.getElementById("ecosystem");
const fleet = document.getElementById("fleet");
const rows = document.getElementById("rows");
const error = document.getElementById("error");
const loading = document.getElementById("loading");
const tableNote = document.getElementById("table-note");
const summaryKeys = {
  day: "day",
  "open-exposures": "open_exposures",
  overdue: "overdue",
  "exploited-open": "exploited_open",
  risk: "risk",
};
let activeToken = null;
let pending = null;
const tokenEncoder = new TextEncoder();

async function read(path, token, signal) {
  // Fetch accepts header bytes represented as a string with one code unit per byte.
  const tokenBytes = Array.from(tokenEncoder.encode(token), byte => String.fromCharCode(byte)).join("");
  const headers = { Authorization: `Bearer ${tokenBytes}` };
  if (/[\x00-\x1f\x7f]| $/.test(tokenBytes)) {
    // Fetch normalizes terminal spaces and cannot send all control bytes literally.
    headers.Authorization = `Bearer ${btoa(tokenBytes)}`;
    headers["X-Exposure-Token-Encoding"] = "base64";
  }
  const response = await fetch(path, {
    headers,
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new Error(
    response.status === 401 || response.status === 403
      ? "Enter a valid operations token."
      : "The fleet could not be loaded. Try again."
  );
  // Keep exact decimal values even when an API integer exceeds JavaScript's safe range.
  const raw = await response.text();
  return JSON.parse(raw.replace(/"(?:[^"\\]|\\.)*"|-?[0-9]+/g, part =>
    part.startsWith('"') ? part : `"${part}"`
  ));
}

function draw(summary, page) {
  for (const [name, key] of Object.entries(summaryKeys)) {
    document.querySelector(`[data-testid="summary-${name}"]`).textContent = summary[key];
  }
  const batch = document.createDocumentFragment();
  for (const exposure of page.exposures) {
    const testId = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    const row = document.createElement("tr");
    row.dataset.testid = testId;
    row.insertCell().textContent = exposure.deployment_id;
    row.insertCell().textContent = exposure.advisory_id;
    const values = {
      package: `${exposure.ecosystem} ${exposure.package}`,
      version: exposure.version,
      due: exposure.fix_by,
      state,
    };
    for (const [field, value] of Object.entries(values)) {
      const cell = row.insertCell();
      cell.dataset.testid = `${testId}-${field}`;
      if (field === "state") {
        const badge = document.createElement("span");
        badge.classList.add("state", state);
        badge.textContent = value;
        cell.appendChild(badge);
      } else {
        cell.textContent = value;
      }
    }
    batch.appendChild(row);
  }
  rows.replaceChildren(batch);
  tableNote.hidden = page.exposures.length !== 0 && !page.has_more;
  tableNote.textContent = page.exposures.length === 0
    ? "No open exposures match this filter."
    : "Showing the first 50 exposures.";
}

async function showFleet(token, opening = false) {
  pending?.abort();
  const request = new AbortController();
  pending = request;
  const filter = new URLSearchParams({ limit: "50" });
  if (ecosystem.value) filter.set("ecosystem", ecosystem.value);
  error.hidden = true;
  loading.hidden = false;
  if (opening) fleet.hidden = true;
  refresh.disabled = true;
  try {
    const [summary, exposures] = await Promise.all([
      read("/summary", token, request.signal),
      read(`/exposures?${filter}`, token, request.signal),
    ]);
    if (pending !== request) return;
    draw(summary, exposures);
    activeToken = token;
    fleet.hidden = false;
  } catch (failure) {
    if (pending !== request) return;
    activeToken = null;
    fleet.hidden = true;
    rows.replaceChildren();
    error.textContent = failure instanceof TypeError ? "The fleet could not be loaded. Try again." : failure.message;
    error.hidden = false;
  } finally {
    if (pending === request) {
      loading.hidden = true;
      refresh.disabled = activeToken === null;
    }
  }
}

document.getElementById("access").addEventListener("submit", event => {
  event.preventDefault();
  showFleet(tokenInput.value, true);
});
refresh.addEventListener("click", () => {
  if (activeToken !== null) showFleet(activeToken);
});
ecosystem.addEventListener("change", () => {
  if (activeToken !== null) showFleet(activeToken);
});
