async function getJson(url) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${url} failed`);
  }
  return response.json();
}

async function getOptionalJson(url, fallback) {
  const response = await fetch(url);
  if (!response.ok) {
    return fallback;
  }
  return response.json();
}

function text(value) {
  return value === null || value === undefined || value === "" ? "none" : value;
}

function renderEvidence(items) {
  const target = document.getElementById("evidence-list");
  if (!items.length) {
    target.innerHTML = '<div class="item muted">No evidence uploaded yet.</div>';
    return;
  }
  target.innerHTML = items.map((item) => `
    <div class="row">
      <div>
        <strong>${text(item.filename)}</strong>
        <div class="muted">${text(item.id)}</div>
      </div>
      <span class="muted">${text(item.status)}</span>
    </div>
  `).join("");
}

function renderStack(id, items, empty) {
  const target = document.getElementById(id);
  if (!items.length) {
    target.innerHTML = `<div class="item muted">${empty}</div>`;
    return;
  }
  target.innerHTML = items.map((item) => `
    <div class="item">
      <strong>${text(item.name || item.message)}</strong>
      <div class="muted">${text(item.severity || item.level || item.status)}</div>
    </div>
  `).join("");
}

async function refresh() {
  const [summary, evidence, alerts, cases, rules, lab, knowledge] = await Promise.all([
    getJson("/api/v1/dashboard/summary"),
    getJson("/api/v1/evidence"),
    getJson("/api/v1/dashboard/alerts"),
    getJson("/api/v1/cases"),
    getJson("/api/v1/triage/rules"),
    getOptionalJson("/api/v1/lab", { modules: ["admin auth required"] }),
    getJson("/api/v1/knowledge"),
  ]);
  document.getElementById("stat-evidence").textContent = summary.counts.evidence;
  document.getElementById("stat-scanned").textContent = summary.counts.scanned;
  document.getElementById("stat-iocs").textContent = summary.counts.iocs;
  document.getElementById("stat-users").textContent = summary.counts.users;
  renderEvidence(evidence.evidence || []);
  renderStack("alerts", alerts.alerts || [], "No active alerts.");
  renderStack("cases", cases.cases || [], "No cases available.");
  renderStack("rules", rules.rules || [], "No rules configured.");
  renderStack("lab", (lab.modules || []).map((name) => ({ name, status: "guarded" })), "No lab routes available.");
  renderStack("knowledge", knowledge.articles || [], "No knowledge articles available.");
}

document.getElementById("refresh").addEventListener("click", refresh);
refresh().catch((error) => {
  document.getElementById("alerts").innerHTML = `<div class="item muted">${error.message}</div>`;
});
