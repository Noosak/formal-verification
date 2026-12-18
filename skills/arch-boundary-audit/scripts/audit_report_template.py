#!/usr/bin/env python3
"""HTML template and safe JSON serializer for `render_audit_report.py`."""

from __future__ import annotations

import json
from typing import Any


def safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for embedding inside an HTML <script> block."""
    raw = json.dumps(data, ensure_ascii=False)
    return raw.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tri-Pillar Architecture Audit — __TITLE__</title>
<style>
  :root {
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1f2630;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --green: #2ea043;
    --green-bg: rgba(46, 160, 67, 0.14);
    --yellow: #d29922;
    --yellow-bg: rgba(210, 153, 34, 0.14);
    --orange: #db6d28;
    --orange-bg: rgba(219, 109, 40, 0.16);
    --red: #f85149;
    --red-bg: rgba(248, 81, 73, 0.15);
    --blue: #58a6ff;
    --blue-bg: rgba(88, 166, 255, 0.14);
    --gray: #6e7681;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  header {
    padding: 18px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
  .meta { color: var(--muted); font-size: 12px; font-family: var(--mono); }
  .wrap { max-width: 1440px; margin: 0 auto; padding: 18px 24px 48px; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .kpi .label { color: var(--muted); font-size: 12px; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
  .kpi.ok .val { color: var(--green); }
  .kpi.warn .val { color: var(--yellow); }
  .kpi.bad .val { color: var(--red); }
  .tabs {
    display: flex;
    gap: 8px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 10px 14px;
    cursor: pointer;
    font-size: 14px;
    font-weight: 600;
  }
  .tab-btn.active { color: var(--text); border-bottom-color: var(--blue); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 12px;
    font-size: 12px;
    color: var(--muted);
  }
  .dot {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    margin-right: 5px;
    vertical-align: middle;
  }
  .arch-layout {
    display: grid;
    grid-template-columns: 1fr 380px;
    gap: 16px;
    align-items: start;
  }
  @media (max-width: 1020px) {
    .arch-layout { grid-template-columns: 1fr; }
  }
  .layer-stack { display: flex; flex-direction: column; gap: 12px; }
  .layer-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .layer-title {
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
  }
  .node-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
    gap: 10px;
  }
  .node-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--gray);
    border-radius: 6px;
    padding: 10px 11px;
    cursor: pointer;
    transition: transform 0.1s, border-color 0.15s;
  }
  .node-card:hover { transform: translateY(-1px); border-color: var(--blue); }
  .node-card.selected { outline: 2px solid var(--blue); }
  .node-card.st-verified { border-left-color: var(--green); background: var(--green-bg); }
  .node-card.st-partial { border-left-color: var(--yellow); background: var(--yellow-bg); }
  .node-card.st-drift { border-left-color: var(--orange); background: var(--orange-bg); }
  .node-card.st-broken { border-left-color: var(--red); background: var(--red-bg); }
  .node-name { font-weight: 600; font-size: 13px; margin-bottom: 4px; }
  .node-sub { font-size: 11px; color: var(--muted); font-family: var(--mono); }
  .pill-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; }
  .pill {
    font-size: 10px;
    font-family: var(--mono);
    padding: 2px 6px;
    border-radius: 999px;
    background: rgba(255,255,255,0.06);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .inspector {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    position: sticky;
    top: 16px;
  }
  .inspector h3 { margin: 0 0 8px; font-size: 15px; }
  .inspector h4 {
    margin: 14px 0 6px;
    font-size: 12px;
    color: var(--muted);
    text-transform: uppercase;
  }
  .inspector ul { margin: 0; padding-left: 18px; }
  .inspector li { margin-bottom: 4px; font-size: 12px; }
  code { font-family: var(--mono); font-size: 12px; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    font-family: var(--mono);
  }
  .b-ok { background: var(--green-bg); color: var(--green); border: 1px solid var(--green); }
  .b-warn { background: var(--yellow-bg); color: var(--yellow); border: 1px solid var(--yellow); }
  .b-drift { background: var(--orange-bg); color: var(--orange); border: 1px solid var(--orange); }
  .b-bad { background: var(--red-bg); color: var(--red); border: 1px solid var(--red); }
  .b-muted { background: rgba(110,118,129,0.2); color: var(--muted); border: 1px solid var(--border); }
  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    margin-bottom: 18px;
  }
  th, td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    font-size: 12.5px;
  }
  th { background: var(--panel-2); color: var(--muted); font-size: 11.5px; text-transform: uppercase; }
  .trace-controls {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 14px;
  }
  select, button.ctrl {
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 13px;
    cursor: pointer;
  }
  button.ctrl:hover { border-color: var(--blue); }
  .timeline {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 14px;
  }
  .step-pill {
    padding: 5px 10px;
    border-radius: 6px;
    background: var(--panel);
    border: 1px solid var(--border);
    cursor: pointer;
    font-size: 12px;
    font-family: var(--mono);
  }
  .step-pill.active { background: var(--blue-bg); border-color: var(--blue); color: var(--blue); font-weight: 700; }
  .step-pill.violated { border-color: var(--red); color: var(--red); }
  .swimlane {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 8px;
    margin-bottom: 14px;
  }
  .lane-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 12px;
  }
  .lane-card.active-lane { border-color: var(--blue); background: var(--blue-bg); }
  .diff-changed { background: rgba(210, 153, 34, 0.16); }
  .old-val { color: var(--muted); text-decoration: line-through; margin-right: 6px; }
  .new-val { color: var(--yellow); font-weight: 600; }
  .banner {
    padding: 10px 14px;
    border-radius: 6px;
    margin-bottom: 12px;
    font-size: 13px;
  }
  .banner.note { background: var(--blue-bg); border: 1px solid var(--blue); }
  .banner.err { background: var(--red-bg); border: 1px solid var(--red); color: #ffb4ae; }
</style>
</head>
<body>
<header>
  <div>
    <h1 id="hdr-title">Tri-Pillar Architectural Boundary Audit</h1>
    <div class="meta" id="hdr-meta"></div>
  </div>
  <div id="hdr-overall"></div>
</header>

<div class="wrap">
  <div id="summary-note" class="banner note" style="display:none"></div>
  <div class="kpi-grid" id="kpi-grid"></div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="arch">1. Architecture &amp; Proof Coverage</button>
    <button class="tab-btn" data-tab="traces">2. Counterexample &amp; Mutation Stepper</button>
    <button class="tab-btn" data-tab="matrix">3. Anti-Vacuity, SMT &amp; TLC Matrix</button>
    <button class="tab-btn" data-tab="fidelity">4. Assumptions &amp; Traceability</button>
  </div>

  <section id="tab-arch" class="tab-panel active">
    <div class="legend">
      <span><i class="dot" style="background:var(--green)"></i>Tri-Verified</span>
      <span><i class="dot" style="background:var(--yellow)"></i>Partial / Proof Blind Spot</span>
      <span><i class="dot" style="background:var(--orange)"></i>Model-Code Drift</span>
      <span><i class="dot" style="background:var(--red)"></i>Broken / Violation</span>
      <span><i class="dot" style="background:var(--gray)"></i>Exempt / Leaf</span>
    </div>
    <div id="dag-viol-banner"></div>
    <div class="arch-layout">
      <div class="layer-stack" id="layer-stack"></div>
      <aside class="inspector" id="node-inspector">
        <h3>Module Inspector</h3>
        <div style="color:var(--muted);font-size:12.5px">Click any module card on the left to inspect its DAG boundary rules, bound SMT theorems, TLA+ models, outgoing/incoming edges, and source anchors.</div>
      </aside>
    </div>
  </section>

  <section id="tab-traces" class="tab-panel">
    <div class="trace-controls">
      <label for="trace-select">Trace:</label>
      <select id="trace-select"></select>
      <button class="ctrl" id="btn-prev">&larr; Prev</button>
      <button class="ctrl" id="btn-next">Next &rarr;</button>
      <label style="font-size:12.5px;color:var(--muted);margin-left:auto">
        <input type="checkbox" id="chk-diff-only" /> Show only changed variables
      </label>
    </div>
    <div id="trace-meta"></div>
    <div class="timeline" id="trace-timeline"></div>
    <div class="swimlane" id="trace-lanes"></div>
    <div id="trace-state-table"></div>
  </section>

  <section id="tab-matrix" class="tab-panel">
    <h3>Pillar 1 — Structural DAG Violations</h3>
    <div id="tbl-dag"></div>
    <h3>Pillar 2 — Z3 SMT Invariant Proofs (Vacuity &amp; Anchors)</h3>
    <div id="tbl-smt"></div>
    <h3>Pillar 3 — TLA+ / TLC Models &amp; Paired Mutation Kills</h3>
    <div id="tbl-tla"></div>
  </section>

  <section id="tab-fidelity" class="tab-panel">
    <div id="fidelity-gap-banner"></div>
    <h3>Modeling Assumption Ledger (Code / Contract Backing)</h3>
    <div id="tbl-assumptions"></div>
    <h3>Action-to-Code Traceability (TLA+ Actions &amp; Atomicity Boundaries)</h3>
    <div id="tbl-action-anchors"></div>
    <h3>Reachability Witnesses &amp; Counterexample Plausibility Audit</h3>
    <div id="tbl-fidelity-checks"></div>
  </section>
</div>

<script>
const BUNDLE = __BUNDLE_JSON__;

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function statusBadge(st) {
  const s = String(st || "").toUpperCase();
  if (["VERIFIED", "PASS", "PROVED", "OK", "KILLED", "BACKED", "CONTRACT", "REACHABLE"].includes(s)) return `<span class="badge b-ok">${esc(s)}</span>`;
  if (["PARTIAL", "WARN", "UNMAPPED"].includes(s)) return `<span class="badge b-warn">${esc(s)}</span>`;
  if (["DRIFT"].includes(s)) return `<span class="badge b-drift">${esc(s)}</span>`;
  if (["BROKEN", "FAIL", "COUNTEREXAMPLE", "SURVIVED", "VACUOUS", "UNBACKED", "UNREACHABLE", "UNVERIFIED", "MISSING", "MISMATCH", "NO TRACE"].includes(s)) return `<span class="badge b-bad">${esc(s)}</span>`;
  return `<span class="badge b-muted">${esc(s || "EXEMPT")}</span>`;
}

function initHeaderAndKpis() {
  const c = BUNDLE.computed;
  document.getElementById("hdr-title").textContent = `Tri-Pillar Audit — ${BUNDLE.project}`;
  document.getElementById("hdr-meta").textContent =
    [BUNDLE.git_ref, BUNDLE.generated_at].filter(Boolean).join("  |  ");

  document.getElementById("hdr-overall").innerHTML = c.gate_passed
    ? '<span class="badge b-ok">GATE PASSED</span>'
    : '<span class="badge b-bad">ATTENTION REQUIRED</span>';

  if (BUNDLE.summary_notes) {
    const n = document.getElementById("summary-note");
    n.style.display = "block";
    n.textContent = BUNDLE.summary_notes;
  }

  const missingAssumptions = c.tla_total > 0 && c.assumptions_total === 0;
  const kpis = [
    { label: "DAG Violations", val: c.dag_violations, cls: c.dag_violations === 0 ? "ok" : "bad" },
    { label: "SMT Proved (Vacuity)", val: `${c.smt_proved}/${c.smt_total} (${c.smt_vacuity})`, cls: c.smt_proved === c.smt_total && c.smt_vacuity === c.smt_total ? "ok" : "bad" },
    { label: "TLA+ Models Passed", val: `${c.tla_pass}/${c.tla_total}`, cls: c.tla_pass === c.tla_total ? "ok" : "bad" },
    { label: "Distinct States Explored", val: c.tla_distinct_states.toLocaleString(), cls: "ok" },
    { label: "Mutation (_Buggy) Kills", val: `${c.mut_killed}/${c.mut_total}`, cls: (c.tla_total === 0 || (c.mut_total > 0 && c.mut_killed === c.mut_total)) ? "ok" : "bad" },
    { label: "Unbacked Assumptions", val: missingAssumptions ? "MISSING" : `${c.assumptions_unbacked}/${c.assumptions_total}`, cls: (!missingAssumptions && c.assumptions_unbacked === 0) ? "ok" : "bad" },
    { label: "Fidelity Gaps", val: c.fidelity_gaps, cls: c.fidelity_gaps === 0 ? "ok" : "bad" },
    { label: "Dead Actions / Drift", val: `${c.dead_actions} / ${c.drift_count}`, cls: c.dead_actions === 0 && c.drift_count === 0 ? "ok" : "bad" },
    { label: "Proof Blind Spots", val: c.blind_spots, cls: c.blind_spots === 0 ? "ok" : "warn" }
  ];
  document.getElementById("kpi-grid").innerHTML = kpis.map(k =>
    `<div class="kpi ${k.cls}"><div class="label">${esc(k.label)}</div><div class="val">${esc(k.val)}</div></div>`
  ).join("");
}

function renderArchitecture() {
  if (BUNDLE.dag_violations.length > 0) {
    document.getElementById("dag-viol-banner").innerHTML =
      `<div class="banner err"><strong>${BUNDLE.dag_violations.length} structural DAG violation(s) detected.</strong> Check the Matrix tab for exact file:line locations.</div>`;
  }
  const layers = [...BUNDLE.layers].sort((a, b) => (b.order ?? 0) - (a.order ?? 0));
  const stack = document.getElementById("layer-stack");
  stack.innerHTML = layers.map(layer => {
    const nodes = BUNDLE.nodes.filter(n => n.layer === layer.id);
    return `
      <div class="layer-box">
        <div class="layer-title">
          <span>${esc(layer.name || layer.id)}</span>
          <span>${nodes.length} module(s)</span>
        </div>
        <div class="node-grid">
          ${nodes.map(n => `
            <div class="node-card st-${esc(n.status || 'exempt')}" data-node="${esc(n.id)}">
              <div class="node-name">${esc(n.label || n.id)}</div>
              <div class="node-sub">${esc([n.repo, n.sublayer].filter(Boolean).join(" · "))}</div>
              <div class="pill-row">
                ${(n.smt_ids || []).length ? `<span class="pill">SMT:${n.smt_ids.length}</span>` : ""}
                ${(n.tla_ids || []).length ? `<span class="pill">TLA:${n.tla_ids.length}</span>` : ""}
                ${(n.anchors || []).length ? `<span class="pill">Anchors:${n.anchors.length}</span>` : ""}
              </div>
            </div>
          `).join("")}
        </div>
      </div>`;
  }).join("");

  stack.querySelectorAll(".node-card").forEach(el => {
    el.addEventListener("click", () => {
      stack.querySelectorAll(".node-card").forEach(c => c.classList.remove("selected"));
      el.classList.add("selected");
      showInspector(el.dataset.node);
    });
  });
  if (BUNDLE.nodes.length > 0) {
    const first = stack.querySelector(".node-card");
    if (first) first.click();
  }
}

function showInspector(nodeId) {
  const n = BUNDLE.nodes.find(x => x.id === nodeId);
  if (!n) return;
  const smts = BUNDLE.smt_proofs.filter(p => (n.smt_ids || []).includes(p.id) || (p.nodes || []).includes(nodeId));
  const tlas = BUNDLE.tla_models.filter(m => (n.tla_ids || []).includes(m.id) || (m.nodes || []).includes(nodeId));
  const modelIds = new Set(tlas.map(m => m.id));
  const assumptions = (BUNDLE.assumptions || []).filter(a => modelIds.has(a.model_id) || a.node_id === nodeId);
  const outEdges = BUNDLE.edges.filter(e => e.from === nodeId);
  const inEdges = BUNDLE.edges.filter(e => e.to === nodeId);

  document.getElementById("node-inspector").innerHTML = `
    <h3>${esc(n.label || n.id)} ${statusBadge(n.status)}</h3>
    <div class="meta">${esc([n.repo, n.layer, n.sublayer].filter(Boolean).join(" / "))}</div>
    ${(n.paths || []).length ? `<h4>Paths</h4><ul>${n.paths.map(p => `<li><code>${esc(p)}</code></li>`).join("")}</ul>` : ""}
    ${(n.dag_rules || []).length ? `<h4>Boundary Rules</h4><ul>${n.dag_rules.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
    <h4>SMT Theorems (${smts.length})</h4>
    ${smts.length ? `<ul>${smts.map(p => `<li><code>${esc(p.id)}</code> ${esc(p.name)} ${statusBadge(p.status)}</li>`).join("")}</ul>` : '<div class="meta">None bound</div>'}
    <h4>TLA+ Models (${tlas.length})</h4>
    ${tlas.length ? `<ul>${tlas.map(m => `<li><code>${esc(m.id)}</code> (${Number(m.distinct_states || 0).toLocaleString()} states) ${statusBadge(m.status)}</li>`).join("")}</ul>` : '<div class="meta">None bound</div>'}
    <h4>Model Assumptions (${assumptions.length})</h4>
    ${assumptions.length ? `<ul>${assumptions.map(a => `<li><code>${esc(a.id)}</code> ${esc(a.statement)} ${statusBadge(a.status)}</li>`).join("")}</ul>` : '<div class="meta">None registered</div>'}
    <h4>Source Anchors (${(n.anchors || []).length})</h4>
    ${(n.anchors || []).length ? `<ul>${n.anchors.map(a => `<li><code>${esc(a.symbol)}</code> = <code>${esc(a.value)}</code> @ <code>${esc(a.file)}</code> ${statusBadge(a.status || "ok")}</li>`).join("")}</ul>` : '<div class="meta">None registered</div>'}
    <h4>Edges (Out ${outEdges.length} / In ${inEdges.length})</h4>
    <ul>
      ${outEdges.map(e => `<li>&rarr; <code>${esc(e.to)}</code> ${e.kind === "forbidden" ? statusBadge("BROKEN") : ""} <span class="meta">${esc(e.evidence || "")}</span></li>`).join("")}
      ${inEdges.map(e => `<li>&larr; <code>${esc(e.from)}</code> <span class="meta">${esc(e.evidence || "")}</span></li>`).join("")}
    </ul>
  `;
}

let activeTraceIdx = 0;
let activeStepIdx = 0;

function initTraces() {
  const traces = BUNDLE.computed.traces || [];
  const sel = document.getElementById("trace-select");
  if (!traces.length) {
    sel.innerHTML = "<option>No counterexample or mutation traces included</option>";
    document.getElementById("trace-state-table").innerHTML =
      '<div class="banner note">Add <code>trace_steps</code> or <code>raw_tlc_output</code> to any TLA+ model or <code>_Buggy</code> mutation in <code>audit-bundle.json</code> to enable interactive swimlane stepping.</div>';
    return;
  }
  sel.innerHTML = traces.map((t, i) => `<option value="${i}">${esc(t.title)}</option>`).join("");
  sel.addEventListener("change", () => {
    activeTraceIdx = Number(sel.value);
    activeStepIdx = 0;
    renderTraceStep();
  });
  document.getElementById("btn-prev").addEventListener("click", () => {
    if (activeStepIdx > 0) { activeStepIdx--; renderTraceStep(); }
  });
  document.getElementById("btn-next").addEventListener("click", () => {
    const t = traces[activeTraceIdx];
    if (t && activeStepIdx < t.steps.length - 1) { activeStepIdx++; renderTraceStep(); }
  });
  document.getElementById("chk-diff-only").addEventListener("change", renderTraceStep);
  renderTraceStep();
}

function renderTraceStep() {
  const traces = BUNDLE.computed.traces || [];
  const t = traces[activeTraceIdx];
  if (!t || !t.steps.length) return;
  const step = t.steps[activeStepIdx];
  const prev = activeStepIdx > 0 ? t.steps[activeStepIdx - 1] : null;
  const isLast = activeStepIdx === t.steps.length - 1;
  const diffOnly = document.getElementById("chk-diff-only").checked;

  const plausHtml = t.kind.startsWith("mutation_")
    ? (t.plausibility_checked === true
      ? ' &middot; <span class="badge b-ok">PLAUSIBILITY VERIFIED</span>'
      : ' &middot; <span class="badge b-bad">PLAUSIBILITY UNVERIFIED</span>')
    : "";

  document.getElementById("trace-meta").innerHTML = `
    <div class="banner ${isLast && t.violated_invariant ? 'err' : 'note'}">
      <strong>${esc(t.model_id)}</strong> &middot; Config: <code>${esc(t.config)}</code>
      &middot; Toggle: <code>${esc(t.toggle)}</code>
      ${t.violated_invariant ? ` &middot; Violated Invariant: <code>${esc(t.violated_invariant)}</code>` : ""}${plausHtml}
      ${isLast && t.violated_invariant ? " <strong>(INVARIANT VIOLATED AT THIS STEP)</strong>" : ""}
    </div>`;

  document.getElementById("trace-timeline").innerHTML = t.steps.map((s, i) => `
    <div class="step-pill ${i === activeStepIdx ? 'active' : ''} ${i === t.steps.length - 1 && t.violated_invariant ? 'violated' : ''}" data-idx="${i}">
      #${esc(s.step)}: ${esc(s.actor || s.action)}
    </div>`).join("");
  document.querySelectorAll(".step-pill").forEach(el => {
    el.addEventListener("click", () => { activeStepIdx = Number(el.dataset.idx); renderTraceStep(); });
  });

  const actors = [...new Set(t.steps.map(s => s.actor || "System"))];
  document.getElementById("trace-lanes").innerHTML = actors.map(a => `
    <div class="lane-card ${a === (step.actor || 'System') ? 'active-lane' : ''}">
      <div class="meta">ACTOR / LANE</div>
      <div><strong>${esc(a)}</strong></div>
      <div class="meta">${a === (step.actor || 'System') ? esc(step.action) : "idle"}</div>
    </div>`).join("");

  const keys = Object.keys(step.state || {});
  const rows = keys.filter(k => !diffOnly || !prev || prev.state[k] !== step.state[k]).map(k => {
    const changed = prev && prev.state[k] !== step.state[k];
    return `<tr class="${changed ? 'diff-changed' : ''}">
      <td><code>${esc(k)}</code></td>
      <td>${changed ? `<span class="old-val"><code>${esc(prev.state[k])}</code></span><span class="new-val"><code>${esc(step.state[k])}</code></span>` : `<code>${esc(step.state[k])}</code>`}</td>
      <td>${changed ? '<span class="badge b-warn">CHANGED</span>' : '<span class="badge b-muted">SAME</span>'}</td>
    </tr>`;
  });

  document.getElementById("trace-state-table").innerHTML = `
    <table>
      <thead><tr><th>State Variable</th><th>Value at Step #${esc(step.step)} (${esc(step.action)})</th><th>Delta</th></tr></thead>
      <tbody>${rows.join("") || '<tr><td colspan="3" class="meta">No state changes at this step.</td></tr>'}</tbody>
    </table>`;
}

function renderMatrices() {
  document.getElementById("tbl-dag").innerHTML = BUNDLE.dag_violations.length
    ? `<table><thead><tr><th>Rule</th><th>Edge</th><th>Location</th><th>Detail</th></tr></thead><tbody>${
        BUNDLE.dag_violations.map(v => `<tr><td><code>${esc(v.rule)}</code></td><td><code>${esc(v.from)} &rarr; ${esc(v.to)}</code></td><td><code>${esc(v.file)}</code></td><td>${esc(v.detail)}</td></tr>`).join("")
      }</tbody></table>`
    : '<div class="banner note">0 structural DAG violations detected.</div>';

  document.getElementById("tbl-smt").innerHTML = `<table>
    <thead><tr><th>ID</th><th>Theorem</th><th>Logic</th><th>Status</th><th>Vacuity / SAT Witness</th><th>Source Anchors</th></tr></thead>
    <tbody>${BUNDLE.smt_proofs.map(p => `<tr>
      <td><code>${esc(p.id)}</code></td>
      <td><strong>${esc(p.name)}</strong><div class="meta">${esc(p.summary || "")}</div></td>
      <td><code>${esc(p.logic || "QF_BV")}</code></td>
      <td>${statusBadge(p.status)}</td>
      <td>${p.vacuity_checked && String(p.sat_witness || "").trim() ? statusBadge("OK") : statusBadge("MISSING")}<div class="meta">${esc(p.sat_witness || "(missing SAT witness)")}</div></td>
      <td>${(p.anchors || []).filter(a => String(a).trim()).length ? (p.anchors || []).map(a => `<div><code>${esc(a)}</code></div>`).join("") : statusBadge("MISSING")}</td>
    </tr>`).join("")}</tbody></table>`;

  document.getElementById("tbl-tla").innerHTML = `<table>
    <thead><tr><th>Model</th><th>Status</th><th>States (Gen / Distinct / Diam)</th><th>Dead Actions</th><th>Paired _Buggy Mutations</th></tr></thead>
    <tbody>${BUNDLE.tla_models.map(m => `<tr>
      <td><strong>${esc(m.id)}</strong><div class="meta">${esc(m.spec || "")}</div></td>
      <td>${statusBadge(m.status)}</td>
      <td><code>${Number(m.generated_states || 0).toLocaleString()} / ${Number(m.distinct_states || 0).toLocaleString()} / d=${esc(m.diameter ?? "-")}</code></td>
      <td>${m.coverage_checked !== true ? statusBadge("UNVERIFIED") : ((m.dead_actions || []).length ? statusBadge("WARN") + " " + esc(m.dead_actions.join(", ")) : statusBadge("OK"))}</td>
      <td>${(m.mutations || []).length ? m.mutations.map(mut => {
        const badge = mut._effective_killed
          ? statusBadge("KILLED")
          : (!mut.killed ? statusBadge("SURVIVED") : (!mut._inv_match ? statusBadge("MISMATCH") : statusBadge("NO TRACE")));
        return `<div style="margin-bottom:4px"><code>${esc(mut.config)}</code> (${esc(mut.toggle || "")}) &rarr; ${badge} <code>${esc(mut.actual_invariant || mut.expected_invariant || "")}</code></div>`;
      }).join("") : statusBadge("MISSING")}</td>
    </tr>`).join("")}</tbody></table>`;
}

function renderFidelity() {
  const gaps = BUNDLE.computed.fidelity_gap_details || [];
  document.getElementById("fidelity-gap-banner").innerHTML = gaps.length
    ? `<div class="banner err"><strong>${gaps.length} strict modeling fidelity gap(s) blocking GATE PASSED:</strong><ul style="margin:6px 0 0;padding-left:18px">${gaps.map(g => `<li><code>${esc(g)}</code></li>`).join("")}</ul></div>`
    : '<div class="banner note">All TLA+ models satisfy strict fidelity requirements (assumptions backed, actions anchored, milestones reachable, _Buggy plausibility verified).</div>';

  const assumptions = BUNDLE.assumptions || [];
  document.getElementById("tbl-assumptions").innerHTML = assumptions.length
    ? `<table>
        <thead><tr><th>ID</th><th>Model</th><th>Category</th><th>Assumption Statement</th><th>Code / Contract Evidence</th><th>Lower-Level Handoff</th><th>Status</th></tr></thead>
        <tbody>${assumptions.map(a => {
          const ev = String(a.evidence || "").trim();
          const ho = String(a.handoff || "").trim();
          const st = ev ? (a.status || "unbacked") : "unbacked";
          return `<tr>
            <td><code>${esc(a.id)}</code></td>
            <td><code>${esc(a.model_id || "-")}</code></td>
            <td><code>${esc(a.category || "environment")}</code></td>
            <td>${esc(a.statement)}</td>
            <td>${ev ? `<code>${esc(ev)}</code>` : '<span class="meta">(missing evidence)</span>'}</td>
            <td>${ho ? `<code>${esc(ho)}</code>` : '<span class="meta">(none)</span>'}</td>
            <td>${statusBadge(st)}</td>
          </tr>`;
        }).join("")}</tbody></table>`
    : '<div class="banner err"><strong>Missing Assumption Ledger:</strong> every TLA+ model requires explicit code/contract-backed entries in <code>assumptions</code>.</div>';

  const anchorRows = [];
  for (const m of BUNDLE.tla_models || []) {
    for (const aa of m.action_anchors || []) {
      anchorRows.push({ model: m.id, ...aa });
    }
  }
  document.getElementById("tbl-action-anchors").innerHTML = anchorRows.length
    ? `<table>
        <thead><tr><th>Model</th><th>TLA+ Action / Var</th><th>Source Span</th><th>Atomicity / Split Note</th><th>Status</th></tr></thead>
        <tbody>${anchorRows.map(r => {
          const hasFile = Boolean(String(r.file || "").trim());
          const hasNote = Boolean(String(r.atomicity_note || "").trim());
          const st = (hasFile && hasNote) ? (r.status || "ok") : "missing";
          return `<tr>
          <td><code>${esc(r.model)}</code></td>
          <td><code>${esc(r.action)}</code></td>
          <td>${hasFile ? `<code>${esc(r.file)}</code>` : '<span class="meta">(missing file:line)</span>'}</td>
          <td>${hasNote ? esc(r.atomicity_note) : '<span class="meta">(missing atomicity note)</span>'}</td>
          <td>${statusBadge(st)}</td>
        </tr>`;
        }).join("")}</tbody></table>`
    : '<div class="banner err"><strong>Missing Action-to-Code Traceability:</strong> populate <code>tla_models[].action_anchors</code> for every modeled transition.</div>';

  const fidelityRows = (BUNDLE.tla_models || []).map(m => {
    const wits = m.reachability_witnesses || [];
    const witHtml = wits.length
      ? wits.map(w => `<div><code>${esc(w.milestone)}</code> ${w.reachable ? statusBadge("REACHABLE") : statusBadge("UNREACHABLE")} ${w.steps ? `<span class="meta">(${esc(w.steps)} steps)</span>` : ""}</div>`).join("")
      : statusBadge("MISSING");
    const muts = m.mutations || [];
    const plausHtml = muts.length
      ? muts.map(mut => {
          const badge = mut.plausibility_checked === true
            ? statusBadge("VERIFIED")
            : statusBadge("UNVERIFIED");
          return `<div><code>${esc(mut.config)}</code> ${badge}</div>`;
        }).join("")
      : statusBadge("MISSING");
    return `<tr><td><strong>${esc(m.id)}</strong></td><td>${witHtml}</td><td>${plausHtml}</td></tr>`;
  });

  document.getElementById("tbl-fidelity-checks").innerHTML = fidelityRows.length
    ? `<table>
        <thead><tr><th>Model</th><th>Reachability Witnesses</th><th>_Buggy Counterexample Plausibility</th></tr></thead>
        <tbody>${fidelityRows.join("")}</tbody></table>`
    : '<div class="banner note">No TLA+ models in bundle.</div>';
}

document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

initHeaderAndKpis();
renderArchitecture();
initTraces();
renderMatrices();
renderFidelity();
</script>
</body>
</html>
"""
