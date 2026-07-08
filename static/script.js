'use strict';
// PhishyLens v2 — Threat Intelligence Workbench

// ─── STATE ─────────────────────────────────────────────────────
let currentTab   = 'url';
let currentResult = null;

// ─── TAB SWITCHING ─────────────────────────────────────────────
function switchTab(tab, btn) {
  currentTab = tab;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('tab-' + tab).classList.add('active');
}

// ─── PIPELINE STEPS ────────────────────────────────────────────
const PIPELINE_STEPS = {
  url:   ['Input Validation','URL Normalization','Threat Intelligence','Detection Engine','Risk Assessment','Final Report'],
  email: ['Input Validation','Header Parsing','URL Extraction','Threat Assessment','Risk Assessment','Final Report'],
  hash:  ['Input Validation','Hash Type Detection','Threat Intelligence','Database Lookup','Risk Assessment','Final Report'],
  ip:    ['Input Validation','IP Geolocation','Threat Intelligence','Reputation Check','Risk Assessment','Final Report'],
};

function showPipeline(mode) {
  const steps = PIPELINE_STEPS[mode] || PIPELINE_STEPS.url;
  const bar   = document.getElementById('js-pipeline');
  const stepsEl = document.getElementById('js-pipeline-steps');
  bar.classList.add('visible');

  stepsEl.innerHTML = steps.map((s, i) =>
    `<div class="pipeline-step" id="ps-${i}">
      <div class="step-dot"></div>${s}
     </div>${i < steps.length - 1 ? '<span class="step-arrow">›</span>' : ''}`
  ).join('');
}

async function animatePipeline(mode) {
  showPipeline(mode);
  const steps = PIPELINE_STEPS[mode] || PIPELINE_STEPS.url;
  for (let i = 0; i < steps.length; i++) {
    const el = document.getElementById('ps-' + i);
    if (el) el.classList.add('active');
    await sleep(300);
    if (el) { el.classList.remove('active'); el.classList.add('done'); }
  }
}

function hidePipeline() {
  document.getElementById('js-pipeline').classList.remove('visible');
}

// ─── ANALYSIS RUNNER ────────────────────────────────────────────
async function runAnalysis(mode) {
  const inputMap = { url: 'url-input', email: 'email-input', hash: 'hash-input', ip: 'ip-input' };
  const btnMap   = { url: 'url-btn',   email: 'email-btn',   hash: 'hash-btn',   ip: 'ip-btn'   };
  const fieldMap = { url: 'url',       email: 'raw',         hash: 'hash',       ip: 'ip'       };
  const endpointMap = { url: '/api/analyze/url', email: '/api/analyze/email', hash: '/api/analyze/hash', ip: '/api/analyze/ip' };

  const val = document.getElementById(inputMap[mode]).value.trim();
  if (!val) { toast('Please enter a value to analyze.'); return; }

  const btn = document.getElementById(btnMap[mode]);
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Analyzing…';

  setTicker('Running ' + mode.toUpperCase() + ' analysis on: ' + val.substring(0, 60) + '…');
  addActivity('blue', 'Starting ' + mode.toUpperCase() + ' analysis: ' + val.substring(0, 40) + '…');

  const pipelinePromise = animatePipeline(mode);

  try {
    const body = {};
    body[fieldMap[mode]] = val;
    const res  = await fetch(endpointMap[mode], {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(body),
    });
    const json = await res.json();
    await pipelinePromise;

    if (!res.ok) {
      toast('Error: ' + (json.error || 'Analysis failed'));
      addActivity('red', 'Analysis error: ' + (json.error || 'Unknown error'));
      return;
    }

    currentResult = json.result;
    renderResult(currentResult);
    saveHistory(mode, val, currentResult);
    loadStats();
    loadHistory();

    const verdict = currentResult.verdict;
    const score   = currentResult.score;
    const dotColor = verdict === 'MALICIOUS' ? 'red' : verdict === 'SUSPICIOUS' ? 'yellow' : 'green';
    addActivity(dotColor, `${mode.toUpperCase()} analysis complete: ${verdict} (${score}%)`);
    setTicker(`Last scan: ${val.substring(0,40)} — ${verdict} at ${score}%`);

    document.getElementById('js-scan-id-label').textContent =
      currentResult.scan_id ? 'Scan ID: ' + currentResult.scan_id : '';

  } catch (e) {
    toast('Network error: ' + e.message);
    addActivity('red', 'Network error: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<span class="btn-text">Analyze</span>';
  }
}

// ─── RESULT RENDERING ────────────────────────────────────────────
function renderResult(r) {
  const el = document.getElementById('js-results');
  const verdict = normalizeVerdict(r.verdict);
  const score   = r.score || 0;
  const now     = new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';

  const actionLabel = verdict === 'MALICIOUS' ? 'BLOCK'
                    : verdict === 'SUSPICIOUS' ? 'INVESTIGATE'
                    : 'SAFE';
  const actionClass = verdict === 'MALICIOUS' ? 'block'
                    : verdict === 'SUSPICIOUS' ? 'monitor'
                    : 'safe';

  const critCount = (r.findings || []).filter(f => f.severity === 'CRITICAL').length;
  const highCount = (r.findings || []).filter(f => f.severity === 'HIGH').length;
  const findCountClass = critCount > 0 ? 'red' : highCount > 0 ? 'yellow' : '';

  el.innerHTML = `
    <!-- Overview -->
    <div class="overview-card">
      <div class="risk-gauge">
        <div class="risk-circle ${verdict}">
          <span class="risk-score-num">${score}</span>
          <span class="risk-score-pct">/ 100</span>
        </div>
        <div class="risk-label ${verdict}">${verdict}</div>
      </div>
      <div class="overview-meta">
        <div class="overview-input">${escHtml(r.input || '')}</div>
        <div class="meta-grid">
          <div class="meta-item"><div class="meta-key">Mode</div><div class="meta-val">${r.mode?.toUpperCase() || ''}</div></div>
          <div class="meta-item"><div class="meta-key">Risk Score</div><div class="meta-val">${score}%</div></div>
          <div class="meta-item"><div class="meta-key">Confidence</div><div class="meta-val">${r.confidence || '—'}%</div></div>
          <div class="meta-item"><div class="meta-key">Duration</div><div class="meta-val">${r.duration_ms || '—'}ms</div></div>
          <div class="meta-item"><div class="meta-key">Timestamp</div><div class="meta-val">${now}</div></div>
          ${r.scan_id ? `<div class="meta-item"><div class="meta-key">Scan ID</div><div class="meta-val">${r.scan_id}</div></div>` : ''}
        </div>
      </div>
      <div class="overview-action">
        <div class="action-badge ${actionClass}">${actionLabel}</div>
        <div class="action-text">${escHtml(r.recommended_action || '')}</div>
      </div>
    </div>

    <!-- Executive Summary -->
    <div class="section-card">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Executive Summary</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        <div class="exec-summary">${renderExecSummary(r)}</div>
      </div>
    </div>

    <!-- Detection Results -->
    <div class="section-card">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Detection Results</span>
        <span class="section-count ${findCountClass}">${(r.findings||[]).length} finding${(r.findings||[]).length !== 1 ? 's' : ''}</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        ${renderFindings(r.findings || [])}
      </div>
    </div>

    <!-- Risk Assessment / Score Breakdown -->
    <div class="section-card">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Risk Assessment</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        ${renderScoreBreakdown(r.risk_breakdown || [])}
      </div>
    </div>

    <!-- Evidence Correlation -->
    ${renderCorrelationSection(r.evidence_correlation || [])}

    <!-- Domain / Target Intelligence -->
    ${renderDomainSection(r.domain_info, r.mode)}

    <!-- Threat Intelligence Sources -->
    ${renderThreatIntelSection(r.intel_sources)}

    <!-- IOC Extraction -->
    ${renderIOCSection(r.iocs)}

    <!-- Analysis Timeline -->
    ${renderTimelineSection(r.timeline || [])}

    <!-- Raw Technical Data -->
    <div class="section-card collapsed">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Raw Technical Data</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        <div class="raw-block">${escHtml(JSON.stringify(r, null, 2))}</div>
      </div>
    </div>
  `;
}


function renderExecSummary(r) {
  const verdict  = normalizeVerdict(r.verdict);
  const score    = r.score || 0;
  const findings = r.findings || [];
  const critical = findings.filter(f => f.severity === 'CRITICAL');
  const high     = findings.filter(f => f.severity === 'HIGH');
  const medium   = findings.filter(f => f.severity === 'MEDIUM');
  const low      = findings.filter(f => f.severity === 'LOW');
  const mode     = (r.mode || '').toUpperCase();
  const input    = r.input || '';

  const verdictColor = verdict === 'MALICIOUS' ? 'var(--danger)'
                     : verdict === 'SUSPICIOUS' ? 'var(--warning)'
                     : 'var(--success)';

  let html = '';

  // Overview paragraph
  html += `<p>
    This analysis examined <strong style="font-family:var(--mono)">${escHtml(input)}</strong>
    as a <strong>${mode}</strong> indicator.
    The detection engine completed ${findings.length} check(s) and assigned a
    <strong style="color:${verdictColor}">${score}% risk score</strong>,
    resulting in a verdict of <strong style="color:${verdictColor}">${verdict}</strong>.
    ${score >= 65
      ? 'This score places the indicator in the <strong style="color:var(--danger)">high-risk</strong> category — immediate action is warranted.'
      : score >= 31
      ? 'This score places the indicator in the <strong style="color:var(--warning)">medium-risk</strong> category — further investigation is recommended.'
      : 'This score places the indicator in the <strong style="color:var(--success)">low-risk</strong> category — no immediate threat detected.'}
  </p>`;

  // Critical findings
  if (critical.length) {
    html += `<p><strong style="color:var(--danger)">⚠ Critical Findings (${critical.length})</strong><br>`;
    html += critical.map(f => {
      let d = `<strong>${escHtml(f.name)}</strong>`;
      if (f.evidence)       d += ` — <span style="font-family:var(--mono);color:var(--text2)">${escHtml(f.evidence)}</span>`;
      if (f.description)    d += `. ${escHtml(f.description)}`;
      if (f.why_it_matters) d += ` <em style="color:var(--text3)">${escHtml(f.why_it_matters)}</em>`;
      return d;
    }).join('<br><br>');
    html += `</p>`;
  }

  // High findings
  if (high.length) {
    html += `<p><strong style="color:var(--warning)">▲ High-Severity Findings (${high.length})</strong><br>`;
    html += high.map(f => {
      let d = `<strong>${escHtml(f.name)}</strong>`;
      if (f.evidence)       d += ` — <span style="font-family:var(--mono);color:var(--text2)">${escHtml(f.evidence)}</span>`;
      if (f.description)    d += `. ${escHtml(f.description)}`;
      if (f.why_it_matters) d += ` <em style="color:var(--text3)">${escHtml(f.why_it_matters)}</em>`;
      return d;
    }).join('<br><br>');
    html += `</p>`;
  }

  // Medium / Low
  if (medium.length || low.length) {
    const others = [...medium, ...low];
    html += `<p><strong>Additional Indicators (${others.length})</strong><br>`;
    html += others.map(f =>
      `<span style="color:var(--text3)">• ${escHtml(f.name)}${f.evidence ? ` (${escHtml(f.evidence)})` : ''} — ${escHtml(f.description || '')}</span>`
    ).join('<br>');
    html += `</p>`;
  }

  // Threat scenario
  const corr = (r.evidence_correlation || [])[0];
  if (corr) {
    html += `<p>
      <strong>Threat Scenario: ${escHtml(corr.scenario)}</strong><br>
      ${escHtml(corr.description)}
      ${corr.indicators && corr.indicators.length
        ? `<br><span style="color:var(--text3);font-size:11px;">Indicators: ${corr.indicators.map(i => escHtml(i)).join(' → ')}</span>`
        : ''}
      ${corr.mitre ? `<br><span style="font-family:var(--mono);font-size:11px;color:var(--text3)">${escHtml(corr.mitre)}</span>` : ''}
    </p>`;
  }

  // TI sources
  if (r.intel_sources && Object.keys(r.intel_sources).length) {
    const sources = Object.values(r.intel_sources);
    const active  = sources.filter(s => s.available);
    const noKey   = sources.filter(s => !s.available);
    html += `<p><strong>Threat Intelligence Coverage</strong><br>`;
    if (active.length) {
      html += active.map(s => {
        const status = s.flagged
          ? `<span style="color:var(--danger)">⚠ FLAGGED</span> — ${escHtml(s.detail || '')}`
          : `<span style="color:var(--success)">✓ Clean</span> — ${escHtml(s.detail || '')}`;
        return `• <strong>${escHtml(s.source)}</strong>: ${status}`;
      }).join('<br>');
    }
    if (noKey.length) {
      html += `<br><span style="color:var(--text3);font-size:11px;">Not queried (no API key): ${noKey.map(s => escHtml(s.source)).join(', ')}</span>`;
    }
    html += `</p>`;
  }

  // Recommended action
  if (r.recommended_action) {
    html += `<p style="border-left:3px solid ${verdictColor};padding-left:10px;margin-top:12px;">
      <strong>Recommended Action</strong><br>
      <span style="color:var(--info)">${escHtml(r.recommended_action)}</span>
    </p>`;
  }

  // AI Analysis button
  html += `
    <div id="ai-section" style="margin-top:16px;border-top:1px solid var(--border);padding-top:14px;">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
        <span style="font-size:12px;font-weight:600;color:var(--text);"> The Analysis</span>
        <button onclick="generateAI()" id="ai-btn"
          style="padding:4px 12px;background:var(--accent);color:#fff;border:none;border-radius:5px;font-size:11px;font-weight:600;cursor:pointer;font-family:inherit;">
          Generate Analysis
        </button>
        <span style="font-size:10px;color:var(--text3);">more explanation here</span>
      </div>
      <div id="ai-result" style="display:none;font-size:12px;color:var(--text2);line-height:1.8;white-space:pre-wrap;"></div>
    </div>`;

  return html;
}

async function generateAI() {
  if (!currentResult) return;
  const btn = document.getElementById('ai-btn');
  const out  = document.getElementById('ai-result');
  if (!btn || !out) return;

  btn.disabled = true;
  btn.textContent = 'Analyzing…';
  out.style.display = 'block';
  out.textContent = 'DeepSeek is analyzing the threat indicators…';

  try {
    const r = await fetch('/api/ai/analyze', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode:     currentResult.mode,
        input:    currentResult.input,
        findings: currentResult.findings,
        verdict:  currentResult.verdict,
        score:    currentResult.score,
      }),
    });
    const d = await r.json();
    if (d.analysis) {
      out.textContent = d.analysis;
      btn.textContent = '✓ Done';
    } else {
      out.textContent = 'Error: ' + (d.error || 'AI unavailable');
      btn.disabled = false;
      btn.textContent = 'Retry';
    }
  } catch(e) {
    out.textContent = 'Network error: ' + e.message;
    btn.disabled = false;
    btn.textContent = 'Retry';
  }
}

function renderFindings(findings) {
  if (!findings.length) return '<div class="text-muted" style="font-size:12px;">No findings detected.</div>';

  const sorted = [...findings].sort((a, b) => {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (order[a.severity] || 3) - (order[b.severity] || 3);
  });

  return `<div class="findings-list">${sorted.map((f, i) => `
    <div class="finding-card" id="fc-${i}">
      <div class="finding-header" onclick="toggleFinding(${i})">
        <span class="sev-badge ${f.severity}">${f.severity}</span>
        <span class="finding-name">${escHtml(f.name || '')}</span>
        ${f.confidence ? `<span class="conf-pill">${f.confidence}% conf.</span>` : ''}
        <span class="finding-chevron">›</span>
      </div>
      <div class="finding-body">
        ${f.evidence ? `<div class="finding-evidence">${escHtml(f.evidence)}</div>` : ''}
        ${f.description ? `
          <div class="finding-detail">
            <div class="finding-detail-label">Description</div>
            <div class="finding-detail-text">${escHtml(f.description)}</div>
          </div>` : ''}
        ${f.why_it_matters ? `
          <div class="finding-detail">
            <div class="finding-detail-label">Why It Matters</div>
            <div class="finding-detail-text">${escHtml(f.why_it_matters)}</div>
          </div>` : ''}
        ${f.recommendation ? `
          <div class="finding-detail">
            <div class="finding-detail-label">Recommendation</div>
            <div class="finding-detail-text rec">${escHtml(f.recommendation)}</div>
          </div>` : ''}
        ${f.false_positive_possibility ? `
          <div class="finding-detail">
            <div class="finding-detail-label">False Positive Possibility</div>
            <div class="finding-detail-text">${escHtml(f.false_positive_possibility)}</div>
          </div>` : ''}
        ${f.reference ? `<div class="finding-ref">${escHtml(f.reference)}</div>` : ''}
      </div>
    </div>`).join('')}
  </div>`;
}

function renderScoreBreakdown(rows) {
  if (!rows.length) return '<div class="text-muted" style="font-size:12px;">No scoring data available.</div>';
  const total = rows.reduce((s, r) => s + parseInt(r.points || '0'), 0);
  return `
    <table class="breakdown-table">
      <thead><tr>
        <th>Detection</th><th>Severity</th><th>Evidence</th><th>Points</th>
      </tr></thead>
      <tbody>
        ${rows.map(r => `<tr>
          <td>${escHtml(r.source || '')}</td>
          <td><span class="sev-badge ${r.severity}">${r.severity}</span></td>
          <td class="text-mono" style="font-size:10px;color:var(--text3);">${escHtml((r.detail||'').substring(0,40))}</td>
          <td class="breakdown-pts">${escHtml(r.points || '')}</td>
        </tr>`).join('')}
        <tr class="total-score-row">
          <td colspan="3">Total Risk Score (normalized)</td>
          <td>${Math.min(Math.round(total * 1.8), 97)}</td>
        </tr>
      </tbody>
    </table>`;
}

function renderCorrelationSection(correlations) {
  if (!correlations || !correlations.length) return '';
  return `
    <div class="section-card">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Evidence Correlation</span>
        <span class="section-count yellow">${correlations.length} scenario${correlations.length !== 1 ? 's' : ''}</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        ${correlations.map(c => `
          <div class="correlation-card">
            <div class="corr-title">
              ${escHtml(c.scenario || '')}
              <span class="corr-conf ${c.confidence}">${c.confidence} CONFIDENCE</span>
            </div>
            <div class="corr-desc">${escHtml(c.description || '')}</div>
            <div class="corr-indicators">
              ${(c.indicators || []).map(ind => `<span class="corr-indicator">${escHtml(ind)}</span>`).join('')}
            </div>
            ${c.mitre ? `<div class="corr-mitre">${escHtml(c.mitre)}</div>` : ''}
          </div>`).join('')}
      </div>
    </div>`;
}

function renderDomainSection(domainInfo, mode) {
  if (!domainInfo) return '';
  const title = mode === 'ip' ? 'IP Intelligence' : 'Domain Intelligence';
  const icon  = mode === 'ip' ? '' : '';

  const items = Object.entries(domainInfo).map(([k, v]) => `
    <div class="domain-item">
      <div class="domain-key">${escHtml(k.replace(/_/g,' '))}</div>
      <div class="domain-val">${escHtml(String(v || '—'))}</div>
    </div>`).join('');

  return `
    <div class="section-card collapsed">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon">${icon}</span>
        <span class="section-title">${title}</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        <div class="domain-grid">${items}</div>
      </div>
    </div>`;
}

function renderThreatIntelSection(sources) {
  if (!sources || !Object.keys(sources).length) return '';
  const cards = Object.values(sources).map(s => {
    const available = s.available;
    const flagged   = s.flagged;
    let statusClass = 'no-key';
    let statusText  = 'No API key configured';
    if (available && flagged)    { statusClass = 'flagged'; statusText = '⚠ Flagged as malicious'; }
    else if (available && !flagged) { statusClass = 'clean'; statusText = '✓ Clean'; }

    return `<div class="intel-source-card">
      <div class="intel-source-name">${escHtml(s.source || '')}</div>
      <div class="intel-source-status ${statusClass}">${statusText}</div>
      ${s.detail ? `<div class="intel-source-detail">${escHtml(s.detail)}</div>` : ''}
    </div>`;
  }).join('');

  return `
    <div class="section-card collapsed">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Threat Intelligence</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        <div class="intel-sources-grid">${cards}</div>
      </div>
    </div>`;
}

function renderIOCSection(iocs) {
  if (!iocs) return '';
  const groups = Object.entries(iocs).filter(([, v]) => Array.isArray(v) && v.length > 0);
  if (!groups.length) return '';
  const total = groups.reduce((s, [, v]) => s + v.length, 0);

  return `
    <div class="section-card collapsed">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon"></span>
        <span class="section-title">Indicators of Compromise</span>
        <span class="section-count">${total} IOC${total !== 1 ? 's' : ''}</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        ${groups.map(([type, items]) => `
          <div class="ioc-group">
            <div class="ioc-group-title">${type.toUpperCase()}</div>
            <div class="ioc-items">
              ${items.map(item => `
                <div class="ioc-item">
                  ${escHtml(item)}
                  <span class="ioc-copy" onclick="copyText('${escHtml(item).replace(/'/g,"\\'")}')">⎘ copy</span>
                </div>`).join('')}
            </div>
          </div>`).join('')}
      </div>
    </div>`;
}

function renderTimelineSection(timeline) {
  if (!timeline.length) return '';
  return `
    <div class="section-card collapsed">
      <div class="section-header" onclick="toggleSection(this)">
        <span class="section-icon">⏱</span>
        <span class="section-title">Analysis Timeline</span>
        <span class="section-chevron">›</span>
      </div>
      <div class="section-body">
        <div class="timeline">
          ${timeline.map(t => `
            <div class="timeline-item">
              <div class="timeline-dot"></div>
              <div class="timeline-content">
                <div class="timeline-step">${escHtml(t.step || '')}</div>
                <div class="timeline-detail">${escHtml(t.detail || '')}</div>
              </div>
            </div>`).join('')}
        </div>
      </div>
    </div>`;
}

// ─── UI INTERACTIONS ────────────────────────────────────────────
function toggleSection(header) {
  header.closest('.section-card').classList.toggle('collapsed');
}

function toggleFinding(idx) {
  document.getElementById('fc-' + idx).classList.toggle('open');
}

function normalizeVerdict(v) {
  const map = { 'GUILTY': 'MALICIOUS', 'PERSON OF INTEREST': 'SUSPICIOUS', 'CLEARED': 'BENIGN' };
  return map[v] || v || 'BENIGN';
}

// ─── HISTORY ─────────────────────────────────────────────────────
function saveHistory(mode, val, result) {
  const history = getHistory();
  history.unshift({
    id:      Date.now(),
    mode,
    input:   val,
    verdict: normalizeVerdict(result.verdict),
    score:   result.score,
    ts:      new Date().toISOString(),
    result,
  });
  localStorage.setItem('pl_history', JSON.stringify(history.slice(0, 100)));
}

function getHistory() {
  try { return JSON.parse(localStorage.getItem('pl_history') || '[]'); } catch { return []; }
}

function loadHistory() {
  renderHistoryList(getHistory());
}

function filterHistory(query) {
  const history = getHistory();
  if (!query) { renderHistoryList(history); return; }
  const q = query.toLowerCase();
  renderHistoryList(history.filter(h => h.input.toLowerCase().includes(q) || (h.verdict||'').toLowerCase().includes(q)));
}

function renderHistoryList(items) {
  const el = document.getElementById('js-history-list');
  if (!items.length) {
    el.innerHTML = '<div style="font-size:11px;color:var(--text3);padding:8px 4px;">No scans yet.</div>';
    return;
  }
  el.innerHTML = items.map(h => {
    const verdict = normalizeVerdict(h.verdict);
    const vClass  = verdict.replace(' ', '-');
    const date    = new Date(h.ts).toLocaleString('en-US', {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
    return `<div class="history-item" onclick="loadHistoryItem(${h.id})">
      <div class="history-item-top">
        <span class="history-verdict ${vClass}">${verdict}</span>
        <span class="history-input">${escHtml(h.input)}</span>
      </div>
      <div class="history-meta">${(h.mode||'').toUpperCase()} · ${h.score}% · ${date}</div>
    </div>`;
  }).join('');
}

function loadHistoryItem(id) {
  const h = getHistory().find(x => x.id === id);
  if (!h) return;
  currentResult = h.result;
  renderResult(h.result);
}

// ─── STATS ────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const r = await fetch('/api/cases/stats');
    if (!r.ok) return;
    const d = await r.json();
    const total = d.total || 0;
    document.getElementById('js-stat-total').textContent     = total;
    document.getElementById('js-stat-malicious').textContent  = d.malicious || 0;
    document.getElementById('js-stat-suspicious').textContent = d.suspicious || 0;
    document.getElementById('js-stat-benign').textContent     = d.benign || 0;
    document.getElementById('js-total-count').textContent     = total;
  } catch { /* graceful degradation */ }
}

async function loadServerHistory() {
  try {
    const r = await fetch('/api/cases/recent?limit=30');
    if (!r.ok) return;
    const d = await r.json();
    if (d.cases && d.cases.length) {
      // Merge server history into local if local is empty
      const local = getHistory();
      if (!local.length) {
        const mapped = d.cases.map(c => ({
          id:      c.id || Date.now(),
          mode:    c.type,
          input:   c.input,
          verdict: normalizeVerdict(c.verdict),
          score:   c.score,
          ts:      c.created_at,
          result:  { verdict: c.verdict, score: c.score, mode: c.type, input: c.input, findings: [] },
        }));
        localStorage.setItem('pl_history', JSON.stringify(mapped));
        renderHistoryList(mapped);
      }
    }
  } catch { /* graceful degradation */ }
}

// ─── ANALYST TOOLS ────────────────────────────────────────────────
async function runTool(tool) {
  const inputMap  = { decode: 'decode-input', extract: 'extract-input', hashcrack: 'hashcrack-input' };
  const resultMap = { decode: 'decode-result', extract: 'extract-result', hashcrack: 'hashcrack-result' };
  const endMap    = { decode: '/api/tools/decode', extract: '/api/tools/extract', hashcrack: '/api/tools/hashcrack' };
  const keyMap    = { decode: 'text', extract: 'text', hashcrack: 'hash' };

  const val   = document.getElementById(inputMap[tool]).value.trim();
  const resEl = document.getElementById(resultMap[tool]);
  if (!val) { toast('Please enter a value.'); return; }

  resEl.textContent = 'Processing…';
  resEl.classList.add('visible');

  try {
    const body = {};
    body[keyMap[tool]] = val;
    const r = await fetch(endMap[tool], {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const d = await r.json();

    if (tool === 'decode' && d.results) {
      resEl.textContent = d.results.map(x => `[${x.method}] ${x.result}`).join('\n');
    } else if (tool === 'extract' && d.iocs) {
      const lines = [];
      for (const [type, items] of Object.entries(d.iocs)) {
        if (items.length) lines.push(`${type.toUpperCase()}: ${items.join(', ')}`);
      }
      resEl.textContent = lines.join('\n') || 'No IOCs found.';
    } else if (tool === 'hashcrack' && d) {
      resEl.textContent = d.found ? `[${d.hash_type}] ${d.plaintext}` : `[${d.hash_type}] Not found in database.`;
    } else {
      resEl.textContent = JSON.stringify(d, null, 2);
    }
  } catch (e) {
    resEl.textContent = 'Error: ' + e.message;
  }
}

// ─── ACTIVITY FEED ────────────────────────────────────────────────
function addActivity(color, text) {
  const feed = document.getElementById('js-activity-feed');
  const time = new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  const item = document.createElement('div');
  item.className = 'activity-item';
  item.innerHTML = `<div class="activity-dot ${color}"></div>
    <div class="activity-text">${escHtml(text)}</div>
    <div class="activity-time">${time}</div>`;
  feed.insertBefore(item, feed.firstChild);
  // Keep feed at max 20 items
  while (feed.children.length > 20) feed.removeChild(feed.lastChild);
}

// ─── MISC VIEWS ─────────────────────────────────────────────────
function showMainView() {
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  event.currentTarget.classList.add('active');
}

function showStats() {
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  event.currentTarget.classList.add('active');
}

// ─── UTILITIES ───────────────────────────────────────────────────
function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function setTicker(text) {
  const el = document.getElementById('js-scan-ticker');
  if (el) el.textContent = text.substring(0, 80);
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 3000);
}

function copyText(text) {
  navigator.clipboard.writeText(text).then(() => toast('Copied to clipboard')).catch(() => toast('Copy failed'));
}

// ─── INIT ────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadStats();
  loadHistory();
  loadServerHistory();

  // Enter key submits
  ['url-input', 'hash-input', 'ip-input'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') runAnalysis(currentTab); });
  });
});
