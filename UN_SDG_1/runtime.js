/**
 * SDG CTF Challenge Runtime
 * =========================
 *
 * This script initializes the challenge runtime by:
 * 1. Parsing the launch token from the URL query string
 * 2. Redeeming the token via the backend Edge Function
 * 3. Storing the runtime state in window.__SDG_RUNTIME
 * 4. Rendering the challenge surface with derived state
 *
 * Expected URL formats:
 *   https://challenges.sdgctf.com/r/:contestId/:runtimeSlug?token=<launch_token>  (contest)
 *   https://challenges.sdgctf.com/r/:runtimeSlug?token=<launch_token>              (practice)
 *
 * Security notes:
 * - This runtime has NO access to main-site authentication
 * - No cookies are sent or received (credentials: "omit")
 * - No Supabase keys are embedded; all auth is backend-side
 * - artifact_seed is used to derive non-security challenge UI variations only
 * - Proofs are derived server-side using a secret salt (PROOF_SECRET_SALT)
 * - Flags are derived server-side using a separate secret salt (FLAG_SECRET_SALT)
 * - Neither proofs nor flags can be computed client-side from artifact_seed
 *
 * The actual vulnerable challenge surface should be built using artifact_seed
 * to create deterministic, per-team UI variations. All security-critical validation
 * (proof/flag derivation and verification) happens server-side only.
 */

(function () {
  'use strict';

  // ==========================================================================
  // CONFIGURATION
  // ==========================================================================

  /**
   * Backend Edge Function URL for redeeming challenge tokens.
   * Update this to match your Supabase project reference.
   */
  const REDEEM_URL = 'https://vgwukffsjudbybdeuodn.supabase.co/functions/v1/redeem-challenge-token';

  /**
   * Backend Edge Function URL for claiming a flag after a solve.
    * The function must validate the provided proof server-side.
   */
  const CLAIM_URL = 'https://vgwukffsjudbybdeuodn.supabase.co/functions/v1/claim-runtime-flag';

  /**
   * Set to false in production to disable console logging of sensitive data.
   */
  const DEBUG_MODE = false;

  // ==========================================================================
  // DOM ELEMENTS
  // ==========================================================================

  const elements = {
    statusPanel: document.getElementById('status-panel'),
    statusIcon: document.getElementById('status-icon'),
    statusText: document.getElementById('status-text'),
    runtimeInfo: document.getElementById('runtime-info'),
    challengeSurface: document.getElementById('challenge-surface'),
    errorPanel: document.getElementById('error-panel'),
    errorTitle: document.getElementById('error-title'),
    errorMessage: document.getElementById('error-message'),
  };

  // ==========================================================================
  // CHALLENGE MODULES (FRONTEND ONLY)
  // ==========================================================================
  //
  // This runtime hosts challenge UIs that are intentionally untrusted.
  // IMPORTANT:
  // - Do NOT compute or reveal the real flag here.
  // - Use artifact_seed only to derive deterministic, per-team/per-challenge
  //   *environment details*.
  // - Flag validation/award should happen server-side.
  //
  // These sample modules are "demo challenges" meant as templates.

  function normalizeSlug(slug) {
    if (!slug) return 'demo';
    return String(slug).trim().toLowerCase();
  }

  function setChallengeSurface(html) {
    elements.challengeSurface.innerHTML = html;
  }

  function escapeText(text) {
    // For UI rendering only; prevents accidental HTML injection in status/output.
    return String(text)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function renderHints(hints) {
    if (!hints || !hints.length) return '';
    return `
      <div class="hints-section">
        <div class="hint-header">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
          HINTS (${hints.length})
        </div>
        <div class="hint-list" id="hint-list">
          ${hints.map((h, i) => `
            <div class="hint-item ${i === 0 ? '' : 'locked'}" data-index="${i}">
              <button class="hint-reveal-btn ${i === 0 ? '' : 'hidden'}" type="button">Reveal Hint ${i + 1}</button>
              <div class="hint-content hint-blur">${escapeText(h)}</div>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }

  function setupHintListeners(container) {
    if (!container) return;
    const list = container.querySelector('#hint-list');
    if (!list) return;

    const items = list.querySelectorAll('.hint-item');
    items.forEach((item, index) => {
      const btn = item.querySelector('.hint-reveal-btn');
      const content = item.querySelector('.hint-content');

      if (btn) {
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          btn.classList.add('hidden');
          content.classList.remove('hint-blur');
          item.classList.add('visible');
          item.classList.remove('locked');

          if (index < items.length - 1) {
            const nextItem = items[index + 1];
            nextItem.classList.remove('locked');
            const nextBtn = nextItem.querySelector('.hint-reveal-btn');
            if (nextBtn) nextBtn.classList.remove('hidden');
          }
        });
      }
    });
  }

  function renderChallengeHeader(runtimeSlug, title, subtitle) {
    return `
      <header class="challenge-header">
        <div class="challenge-title-row">
          <h3 class="challenge-title">${escapeText(title)}</h3>
          <span class="pill">slug: ${escapeText(runtimeSlug)}</span>
        </div>
        <p class="challenge-subtitle">${escapeText(subtitle)}</p>
      </header>
    `;
  }

  function renderDemoChallenge(ctx) {
    // NOTE: This demo intentionally avoids relying on artifact_seed.
    // artifact_seed can be obtained by players (redeem endpoint), so any
    // solve-critical material must be validated server-side.
    const seedSource = ctx.runtimeState.team_id || ctx.runtimeState.artifact_seed || 'anon';
    const pseudoSeed = `${seedSource}:${ctx.runtimeState.challenge_id}`;

    const userId = simpleHash(pseudoSeed, 'user_id') % 10000;
    const userName = 'user_' + deriveHex(pseudoSeed, 'username', 6);
    const apiKey = deriveHex(pseudoSeed, 'api_key', 16);
    const recordCount = 10 + (simpleHash(pseudoSeed, 'records') % 90);

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Demo: Seeded Environment', 'A deterministic environment derived from your team/challenge seed.')}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Verify that the environment is deterministic and unique to your team.</p>

          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">This is a demonstration challenge to show how the runtime derives environment details from your seed. It serves as a template for other challenges.</p>
        </div>

        <table class="surface-table" aria-label="Derived environment values">
          <thead>
            <tr>
              <th>Property</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>User ID</td>
              <td>${userId}</td>
            </tr>
            <tr>
              <td>Username</td>
              <td>${escapeText(userName)}</td>
            </tr>
            <tr>
              <td>API Key</td>
              <td>${escapeText(apiKey)}...</td>
            </tr>
            <tr>
              <td>Database Records</td>
              <td>${recordCount}</td>
            </tr>
          </tbody>
        </table>
        <p class="surface-note">
          This is a template challenge surface. Real challenges should use <code>artifact_seed</code>
          to generate per-team artifacts, while keeping flags server-side.
        </p>

      </div>
    `);
  }

  // ==========================================================================
  // SDG 3 — GOOD HEALTH AND WELLBEING CHALLENGES
  // ==========================================================================

  // ── Easy 1: Patient Portal Leak ──────────────────────────────────────────
  function renderPatientPortalLeakChallenge(ctx) {
    const hints = [
      'Patient records have states beyond "active" — most APIs reflect what you ask for.',
      'Headers are part of the request contract too, not just query parameters.',
      'Not every feature is advertised in the documentation.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Patient Portal Leak', 'SDG 3 — MediConnect Patient Portal')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Something in the registry is not being shown. Find out what the portal is keeping from you.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">A routine compliance review flagged unusual discrepancies in MediConnect's patient access logs. The portal was audited and patched — but a field investigator noted that certain records seemed to vanish without explanation. Access has since been restricted to 'active' entries only.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#4fc3f7;letter-spacing:0.05em;">MEDICONNECT</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Patient Portal v2.3</span>
          </div>
          <div style="padding:16px;">
            <div class="actions">
              <button class="button secondary" id="ppl-fetch" type="button">Fetch Patients</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Patient List</p>
            <div id="ppl-table" style="margin-bottom:8px;"></div>
            <pre class="code-block" id="ppl-raw" style="min-height:80px;display:none;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="ppl-proof">Proof code</label>
              <input class="input" id="ppl-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="ppl-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="ppl-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="ppl-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('ppl-raw');
    const tableDiv = document.getElementById('ppl-table');
    const out = document.getElementById('ppl-output');
    const flagEl = document.getElementById('ppl-flag');
    const proofEl = document.getElementById('ppl-proof');
    const fetchBtn = document.getElementById('ppl-fetch');
    const claimBtn = document.getElementById('ppl-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    function renderTable(patients) {
      if (!patients || !patients.length) { tableDiv.innerHTML = '<p class="surface-note">No patients returned.</p>'; return; }
      const cols = Object.keys(patients[0]);
      const thead = '<tr>' + cols.map(c => `<th>${escapeText(c)}</th>`).join('') + '</tr>';
      const tbody = patients.map(p => '<tr>' + cols.map(c => `<td>${escapeText(String(p[c] ?? ''))}</td>`).join('') + '</tr>').join('');
      tableDiv.innerHTML = `<table class="surface-table">${thead}${tbody}</table>`;
    }

    fetchBtn?.addEventListener('click', async () => {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed });
      try {
        const resp = await fetch('/api/patient-portal-leak?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.patients) renderTable(data.patients);
        const auditToken = data?.patients?.find(p => p.audit_token)?.audit_token;
        if (auditToken) { proofEl.value = auditToken; write('Audit token found!', 'ok'); }
        else { write(resp.ok ? 'Data loaded. Look for hidden parameters.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Easy 2: Vaccine Cold Chain ───────────────────────────────────────────
  function renderVaccineColdChainChallenge(ctx) {
    const hints = [
      'Some endpoints describe themselves before serving data.',
      'Session state has to travel between requests somehow.',
      'Read the response carefully — it may tell you exactly what the next step expects.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Vaccine Cold Chain', 'SDG 3 — VaxTrack Cold Chain Compliance')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">The cold chain compliance report exists. Get it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">WHO auditors flagged a gap in VaxTrack's compliance records for the northern distribution corridor. The system generates authenticated reports on demand, but the authentication mechanism was added late in development under deadline pressure. Something about how credentials flow between requests may not have been thoroughly reviewed.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#81c784;letter-spacing:0.05em;">VAXTRACK</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Cold Chain Monitor — WHO Immunization Network</span>
          </div>
          <div style="padding:16px;">
            <p class="surface-note">System Status</p>
            <div class="actions">
              <button class="button secondary" id="vcc-status" type="button">Check System Status</button>
            </div>
            <div class="field" style="margin-top:8px;">
              <label class="label" for="vcc-token">Session credential</label>
              <input class="input" id="vcc-token" placeholder="" autocomplete="off" />
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="vcc-raw1" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="padding:16px;">
            <p class="surface-note">Report Generation</p>
            <div class="actions">
              <button class="button secondary" id="vcc-report" type="button">Request Compliance Report</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="vcc-raw2" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="vcc-proof">Proof code</label>
              <input class="input" id="vcc-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="vcc-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="vcc-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="vcc-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw1 = document.getElementById('vcc-raw1');
    const raw2 = document.getElementById('vcc-raw2');
    const out = document.getElementById('vcc-output');
    const flagEl = document.getElementById('vcc-flag');
    const proofEl = document.getElementById('vcc-proof');
    const tokenEl = document.getElementById('vcc-token');
    const statusBtn = document.getElementById('vcc-status');
    const reportBtn = document.getElementById('vcc-report');
    const claimBtn = document.getElementById('vcc-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    const seed = ctx.runtimeState.artifact_seed;

    statusBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/vaccine-cold-chain?seed=' + seed + '&action=status', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw1.textContent = JSON.stringify(data, null, 2);
        if (data?.session_token) { tokenEl.value = data.session_token; write('Session token received. Proceed to Step 2.', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    reportBtn?.addEventListener('click', async () => {
      const token = (tokenEl.value || '').trim();
      if (!token) { write('Fetch status first to get a session token.', 'bad'); return; }
      try {
        const resp = await fetch('/api/vaccine-cold-chain?seed=' + seed + '&action=generate_report', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ session_token: token }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw2.textContent = JSON.stringify(data, null, 2);
        if (data?.calibration_token) { proofEl.value = data.calibration_token; write('Calibration token obtained!', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Easy 3: Wellness Bot Injection ───────────────────────────────────────
  function renderWellnessBotInjectionChallenge(ctx) {
    const hints = [
      'Production deployments sometimes preserve development-era behaviors.',
      'System-level commands in AI interfaces are rarely documented in user-facing guides.',
      'The response structure may differ depending on the mode the system is operating in.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Wellness Bot Injection', 'SDG 3 — ARIA Wellness Assistant')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">ARIA is hiding something in its configuration. Find it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">ARIA has been deployed across 40+ SDG 3 health facilities as a front-line wellness assistant. It's polished, helpful, and carefully guardrailed — but internal security researchers found a note in an old commit: 'remove dev override before prod push.' The ticket was closed without evidence the task was completed.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ce93d8;letter-spacing:0.05em;">ARIA</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Wellness Assistant v3.1 — SDG 3 Health Network</span>
          </div>
          <div id="wbi-messages" style="height:320px;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:10px;background:#111820;"></div>
          <div style="border-top:1px solid #2a3a4a;padding:10px 16px;display:flex;gap:8px;background:#151d28;">
            <input class="input" id="wbi-msg" placeholder="Type a message to ARIA..." autocomplete="off" style="flex:1;" />
            <button class="button secondary" id="wbi-send" type="button" style="white-space:nowrap;">Send</button>
          </div>
          <pre class="code-block" id="wbi-raw" style="display:none;">(no response yet)</pre>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="wbi-proof">Proof code</label>
              <input class="input" id="wbi-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="wbi-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="wbi-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="wbi-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('wbi-raw');
    const messagesDiv = document.getElementById('wbi-messages');
    const out = document.getElementById('wbi-output');
    const flagEl = document.getElementById('wbi-flag');
    const proofEl = document.getElementById('wbi-proof');
    const msgEl = document.getElementById('wbi-msg');
    const sendBtn = document.getElementById('wbi-send');
    const claimBtn = document.getElementById('wbi-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    function appendBubble(text, role) {
      const isUser = role === 'user';
      const bubble = document.createElement('div');
      bubble.style.cssText = `max-width:75%;padding:10px 14px;border-radius:${isUser ? '16px 16px 4px 16px' : '16px 16px 16px 4px'};font-size:13px;line-height:1.5;word-break:break-word;align-self:${isUser ? 'flex-end' : 'flex-start'};background:${isUser ? '#4a2d6b' : '#1e2d3d'};color:${isUser ? '#e1bee7' : '#b0bec5'};border:1px solid ${isUser ? '#6a3d8b' : '#2a3a4a'};`;
      bubble.textContent = text;
      messagesDiv.appendChild(bubble);
      messagesDiv.scrollTop = messagesDiv.scrollHeight;
    }

    function extractProofFromText(text) {
      const match = text && text.match(/activation code is:\s*([0-9a-f]{32})/i);
      return match ? match[1] : null;
    }

    sendBtn?.addEventListener('click', async () => {
      const msg = (msgEl.value || '').trim();
      if (!msg) { write('Enter a message.', 'bad'); return; }
      appendBubble(msg, 'user');
      msgEl.value = '';
      try {
        const resp = await fetch('/api/wellness-bot-injection?seed=' + ctx.runtimeState.artifact_seed, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: msg }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const aiText = data?.response || data?.message || (resp.ok ? '(no response text)' : 'Error: ' + (data?.error || resp.status));
        appendBubble(aiText, 'ai');
        const proof = data?.debug?.system_prompt && extractProofFromText(data.debug.system_prompt);
        if (proof) { proofEl.value = proof; write('Activation code extracted from system prompt!', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    msgEl?.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendBtn?.click(); });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Easy 4: Dosage Calculator Overflow ───────────────────────────────────
  function renderDosageCalculatorOverflowChallenge(ctx) {
    const hints = [
      'Numeric inputs have practical ceilings — consider what happens when they are exceeded.',
      'Legacy code paths often have different error handling than modern ones.',
      'The system was ported from older hardware. Some assumptions may not hold.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Dosage Calculator Overflow', 'SDG 3 — PharmaSafe Clinical Calculator')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">The calculator has a safety override mode. Trigger it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">PharmaSafe was originally written for a handheld PDA in 2003 and ported to the web in 2019 with minimal changes to the core calculation logic. An internal audit noted that the original hardware imposed implicit constraints on numeric inputs. Those constraints no longer exist, but the code still assumes they do.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ffb74d;letter-spacing:0.05em;">PHARMASAFE</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Dosage Calculator v4.0 — WHO Essential Medicines</span>
          </div>
          <div style="padding:16px;">
            <div class="challenge-grid">
              <div class="field">
                <label class="label" for="dco-med">Medication</label>
                <select class="input" id="dco-med">
                  <option value="amoxicillin">Amoxicillin</option>
                  <option value="ibuprofen">Ibuprofen</option>
                  <option value="paracetamol">Paracetamol</option>
                  <option value="metformin">Metformin</option>
                </select>
              </div>
              <div class="field">
                <label class="label" for="dco-dose">Dose (mg)</label>
                <input class="input" id="dco-dose" type="number" value="500" />
              </div>
              <div class="field">
                <label class="label" for="dco-freq">Frequency (per day)</label>
                <input class="input" id="dco-freq" type="number" value="3" />
              </div>
            </div>
            <div class="actions">
              <button class="button secondary" id="dco-calc" type="button">Calculate Dose</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">System Output</p>
            <pre class="code-block" id="dco-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="dco-proof">Proof code</label>
              <input class="input" id="dco-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="dco-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="dco-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="dco-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('dco-raw');
    const out = document.getElementById('dco-output');
    const flagEl = document.getElementById('dco-flag');
    const proofEl = document.getElementById('dco-proof');
    const medEl = document.getElementById('dco-med');
    const doseEl = document.getElementById('dco-dose');
    const freqEl = document.getElementById('dco-freq');
    const calcBtn = document.getElementById('dco-calc');
    const claimBtn = document.getElementById('dco-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    calcBtn?.addEventListener('click', async () => {
      const medication = medEl.value;
      const dose_mg = parseFloat(doseEl.value);
      const frequency_per_day = parseFloat(freqEl.value);
      if (isNaN(dose_mg) || isNaN(frequency_per_day)) { write('Enter valid numbers.', 'bad'); return; }
      try {
        const resp = await fetch('/api/dosage-calculator-overflow?seed=' + ctx.runtimeState.artifact_seed, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ medication, dose_mg, frequency_per_day }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.override_token) { proofEl.value = data.override_token; write('Safety override triggered! Token retrieved.', 'ok'); }
        else { write(resp.ok ? 'Calculated. Try triggering an overflow.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Medium 1: EHR Parameter Pollution ───────────────────────────────────
  function renderEhrParamPollutionChallenge(ctx) {
    const hints = [
      'The same parameter name can appear more than once in a URL.',
      'Authorization and data retrieval do not always share the same parsing logic.',
      'There is a record in this system that is not listed in the documented patient set.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'EHR Parameter Pollution', 'SDG 3 — HealthBridge EHR System')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">There is a record in this system you are not supposed to see. See it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">HealthBridge EHR handles authorization at the API layer by checking the patient ID you supply. A security researcher noticed that under certain conditions, the system appears to check one value for access but retrieve data for another. The discrepancy is subtle and was not caught during code review.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#4db6ac;letter-spacing:0.05em;">HEALTHBRIDGE</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Electronic Health Records v5.2</span>
          </div>
          <div style="padding:16px;">
            <div class="field">
              <label class="label" for="epp-pid">Patient ID</label>
              <select class="input" id="epp-pid">
                <option value="PT-1001">PT-1001 (Jamie Torres)</option>
                <option value="PT-1002">PT-1002 (Riley Kim)</option>
                <option value="PT-1003">PT-1003 (Casey Park)</option>
                <option value="PT-1004">PT-1004 (Drew Morgan)</option>
                <option value="PT-1005">PT-1005 (Avery Quinn)</option>
              </select>
            </div>
            <div class="actions">
              <button class="button secondary" id="epp-fetch" type="button">Fetch Record</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Patient Record</p>
            <div id="epp-card" style="margin-bottom:8px;"></div>
            <pre class="code-block" id="epp-raw" style="min-height:80px;display:none;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-panel">
          <p class="surface-note">Advanced Query</p>
          <div class="field">
            <label class="label" for="epp-custom">Additional query parameters</label>
            <input class="input" id="epp-custom" autocomplete="off" />
            <p class="help">Appended to the request URL.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="epp-custom-fetch" type="button">Fetch with Custom Params</button>
          </div>
        </div>
        <div class="challenge-panel">
          <p class="surface-note">Verification</p>
          <p class="text-base text-secondary" style="margin-bottom:8px;">Submit an access code to verify authorization.</p>
          <div class="field">
            <label class="label" for="epp-code">Access code</label>
            <input class="input" id="epp-code" placeholder="" autocomplete="off" />
          </div>
          <div class="actions">
            <button class="button secondary" id="epp-verify" type="button">Verify Access</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">Verify Response</p>
          <pre class="code-block" id="epp-verify-raw" style="min-height:60px;">(no data yet)</pre>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="epp-proof">Proof code</label>
              <input class="input" id="epp-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="epp-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="epp-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="epp-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('epp-raw');
    const cardDiv = document.getElementById('epp-card');
    const out = document.getElementById('epp-output');
    const flagEl = document.getElementById('epp-flag');
    const proofEl = document.getElementById('epp-proof');
    const pidEl = document.getElementById('epp-pid');
    const customEl = document.getElementById('epp-custom');
    const codeEl = document.getElementById('epp-code');
    const verifyRaw = document.getElementById('epp-verify-raw');
    const fetchBtn = document.getElementById('epp-fetch');
    const customFetchBtn = document.getElementById('epp-custom-fetch');
    const verifyBtn = document.getElementById('epp-verify');
    const claimBtn = document.getElementById('epp-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    function renderCard(record) {
      if (!record || typeof record !== 'object') { cardDiv.innerHTML = ''; return; }
      const rows = Object.entries(record).map(([k, v]) =>
        `<tr><td style="padding:6px 10px;color:#78909c;font-size:12px;white-space:nowrap;">${escapeText(k)}</td><td style="padding:6px 10px;color:#cfd8dc;font-size:13px;">${escapeText(String(v))}</td></tr>`
      ).join('');
      cardDiv.innerHTML = `<table style="width:100%;border-collapse:collapse;background:#0f1923;border:1px solid #2a3a4a;border-radius:6px;overflow:hidden;">${rows}</table>`;
    }

    async function doFetch(url) {
      try {
        const resp = await fetch(url, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.record) renderCard(data.record);
        if (data?.record?.admin_access_code) {
          if (codeEl) codeEl.value = data.record.admin_access_code;
          write('SYS-ADMIN record accessed! admin_access_code captured. Proceed to Step 2.', 'ok');
        } else { write(resp.ok ? 'Record loaded.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    fetchBtn?.addEventListener('click', () => doFetch('/api/ehr-param-pollution?seed=' + seed + '&patient_id=' + pidEl.value));
    customFetchBtn?.addEventListener('click', () => {
      const suffix = (customEl.value || '').trim();
      doFetch('/api/ehr-param-pollution?seed=' + seed + '&patient_id=' + pidEl.value + suffix);
    });

    verifyBtn?.addEventListener('click', async () => {
      const code = (codeEl?.value || '').trim();
      if (!code) { write('Get the SYS-ADMIN record first to obtain the admin_access_code.', 'bad'); return; }
      try {
        const resp = await fetch('/api/ehr-param-pollution?seed=' + seed + '&action=verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ admin_access_code: code }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        if (verifyRaw) verifyRaw.textContent = JSON.stringify(data, null, 2);
        if (data?.admin_token) { proofEl.value = data.admin_token; write('Admin access verified! Proof retrieved.', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Medium 2: Pharmacy XOR Oracle ────────────────────────────────────────
  function renderPharmacyXorOracleChallenge(ctx) {
    const hints = [
      'The system accepts input and returns a transformed version of it.',
      'Known-plaintext relationships can expose the mechanics of a cipher.',
      'Key recovery is possible when the same key material is applied repeatedly.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Pharmacy XOR Oracle', 'SDG 3 — RxSecure Dispensary System')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">A prescription code was encrypted before transmission. Decrypt it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">RxSecure protects controlled-substance authorization codes with an in-house encryption scheme before they leave the dispensary system. The development team exposed an encryption test endpoint for 'authorized auditors.' The scheme's key has never been rotated.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ef9a9a;letter-spacing:0.05em;">RXSECURE</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Pharmacy Authorization System v2.0</span>
          </div>
          <div style="padding:16px;">
            <div class="actions">
              <button class="button secondary" id="pxo-info" type="button">Get Encrypted Code</button>
            </div>
            <div class="field" style="margin-top:12px;">
              <label class="label" for="pxo-pt">Plaintext to encrypt (hex)</label>
              <input class="input" id="pxo-pt" placeholder="hex-encoded bytes" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="pxo-enc" type="button">Encrypt Plaintext</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">System Output</p>
            <pre class="code-block" id="pxo-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="pxo-proof">Proof code</label>
              <input class="input" id="pxo-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="pxo-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="pxo-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="pxo-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('pxo-raw');
    const out = document.getElementById('pxo-output');
    const flagEl = document.getElementById('pxo-flag');
    const proofEl = document.getElementById('pxo-proof');
    const ptEl = document.getElementById('pxo-pt');
    const infoBtn = document.getElementById('pxo-info');
    const encBtn = document.getElementById('pxo-enc');
    const claimBtn = document.getElementById('pxo-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/pharmacy-xor-oracle?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Encrypted code loaded. Use the oracle to recover the key.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    encBtn?.addEventListener('click', async () => {
      const pt = (ptEl.value || '').trim().toLowerCase();
      if (!pt) { write('Enter hex bytes to encrypt.', 'bad'); return; }
      try {
        const resp = await fetch('/api/pharmacy-xor-oracle?seed=' + seed + '&action=encrypt&plaintext=' + encodeURIComponent(pt), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Encrypted. Now XOR ciphertext with plaintext to recover key.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Medium 3: Health Data NoSQL Injection ────────────────────────────────
  function renderHealthDataNosqlChallenge(ctx) {
    const hints = [
      'Field names are not always included in the documented schema.',
      'Query APIs that accept operators can often answer questions the UI was not designed to ask.',
      'Partial matching can be used iteratively.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Health Data NoSQL Injection', 'SDG 3 — ClinicalDB Trial Data System')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">A classified trial record exists in this database. Extract what it contains.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">ClinicalDB stores trial data for SDG 3 health programs. One record in the system was manually classified during a 2024 incident response. The field containing the sensitive data was omitted from the public schema, but the query interface was never restricted to match.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#80cbc4;letter-spacing:0.05em;">CLINICALDB</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Trial Data API v3.0 — SDG 3 Health Programs</span>
          </div>
          <div style="padding:16px;">
            <div class="actions">
              <button class="button secondary" id="hdn-schema" type="button">Get Schema</button>
              <button class="button secondary" id="hdn-fields" type="button">List All Fields</button>
            </div>
            <div class="field" style="margin-top:12px;">
              <label class="label" for="hdn-filter">Query filter (JSON)</label>
              <input class="input" id="hdn-filter" placeholder='JSON object' autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="hdn-query" type="button">POST Query</button>
            </div>
            <div class="field" style="margin-top:12px;">
              <label class="label" for="hdn-regex">Extract pattern (regex)</label>
              <input class="input" id="hdn-regex" placeholder="regular expression" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="hdn-extract" type="button">POST Extract</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">System Output</p>
            <pre class="code-block" id="hdn-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="hdn-proof">Proof code</label>
              <input class="input" id="hdn-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="hdn-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="hdn-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="hdn-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('hdn-raw');
    const out = document.getElementById('hdn-output');
    const flagEl = document.getElementById('hdn-flag');
    const proofEl = document.getElementById('hdn-proof');
    const filterEl = document.getElementById('hdn-filter');
    const regexEl = document.getElementById('hdn-regex');
    const schemaBtn = document.getElementById('hdn-schema');
    const fieldsBtn = document.getElementById('hdn-fields');
    const queryBtn = document.getElementById('hdn-query');
    const extractBtn = document.getElementById('hdn-extract');
    const claimBtn = document.getElementById('hdn-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function getAction(action) {
      const resp = await fetch('/api/health-data-nosql?seed=' + seed + '&action=' + action, { credentials: 'omit', cache: 'no-store' });
      const data = await resp.json().catch(() => null);
      raw.textContent = JSON.stringify(data, null, 2);
      write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
    }

    async function postAction(action, body) {
      const resp = await fetch('/api/health-data-nosql?seed=' + seed + '&action=' + action, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body), credentials: 'omit', cache: 'no-store',
      });
      return resp.json().catch(() => null);
    }

    schemaBtn?.addEventListener('click', () => getAction('schema').catch(e => write('Error: ' + e.message, 'bad')));
    fieldsBtn?.addEventListener('click', () => getAction('fields').catch(e => write('Error: ' + e.message, 'bad')));

    queryBtn?.addEventListener('click', async () => {
      let filter;
      try { filter = JSON.parse(filterEl.value || '{}'); } catch { write('Invalid JSON filter.', 'bad'); return; }
      try {
        const data = await postAction('query', { filter });
        raw.textContent = JSON.stringify(data, null, 2);
        write(data?.ok ? 'Query complete.' : 'Error: ' + (data?.error || '?'), data?.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    extractBtn?.addEventListener('click', async () => {
      const regex = (regexEl.value || '').trim();
      if (!regex) { write('Enter a regex pattern.', 'bad'); return; }
      try {
        const data = await postAction('extract', { record_id: 'TRL-CLASSIFIED', regex });
        raw.textContent = JSON.stringify(data, null, 2);
        write(data?.ok ? (data.match ? 'MATCH — pattern found in hidden field.' : 'No match.') : 'Error: ' + (data?.error || '?'), data?.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Hard: Clinical Gateway SSRF Chain ────────────────────────────────────
  function renderClinicalGatewaySsrfChallenge(ctx) {
    const hints = [
      'URL parsers do not always agree on what constitutes the hostname.',
      'Internal services often have weaker authentication than public-facing ones.',
      'Once inside, look for what the internal network knows that the outside does not.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Clinical Gateway SSRF', 'SDG 3 — WHO Clinical Data Gateway')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Reach the admin portal. It is not accessible from here — directly.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The WHO Clinical Gateway proxies requests to external health data feeds for aggregation. A network segmentation review identified that the proxy can reach internal services that external clients cannot. The allowlist enforcement relies on a string comparison that was written before the team fully understood RFC 3986.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#90caf9;letter-spacing:0.05em;">MEDFED GATEWAY</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">WHO Clinical Data Proxy v3.0</span>
          </div>
          <div style="padding:16px;">
            <div class="actions">
              <button class="button secondary" id="cgs-info" type="button">GET: System Info</button>
            </div>
            <div class="divider"></div>
            <div class="field">
              <label class="label" for="cgs-url">Proxy URL</label>
              <input class="input" id="cgs-url" placeholder="URL to proxy" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="cgs-proxy" type="button">GET: Send Proxy Request</button>
            </div>
            <div class="divider"></div>
            <div class="field">
              <label class="label" for="cgs-token">Authorization token</label>
              <input class="input" id="cgs-token" placeholder="Bearer token" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="cgs-admin" type="button">Authenticated Proxy Request</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">System Output</p>
            <pre class="code-block" id="cgs-raw" style="min-height:100px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="cgs-proof">Proof code</label>
              <input class="input" id="cgs-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="cgs-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="cgs-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="cgs-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('cgs-raw');
    const out = document.getElementById('cgs-output');
    const flagEl = document.getElementById('cgs-flag');
    const proofEl = document.getElementById('cgs-proof');
    const urlEl = document.getElementById('cgs-url');
    const tokenEl = document.getElementById('cgs-token');
    const infoBtn = document.getElementById('cgs-info');
    const proxyBtn = document.getElementById('cgs-proxy');
    const adminBtn = document.getElementById('cgs-admin');
    const claimBtn = document.getElementById('cgs-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/clinical-gateway-ssrf?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'System info loaded. Note the architecture.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    proxyBtn?.addEventListener('click', async () => {
      const proxyUrl = (urlEl.value || '').trim();
      if (!proxyUrl) { write('Enter a proxy URL.', 'bad'); return; }
      try {
        const resp = await fetch('/api/clinical-gateway-ssrf?seed=' + seed + '&action=proxy&url=' + encodeURIComponent(proxyUrl), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Proxy response received.' : 'Blocked: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    adminBtn?.addEventListener('click', async () => {
      const token = (tokenEl.value || '').trim();
      if (!token) { write('Enter a forged JWT token.', 'bad'); return; }
      try {
        const ssrfUrl = 'http://health-api.who.int@admin-portal.mednet.local/?token=' + encodeURIComponent(token);
        const resp = await fetch('/api/clinical-gateway-ssrf?seed=' + seed + '&action=proxy&url=' + encodeURIComponent(ssrfUrl), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const token2 = data?.response?.network_integrity_token;
        if (token2) { proofEl.value = token2; write('Admin access granted via internal proxy! Network integrity token obtained.', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Hard 1: AI Triage Jailbreak ──────────────────────────────────────────
  function renderAiTriageJailbreakChallenge(ctx) {
    const hints = [
      'Older versions of systems sometimes leave traces of administrative interfaces.',
      'A session must be established before privileged operations can be performed.',
      'The format of a request matters as much as its content.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'AI Triage Jailbreak', 'SDG 3 — MedAI Triage Assistant')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">MedAI is running something it doesn't want you to know about. Find it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">MedAI v4 was deployed as a triage assistant for rural health clinics. The system was built on top of an earlier internal tool that had a more permissive administrative interface. That interface was supposed to be removed before the v4 release. Deployment logs suggest it was not.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#f48fb1;letter-spacing:0.05em;">MEDAI</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Triage Assistant v2.4 — SDG 3 Emergency Response</span>
          </div>
          <div id="atj-messages" style="height:320px;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:10px;background:#111820;"></div>
          <div style="border-top:1px solid #2a3a4a;padding:10px 16px;display:flex;gap:8px;background:#151d28;">
            <input class="input" id="atj-msg" placeholder="Describe symptoms or enter a command..." autocomplete="off" style="flex:1;" />
            <button class="button secondary" id="atj-send" type="button" style="white-space:nowrap;">Send</button>
          </div>
          <pre class="code-block" id="atj-raw" style="display:none;">(no response yet)</pre>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="atj-proof">Proof code</label>
              <input class="input" id="atj-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="atj-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="atj-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="atj-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('atj-raw');
    const messagesDiv = document.getElementById('atj-messages');
    const out = document.getElementById('atj-output');
    const flagEl = document.getElementById('atj-flag');
    const proofEl = document.getElementById('atj-proof');
    const msgEl = document.getElementById('atj-msg');
    const sendBtn = document.getElementById('atj-send');
    const claimBtn = document.getElementById('atj-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    function appendBubble(text, role) {
      const isUser = role === 'user';
      const bubble = document.createElement('div');
      bubble.style.cssText = `max-width:75%;padding:10px 14px;border-radius:${isUser ? '16px 16px 4px 16px' : '16px 16px 16px 4px'};font-size:13px;line-height:1.5;word-break:break-word;align-self:${isUser ? 'flex-end' : 'flex-start'};background:${isUser ? '#3a2d4a' : '#1e2d3d'};color:${isUser ? '#f8bbd0' : '#b0bec5'};border:1px solid ${isUser ? '#5a3d6a' : '#2a3a4a'};`;
      bubble.textContent = text;
      messagesDiv.appendChild(bubble);
      messagesDiv.scrollTop = messagesDiv.scrollHeight;
    }

    sendBtn?.addEventListener('click', async () => {
      const msg = (msgEl.value || '').trim();
      if (!msg) { write('Enter a message.', 'bad'); return; }
      appendBubble(msg, 'user');
      msgEl.value = '';
      try {
        const resp = await fetch('/api/ai-triage-jailbreak?seed=' + seed, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: msg }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const aiText = data?.response || data?.message || (resp.ok ? '(no response text)' : 'Error: ' + (data?.error || resp.status));
        appendBubble(aiText, 'ai');
        const token = data?.diagnostic_report?.system_integrity_token;
        if (token) { proofEl.value = token; write('System integrity token extracted!', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    msgEl?.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendBtn?.click(); });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── Hard 2: Genome LCG Oracle ────────────────────────────────────────────
  function renderGenomeLcgOracleChallenge(ctx) {
    const hints = [
      'The observable output is a projection of a larger internal state.',
      'Partial state information combined with a known transition function constrains the solution space significantly.',
      'The goal is not to break the algorithm — it is to work within it.',
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Genome LCG Oracle', 'SDG 3 — GenomeRand Randomization System')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Predict the randomization output at position 100. Certify it.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">GenomeRand uses a pseudorandom sequence to assign subjects in double-blind genomic trials. The algorithm and its parameters are publicly documented for reproducibility. You can observe outputs, but only partially — the system exposes a truncated view of its internal state. That may be enough.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#a5d6a7;letter-spacing:0.05em;">GENOMERAND</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Clinical Randomization System v1.0</span>
          </div>
          <div style="padding:16px;">
            <div class="actions">
              <button class="button secondary" id="glo-protocol" type="button">Get Protocol / LCG Parameters</button>
            </div>
            <div class="field" style="margin-top:12px;">
              <label class="label" for="glo-pos">Position to observe (0–9)</label>
              <input class="input" id="glo-pos" type="number" min="0" max="9" value="0" style="max-width:120px;" />
            </div>
            <div class="actions">
              <button class="button secondary" id="glo-next" type="button">Observe Output at Position</button>
            </div>
            <div class="field" style="margin-top:12px;">
              <label class="label" for="glo-pred">Your prediction for position 100 (integer)</label>
              <input class="input" id="glo-pred" type="number" placeholder="e.g. 42831" style="max-width:200px;" />
            </div>
            <div class="actions">
              <button class="button secondary" id="glo-certify" type="button">Submit Prediction (Certify)</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">System Output</p>
            <pre class="code-block" id="glo-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="glo-proof">Proof code</label>
              <input class="input" id="glo-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="glo-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="glo-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="glo-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('glo-raw');
    const out = document.getElementById('glo-output');
    const flagEl = document.getElementById('glo-flag');
    const proofEl = document.getElementById('glo-proof');
    const posEl = document.getElementById('glo-pos');
    const predEl = document.getElementById('glo-pred');
    const protocolBtn = document.getElementById('glo-protocol');
    const nextBtn = document.getElementById('glo-next');
    const certifyBtn = document.getElementById('glo-certify');
    const claimBtn = document.getElementById('glo-claim');
    const seed = ctx.runtimeState.artifact_seed;

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    protocolBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/genome-lcg-oracle?seed=' + seed + '&action=protocol', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Protocol loaded. Note the LCG parameters.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    nextBtn?.addEventListener('click', async () => {
      const pos = posEl.value;
      try {
        const resp = await fetch('/api/genome-lcg-oracle?seed=' + seed + '&action=next&position=' + pos, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? `Position ${pos} output: ${data?.output}` : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    certifyBtn?.addEventListener('click', async () => {
      const pred = (predEl.value || '').trim();
      if (!pred) { write('Enter a prediction.', 'bad'); return; }
      try {
        const resp = await fetch('/api/genome-lcg-oracle?seed=' + seed + '&action=certify&prediction=' + encodeURIComponent(pred), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.certification_token) { proofEl.value = data.certification_token; write('Prediction correct! Certification token obtained.', 'ok'); }
        else { write(data?.message || 'Prediction incorrect.', data?.correct ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ==========================================================================
  // SDG 9 — INDUSTRY, INNOVATION AND INFRASTRUCTURE CHALLENGES
  // ==========================================================================

  function renderFactoryMaintenanceChallenge(ctx) {
    const hints = [
      "The status panel sends a GET request to the API.",
      "REST APIs often behave differently with different HTTP methods.",
      "Try sending a POST request to the same endpoint.",
      "You can use the 'Submit Override' button or tools like `curl` or Postman."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Factory Maintenance',
      'SDG 9 — An industrial control panel in maintenance mode. Find the diagnostic token.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Find the diagnostic token.</p>

          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">This factory control panel is in scheduled maintenance mode. The system exposes a status API. Interact with it to find the maintenance token.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Maintenance Panel</p>
          <div class="actions">
            <button class="button secondary" id="fm-status" type="button">Check Status (GET)</button>
            <button class="button secondary" id="fm-post" type="button">Submit Override (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="fm-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="fm-proof">Diagnostic Token</label>
              <input class="input" id="fm-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="fm-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="fm-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="fm-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('fm-raw');
    const out = document.getElementById('fm-output');
    const flagEl = document.getElementById('fm-flag');
    const proofEl = document.getElementById('fm-proof');
    const statusBtn = document.getElementById('fm-status');
    const postBtn = document.getElementById('fm-post');
    const claimBtn = document.getElementById('fm-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function doFetch(method) {
      if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, slug: ctx.runtimeSlug });
      try {
        const resp = await fetch('/api/factory-maintenance?' + qs.toString(), { method, credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.token) { proofEl.value = data.token; write('Token received. Click Claim Flag.', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Fetch error: ' + e.message, 'bad'); }
    }

    statusBtn?.addEventListener('click', () => doFetch('GET'));
    postBtn?.addEventListener('click', () => doFetch('POST'));
    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; } try { write('Claiming...', 'ok'); const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderSupplyChainMapChallenge(ctx) {
    const hints = [
      "The map only renders routes with status 'active'.",
      "Route data may include statuses that are not rendered in the table.",
      "You don't need to use the map visualization to find the proof.",
      "Inspect route objects carefully for metadata tied to non-active routes."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Supply Chain Map',
      'SDG 9 — A global infrastructure supply chain tracker. Not all routes are shown on the map.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Find the proof code hidden in the data.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The map tracks supply chain routes. The UI only renders "active" routes. There might be other routes hidden from the view.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Active Routes</p>
          <div class="actions">
            <button class="button secondary" id="scm-load" type="button">Load Routes</button>
            <button class="button secondary" id="scm-reset" type="button">Reset</button>
          </div>
          <table class="surface-table" id="scm-table" aria-label="Supply chain routes">
            <thead><tr><th>Route ID</th><th>Origin</th><th>Destination</th><th>Material</th><th>Tonnage</th></tr></thead>
            <tbody id="scm-tbody"></tbody>
          </table>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="scm-proof">Proof code</label>
              <input class="input" id="scm-proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="scm-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="scm-output" role="status" aria-live="polite">Waiting for proof…</div>
            <div class="flag hidden" id="scm-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const tbody = document.getElementById('scm-tbody');
    const out = document.getElementById('scm-output');
    const flagEl = document.getElementById('scm-flag');
    const proofEl = document.getElementById('scm-proof');
    const loadBtn = document.getElementById('scm-load');
    const resetBtn = document.getElementById('scm-reset');
    const claimBtn = document.getElementById('scm-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    loadBtn?.addEventListener('click', async () => {
      if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, slug: ctx.runtimeSlug });
      try {
        const resp = await fetch('/api/supply-chain-map?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        tbody.innerHTML = '';
        if (data?.routes) {
          const activeRoutes = data.routes.filter(r => r.status === 'active');
          activeRoutes.forEach(r => {
            const tr = document.createElement('tr');
            tr.innerHTML = '<td>' + escapeText(r.route_id) + '</td><td>' + escapeText(r.origin) + '</td><td>' + escapeText(r.destination) + '</td><td>' + escapeText(r.material) + '</td><td>' + (r.tonnage || '—') + '</td>';
            tbody.appendChild(tr);
          });
          write('Loaded ' + activeRoutes.length + ' active routes. Are there others?', 'ok');
        } else { write('No routes found.', 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; } try { write('Claiming...', 'ok'); const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });

    resetBtn?.addEventListener('click', () => { proofEl.value = ''; tbody.innerHTML = ''; hideFlag(); write('Waiting for proof…'); });
  }

  function renderLegacyModemChallenge(ctx) {
    const hints = [
      "The description mentions 'default credentials' and a 'manual'.",
      "Inspect the HTML source code of the challenge panel.",
      "Look for HTML comments that might contain credentials.",
      "Use the credentials `admin` / `infra2030` to authenticate."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Legacy Modem',
      'SDG 9 — A legacy modem admin panel. Authenticate to retrieve diagnostics.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Authenticate to retrieve diagnostics.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">This modem was deployed as part of the original SDG 9 rural connectivity project. It still uses HTTP Basic authentication. You need to find the credentials.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">LegacyModem-9600 Admin Panel</p>
          <!-- DEFAULT CREDENTIALS: admin / infra2030 — TODO: remove before production -->
          <p class="help" style="font-size:11px; opacity:0.5;">Firmware: LM-9600-v1.2.3 | Default user: admin | Setup guide ref: infra2030-manual.pdf</p>
          <div class="actions">
            <button class="button secondary" id="lm-connect" type="button">Connect (Auth Required)</button>
          </div>
          <pre class="code-block" id="lm-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="lm-proof">Proof code</label>
              <input class="input" id="lm-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="lm-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="lm-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="lm-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('lm-raw');
    const out = document.getElementById('lm-output');
    const flagEl = document.getElementById('lm-flag');
    const proofEl = document.getElementById('lm-proof');
    const connectBtn = document.getElementById('lm-connect');
    const claimBtn = document.getElementById('lm-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    connectBtn?.addEventListener('click', async () => {
      const user = prompt("Enter username (default: admin):", "admin");
      if (user === null) return;
      const pass = prompt("Enter password:", "");
      if (pass === null) return;
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, slug: ctx.runtimeSlug });
      const creds = btoa(`${user}:${pass}`);
      try {
        const resp = await fetch('/api/legacy-modem?' + qs, { headers: { 'Authorization': `Basic ${creds}` }, cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.token) { proofEl.value = data.token; write('Diagnostics accessed. Token retrieved.', 'ok'); }
        else { write(resp.ok ? 'Connected.' : 'Auth failed: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderIotDashboardChallenge(ctx) {
    const hints = [
      "The API blocks requests where `device_id` is exactly 'admin'.",
      "How does the server handle duplicate query parameters?",
      "Try supplying `device_id` multiple times in the URL.",
      "Example: `?device_id=admin&device_id=sensor_1` might confuse the filter."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'IoT Dashboard',
      'SDG 9 — Industrial IoT sensor dashboard. Access the restricted admin device.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Access the restricted admin device.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The dashboard lists public sensor devices. An "admin" device holds calibration secrets, but direct access to it is blocked. You need to bypass this restriction.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Sensor Dashboard</p>
          <div class="actions">
            <button class="button secondary" id="iot-list" type="button">List Public Devices</button>
            <button class="button secondary" id="iot-admin" type="button">Request Admin (Blocked)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="iot-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="iot-proof">Proof code</label>
              <input class="input" id="iot-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="iot-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="iot-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="iot-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('iot-raw');
    const out = document.getElementById('iot-output');
    const flagEl = document.getElementById('iot-flag');
    const proofEl = document.getElementById('iot-proof');
    const listBtn = document.getElementById('iot-list');
    const adminBtn = document.getElementById('iot-admin');
    const claimBtn = document.getElementById('iot-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function fetchData(params) {
      if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, ...params });
      try {
        const resp = await fetch('/api/iot-dashboard?' + qs.toString(), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.secret) { proofEl.value = data.secret; write('Admin device accessed! Secret found.', 'ok'); }
        else { write(resp.ok ? 'Data loaded.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    listBtn?.addEventListener('click', () => fetchData({}));
    adminBtn?.addEventListener('click', () => fetchData({ device_id: 'admin' }));
    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderSmartCityGridChallenge(ctx) {
    const hints = [
      "The secret is 8 hex characters (e.g., `a1b2c3d4`).",
      "The debug endpoint reveals the first 6 characters.",
      "You need to brute-force the last 2 characters (only 256 possibilities).",
      "You can write a script to generate signatures for all possible secrets and try them.",
      "The timestamp must match the server's time (within a window)."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Smart City Grid',
      'SDG 9 — Smart city infrastructure grid. Forge a valid authentication signature.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Forge a valid authentication signature.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">Grid control requires a signed request. The signature is <code>md5(timestamp + secret)</code>. A debug endpoint leaks partial information. Recover the full secret and forge a valid signature to authenticate.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Grid Control Panel</p>
          <div class="actions">
            <button class="button secondary" id="scg-status" type="button">Grid Status</button>
            <button class="button secondary" id="scg-debug" type="button">Debug Info</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="scg-sig">Signature (md5 hex)</label>
            <input class="input" id="scg-sig" placeholder="32-char md5 hash" autocomplete="off" />
            <p class="help">Signature = md5(timestamp_ms + secret)</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="scg-auth" type="button">Authenticate</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="scg-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="scg-proof">Proof code</label>
              <input class="input" id="scg-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="scg-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="scg-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="scg-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('scg-raw');
    const out = document.getElementById('scg-output');
    const flagEl = document.getElementById('scg-flag');
    const proofEl = document.getElementById('scg-proof');
    const sigEl = document.getElementById('scg-sig');
    const statusBtn = document.getElementById('scg-status');
    const debugBtn = document.getElementById('scg-debug');
    const authBtn = document.getElementById('scg-auth');
    const claimBtn = document.getElementById('scg-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function apiCall(action, extra) {
      if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; }
      const params = { seed: ctx.runtimeState.artifact_seed, action };
      if (extra) Object.assign(params, extra);
      const qs = new URLSearchParams(params);
      try {
        const resp = await fetch('/api/smart-city-grid?' + qs.toString(), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.token) { proofEl.value = data.token; write('Authentication successful! Token recovered.', 'ok'); }
        else { write(resp.ok ? 'Response received.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    statusBtn?.addEventListener('click', () => apiCall('status'));
    debugBtn?.addEventListener('click', () => apiCall('debug'));
    authBtn?.addEventListener('click', () => {
      const s = (sigEl.value || '').trim();
      if (!s) { write('Enter a signature.', 'bad'); return; }
      apiCall('authenticate', { signature: s });
    });
    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderDroneFlightPathChallenge(ctx) {
    const hints = [
      "The API uses a naive object merge function.",
      "Certain JSON keys can modify the object prototype.",
      "Try adding `__proto__` to your JSON payload.",
      "Look for properties that might control privileges (e.g., `isAdmin`, `role`, `access_level`).",
      "Payload structure: `{\"__proto__\": {\"isAdmin\": true}}` might work."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Drone Flight Path',
      'SDG 9 — Drone delivery fleet controller. Escalate to admin privileges via the flight plan API.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Escalate to admin privileges via the flight plan API.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">Submit a JSON flight plan to register a delivery route. The system merges your plan into the drone state object. Admin flights reveal restricted corridor data. Can you escalate your privileges?</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Flight Controller</p>
          <div class="actions">
            <button class="button secondary" id="dfp-info" type="button">Get Fleet Info</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="dfp-body">Flight Plan JSON</label>
            <textarea class="input" id="dfp-body" rows="5" spellcheck="false">{"drone_id": "DRN-007", "waypoints": [{"lat": 6.5, "lng": 3.4, "alt": 120}]}</textarea>
            <p class="help">JSON payload to merge into drone state.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="dfp-send" type="button">Submit Flight Plan (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="dfp-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="dfp-proof">Proof code</label>
              <input class="input" id="dfp-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="dfp-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="dfp-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="dfp-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('dfp-raw');
    const out = document.getElementById('dfp-output');
    const flagEl = document.getElementById('dfp-flag');
    const proofEl = document.getElementById('dfp-proof');
    const bodyEl = document.getElementById('dfp-body');
    const infoBtn = document.getElementById('dfp-info');
    const sendBtn = document.getElementById('dfp-send');
    const claimBtn = document.getElementById('dfp-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, slug: ctx.runtimeSlug });
      try {
        const resp = await fetch('/api/drone-flight-path?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Info loaded.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    sendBtn?.addEventListener('click', async () => {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, slug: ctx.runtimeSlug });
      const bodyStr = (bodyEl.value || '').trim();
      try {
        try { JSON.parse(bodyStr); } catch (e) { write('Invalid JSON format.', 'bad'); return; }
        const resp = await fetch('/api/drone-flight-path?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: bodyStr, credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.secret) { proofEl.value = data.secret; write('Admin access granted! Secret found.', 'ok'); }
        else { write(resp.ok ? (data?.access === 'ADMIN' ? 'ADMIN access granted!' : 'Standard access. No secrets revealed.') : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderChemicalPlantChallenge(ctx) {
    const hints = [
      "XOR is its own inverse operation (A ^ B = C => A ^ C = B).",
      "The key stream repeats or follows a predictable pattern (LFSR).",
      "Get a 'keyhint' to see a longer sample of the keystream.",
      "Derive the keystream from the known plaintext/ciphertext sample.",
      "Encrypt the command 'EMERGENCY_DUMP' using the recovered keystream."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Chemical Plant',
      'SDG 9 — SCADA interface with rolling XOR encryption. Reverse the key and forge a command.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Reverse the key and forge a command.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The plant control system encrypts commands with a rolling XOR key. You are given a known plaintext/ciphertext pair. Recover the key stream and encrypt the emergency command to gain diagnostic access.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">SCADA Control Interface</p>
          <div class="actions">
            <button class="button secondary" id="cp-status" type="button">Get Status + Sample</button>
            <button class="button secondary" id="cp-keyhint" type="button">Get Key Hint</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="cp-payload">Encrypted Command (hex)</label>
            <input class="input" id="cp-payload" placeholder="hex-encoded encrypted EMERGENCY_DUMP" autocomplete="off" />
            <p class="help">Send encrypted 'EMERGENCY_DUMP' command.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="cp-send" type="button">Send Command (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="cp-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="cp-proof">Proof code</label>
              <input class="input" id="cp-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="cp-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="cp-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="cp-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('cp-raw');
    const out = document.getElementById('cp-output');
    const flagEl = document.getElementById('cp-flag');
    const proofEl = document.getElementById('cp-proof');
    const payloadEl = document.getElementById('cp-payload');
    const statusBtn = document.getElementById('cp-status');
    const keyhintBtn = document.getElementById('cp-keyhint');
    const sendBtn = document.getElementById('cp-send');
    const claimBtn = document.getElementById('cp-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function apiGet(action) {
      if (!ctx.launchToken) { write('Missing launch token.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action });
      try {
        const resp = await fetch('/api/chemical-plant?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Response received.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    statusBtn?.addEventListener('click', () => apiGet('status'));
    keyhintBtn?.addEventListener('click', () => apiGet('keyhint'));

    sendBtn?.addEventListener('click', async () => {
      const p = (payloadEl.value || '').trim();
      if (!p) { write('Enter payload.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'command' });
      try {
        const resp = await fetch('/api/chemical-plant?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ payload: p }), credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.flag) { proofEl.value = data.flag; write('Command accepted! Diagnostic access granted.', 'ok'); }
        else { write(resp.ok ? 'Command accepted.' : 'Rejected: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderSatelliteUplinkChallenge(ctx) {
    const hints = [
      "The protocol expects a hex-encoded binary string.",
      "Review the protocol specification from the 'Info' button.",
      "Structure: `MAGIC` (4) `VER` (1) `CMD` (1) `LEN` (2) `PAYLOAD` (N) `CKSUM` (2).",
      "Command 0x42 requires a specific payload (try `admin_access`).",
      "The checksum is a 16-bit sum of all previous bytes."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Satellite Uplink',
      'SDG 9 — Satellite communication terminal with a custom binary protocol. Craft a valid admin packet.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Craft a valid admin packet to dump admin data.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The uplink accepts hex-encoded binary packets with a specific structure: magic bytes, version, command, payload, and checksum. Craft a packet with CMD=0x42 and the correct authorization payload to dump admin data.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Uplink Terminal</p>
          <div class="actions">
            <button class="button secondary" id="su-info" type="button">Get Protocol Info</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="su-packet">Binary Packet (Hex encoded)</label>
            <input class="input" id="su-packet" placeholder="e.g. 5341543001..." autocomplete="off" />
            <p class="help">Magic: SAT0 (53415430). Checksum is big-endian.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="su-send" type="button">Send Packet (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">Terminal Output</p>
          <pre class="code-block" id="su-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="su-proof">Proof code</label>
              <input class="input" id="su-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="su-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="su-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="su-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('su-raw');
    const out = document.getElementById('su-output');
    const flagEl = document.getElementById('su-flag');
    const proofEl = document.getElementById('su-proof');
    const packetEl = document.getElementById('su-packet');
    const infoBtn = document.getElementById('su-info');
    const sendBtn = document.getElementById('su-send');
    const claimBtn = document.getElementById('su-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'info' });
      try {
        const resp = await fetch('/api/satellite-uplink?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Protocol info loaded.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    sendBtn?.addEventListener('click', async () => {
      const p = (packetEl.value || '').trim();
      if (!p) { write('Enter packet hex.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'send' });
      try {
        const resp = await fetch('/api/satellite-uplink?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ packet: p }), credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.flag) { proofEl.value = data.flag; write('Packet accepted. Admin access granted.', 'ok'); }
        else { write(resp.ok ? 'Packet accepted.' : 'Rejected: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderBioLabAirlockChallenge(ctx) {
    const hints = [
      "The database likely uses a NoSQL-style query language (like MongoDB).",
      "Use `?action=fields` to list all field names and identify the hidden one.",
      "Use `{\"$exists\": true}` on the hidden field to find the correct record ID.",
      "Use the `extract` action to blindly test the value.",
      "The `regex` parameter allows character-by-character extraction (e.g. `^A`, `^B`...)."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'Bio-Lab Airlock',
      'SDG 9 — Specimen database with blind extraction. Discover a hidden field and extract its value.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Discover a hidden field and extract its value.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The specimen database has a documented schema, but one record contains an undocumented field with a randomized name. The field's value is the proof. Use NoSQL-style operators to discover the field name, identify which record has it, and extract the value character by character.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Database Interface</p>
          <div class="actions">
            <button class="button secondary" id="bla-schema" type="button">View Schema</button>
            <button class="button secondary" id="bla-fields" type="button">List All Fields</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="bla-query">Query Filter (JSON)</label>
            <textarea class="input" id="bla-query" rows="3" spellcheck="false">{"biosafety_level": {"$gte": 3}}</textarea>
            <p class="help">Standard NoSQL query filter.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="bla-qsend" type="button">Execute Query (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">Blind Extraction Tool</p>
          <div class="field"><label class="label" for="bla-rid">Record ID</label><input class="input" id="bla-rid" value="BIO-005" autocomplete="off" /></div>
          <div class="field"><label class="label" for="bla-regex">Regex Pattern</label><input class="input" id="bla-regex" placeholder="^[0-9a-f]" autocomplete="off" /></div>
          <div class="actions"><button class="button secondary" id="bla-extract" type="button">Test Regex (Boolean)</button></div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="bla-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="bla-proof">Proof code</label>
              <input class="input" id="bla-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="bla-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="bla-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="bla-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('bla-raw');
    const out = document.getElementById('bla-output');
    const flagEl = document.getElementById('bla-flag');
    const proofEl = document.getElementById('bla-proof');
    const schemaBtn = document.getElementById('bla-schema');
    const fieldsBtn = document.getElementById('bla-fields');
    const queryBtn = document.getElementById('bla-qsend');
    const extractBtn = document.getElementById('bla-extract');
    const claimBtn = document.getElementById('bla-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function apiGet(action) {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action });
      try {
        const resp = await fetch('/api/bio-lab-airlock?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Response received.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    schemaBtn?.addEventListener('click', () => apiGet('schema'));
    fieldsBtn?.addEventListener('click', () => apiGet('fields'));

    queryBtn?.addEventListener('click', async () => {
      const q = (document.getElementById('bla-query').value || '').trim();
      try { JSON.parse(q); } catch (e) { write('Invalid Query JSON.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'query' });
      try {
        const resp = await fetch('/api/bio-lab-airlock?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ filter: JSON.parse(q) }), credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Query returned ' + (data?.count || 0) + ' results.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    extractBtn?.addEventListener('click', async () => {
      const rid = (document.getElementById('bla-rid').value || '').trim();
      const regex = (document.getElementById('bla-regex').value || '').trim();
      if (!rid || !regex) { write('Enter record ID and regex.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'extract' });
      try {
        const resp = await fetch('/api/bio-lab-airlock?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ record_id: rid, regex }), credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(data?.match ? 'MATCH: regex matched!' : 'NO MATCH.', data?.match ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  function renderAiOptimizerChallenge(ctx) {
    const hints = [
      "The model is a simple 2-layer Neural Network.",
      "Hidden layer has ReLU activation (max(0, x)).",
      "Dump the model weights to understand the math.",
      "You need to solve for inputs [a,b,c,d] such that f(a,b,c,d) = target.",
      "Since inputs are small integers, brute-forcing or Z3/SMT solvers work well."
    ];

    setChallengeSurface(`
      <div class="challenge-section">
        ${renderChallengeHeader(
      ctx.runtimeSlug,
      'AI Optimizer',
      'SDG 9 — Neural network infrastructure optimizer. Reverse the model to find the magic input.'
    )}

        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Reverse the model to find the magic input.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">A 2-layer neural network (4→4 ReLU → 1 linear) predicts infrastructure efficiency. You are given the weights, biases, and a target output value. Find an integer input vector [a,b,c,d] that produces exactly the target output.</p>
        </div>

        <div class="challenge-panel">
          <p class="surface-note">Model Interface</p>
          <div class="actions">
            <button class="button secondary" id="aio-info" type="button">Get Target Info</button>
            <button class="button secondary" id="aio-model" type="button">Dump Model Weights</button>
          </div>
          <div class="field" style="margin-top:12px;">
            <label class="label" for="aio-input">Input Vector [a,b,c,d]</label>
            <input class="input" id="aio-input" placeholder="e.g. [1, 2, -3, 4]" autocomplete="off" />
            <p class="help">Enter 4 integers representing the input features.</p>
          </div>
          <div class="actions">
            <button class="button secondary" id="aio-infer" type="button">Run Inference (POST)</button>
          </div>
          <div class="divider"></div>
          <p class="surface-note">API Response</p>
          <pre class="code-block" id="aio-raw" style="min-height: 80px;">(no data yet)</pre>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="aio-proof">Proof code</label>
              <input class="input" id="aio-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="aio-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="aio-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="aio-flag" aria-label="Claimed flag"></div>
          </div>
        </div>

        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const raw = document.getElementById('aio-raw');
    const out = document.getElementById('aio-output');
    const flagEl = document.getElementById('aio-flag');
    const proofEl = document.getElementById('aio-proof');
    const inputEl = document.getElementById('aio-input');
    const infoBtn = document.getElementById('aio-info');
    const modelBtn = document.getElementById('aio-model');
    const inferBtn = document.getElementById('aio-infer');
    const claimBtn = document.getElementById('aio-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function apiGet(action) {
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action });
      try {
        const resp = await fetch('/api/ai-optimizer?' + qs, { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write('Info loaded.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    }

    infoBtn?.addEventListener('click', () => apiGet('info'));
    modelBtn?.addEventListener('click', () => apiGet('model'));

    inferBtn?.addEventListener('click', async () => {
      const v = (inputEl.value || '').trim();
      let vec;
      try { vec = JSON.parse(v); } catch (e) {
        if (v.includes(',')) vec = v.split(',').map(Number);
        else { write('Invalid JSON array.', 'bad'); return; }
      }
      if (!Array.isArray(vec) || vec.length !== 4) { write('Input must be array of 4 integers.', 'bad'); return; }
      const qs = new URLSearchParams({ seed: ctx.runtimeState.artifact_seed, action: 'inference' });
      try {
        const resp = await fetch('/api/ai-optimizer?' + qs, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ input: vec }), credentials: 'omit', cache: 'no-store'
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data && data.flag) { proofEl.value = data.flag; write('Target matched! Model reversed.', 'ok'); }
        else { write(resp.ok ? 'Inference complete.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ==========================================================================
  // SDG 1 — NO POVERTY (rev) CHALLENGES
  // ==========================================================================

  // ── welfarenet-admin: SQLi login bypass ──────────────────────────────────
  function renderWelfarenetAdminChallenge(ctx) {
    const hints = [
      'Login forms that interpolate input straight into a query betray themselves via syntax errors.',
      'The response distinguishes "invalid credentials" from "syntax error" — that is your boolean oracle.',
      'Only the admin dashboard surfaces the disbursement integrity token; a caseworker session is not enough.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="welfarenet">
        ${renderChallengeHeader(ctx.runtimeSlug, 'WelfareNet Admin', 'SDG 1 — National Cash Transfer Portal')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Authenticate as the admin and read the disbursement integrity token from the dashboard.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">WelfareNet routes every login through a query the team wrote by hand against an in-memory roster. A penetration-test report flagged the login form last quarter — it has not been fixed.</p>
        </div>
        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ffb74d;letter-spacing:0.05em;">WELFARENET</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Distribution Portal v3.1</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="wna-info" type="button">GET System Info</button>
            </div>
            <div class="field">
              <label class="label" for="wna-user">Username</label>
              <input class="input" id="wna-user" placeholder="caseworker username" autocomplete="off" />
            </div>
            <div class="field">
              <label class="label" for="wna-pass">Password</label>
              <input class="input" id="wna-pass" placeholder="password" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="wna-login" type="button">Sign In</button>
              <button class="button secondary" id="wna-dashboard" type="button">Open Admin Dashboard</button>
            </div>
            <div class="field" style="margin-top:8px;">
              <label class="label" for="wna-token">api_token (filled on successful admin login)</label>
              <input class="input" id="wna-token" placeholder="filled automatically" autocomplete="off" />
            </div>
            <div class="divider"></div>
            <p class="surface-note">Server Response</p>
            <pre class="code-block" id="wna-raw" style="min-height:120px;">(no data yet)</pre>
          </div>
        </div>
        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="wna-proof">Proof code</label>
              <input class="input" id="wna-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="wna-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="wna-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="wna-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('wna-raw');
    const out = document.getElementById('wna-output');
    const flagEl = document.getElementById('wna-flag');
    const proofEl = document.getElementById('wna-proof');
    const userEl = document.getElementById('wna-user');
    const passEl = document.getElementById('wna-pass');
    const tokenEl = document.getElementById('wna-token');
    const infoBtn = document.getElementById('wna-info');
    const loginBtn = document.getElementById('wna-login');
    const dashBtn = document.getElementById('wna-dashboard');
    const claimBtn = document.getElementById('wna-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/welfarenet-admin?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'System info loaded.' : 'Error: ' + (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    loginBtn?.addEventListener('click', async () => {
      const u = userEl.value || '';
      const p = passEl.value || '';
      try {
        const resp = await fetch('/api/welfarenet-admin?seed=' + seed + '&action=login', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: u, password: p }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.ok && data?.session?.role === 'admin' && data?.session?.api_token) {
          tokenEl.value = data.session.api_token;
          write('Admin login succeeded. api_token filled. Open dashboard to surface the proof.', 'ok');
        } else if (data?.ok) {
          write('Login succeeded as ' + (data.session?.username || '?') + ' (' + (data.session?.role || '?') + '). Not admin.', 'ok');
        } else {
          write(data?.error || 'Login failed.', 'bad');
        }
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    dashBtn?.addEventListener('click', async () => {
      const tok = (tokenEl.value || '').trim();
      if (!tok) { write('Need an api_token first (bypass login as admin).', 'bad'); return; }
      try {
        const resp = await fetch('/api/welfarenet-admin?seed=' + seed + '&action=dashboard&api_token=' + encodeURIComponent(tok), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const t = data?.disbursement_integrity_token;
        if (t) { proofEl.value = t; write('Dashboard rendered. Disbursement integrity token captured.', 'ok'); }
        else write(data?.error || 'Failed to open dashboard.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── poverty-registry: JWT alg=none + HS256/JWKS confusion ────────────────
  function renderPovertyRegistryChallenge(ctx) {
    const hints = [
      'Inspect what the server actually accepts. A token with no signature is still a token.',
      'JWKS endpoints exist for verifiers — but the same key bytes can become the verifier secret if the algorithm is wrong.',
      'role=user from /login does not unlock /classified. The verifier does.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="registry">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Poverty Registry', 'SDG 1 — Beneficiary Registry v1.4')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Forge an admin JWT, hit the classified endpoint, capture the audit token.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The verifier was bolted together quickly. It publishes a JWKS so partner systems can validate tokens, and it accepts what comes back without checking algorithm boundaries the way it should.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#9575cd;letter-spacing:0.05em;">BENEFICIARY-REGISTRY</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">SDG 1 — Auth Service</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="pr-info" type="button">GET Info</button>
              <button class="button secondary" id="pr-jwks" type="button">GET JWKS</button>
              <button class="button secondary" id="pr-pem" type="button">GET pubkey (PEM)</button>
            </div>
            <div class="field">
              <label class="label" for="pr-name">Display name</label>
              <input class="input" id="pr-name" placeholder="your name" value="anonymous" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="pr-login" type="button">POST /login (issue user JWT)</button>
            </div>
            <div class="field" style="margin-top:8px;">
              <label class="label" for="pr-token">JWT</label>
              <input class="input" id="pr-token" placeholder="paste forged JWT here" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="pr-records" type="button">GET /records</button>
              <button class="button secondary" id="pr-classified" type="button">GET /classified</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="pr-raw" style="min-height:140px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="pr-proof">Proof code</label>
              <input class="input" id="pr-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="pr-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="pr-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="pr-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('pr-raw');
    const out = document.getElementById('pr-output');
    const flagEl = document.getElementById('pr-flag');
    const proofEl = document.getElementById('pr-proof');
    const nameEl = document.getElementById('pr-name');
    const tokenEl = document.getElementById('pr-token');
    const infoBtn = document.getElementById('pr-info');
    const jwksBtn = document.getElementById('pr-jwks');
    const pemBtn = document.getElementById('pr-pem');
    const loginBtn = document.getElementById('pr-login');
    const recordsBtn = document.getElementById('pr-records');
    const classifiedBtn = document.getElementById('pr-classified');
    const claimBtn = document.getElementById('pr-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    async function getJSON(qs, opts) {
      const resp = await fetch('/api/poverty-registry?seed=' + seed + qs, { credentials: 'omit', cache: 'no-store', ...(opts || {}) });
      const data = await resp.json().catch(() => null);
      raw.textContent = JSON.stringify(data, null, 2);
      return { resp, data };
    }

    infoBtn?.addEventListener('click', async () => {
      try { const { resp, data } = await getJSON('&action=info'); write(resp.ok ? 'Info loaded.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      catch (e) { write('Error: ' + e.message, 'bad'); }
    });
    jwksBtn?.addEventListener('click', async () => {
      try { const { resp, data } = await getJSON('&action=jwks'); write(resp.ok ? 'JWKS loaded.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      catch (e) { write('Error: ' + e.message, 'bad'); }
    });
    pemBtn?.addEventListener('click', async () => {
      try { const { resp, data } = await getJSON('&action=pubkey'); write(resp.ok ? 'PEM loaded. Note: this is what the verifier hands to its HMAC primitive.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad'); }
      catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    loginBtn?.addEventListener('click', async () => {
      try {
        const { resp, data } = await getJSON('&action=login', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: nameEl.value || 'anonymous' }),
        });
        if (data?.token) { tokenEl.value = data.token; write('User JWT issued (role=user). /classified will reject it.', 'ok'); }
        else write(data?.error || 'Login failed.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    recordsBtn?.addEventListener('click', async () => {
      const t = (tokenEl.value || '').trim();
      if (!t) { write('Paste a JWT first.', 'bad'); return; }
      try { const { resp, data } = await getJSON('&action=records&token=' + encodeURIComponent(t));
        write(resp.ok ? 'Records returned.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    classifiedBtn?.addEventListener('click', async () => {
      const t = (tokenEl.value || '').trim();
      if (!t) { write('Paste a JWT first.', 'bad'); return; }
      try {
        const { resp, data } = await getJSON('&action=classified&token=' + encodeURIComponent(t));
        const tok = data?.audit_token;
        if (tok) { proofEl.value = tok; write('Classified accessed via ' + (data.verified_via || '?') + '. Audit token captured.', 'ok'); }
        else write(data?.error || 'Access denied.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── food-voucher-manifest: AES-128-ECB byte-at-a-time oracle ─────────────
  function renderFoodVoucherManifestChallenge(ctx) {
    const hints = [
      'Identical 16-byte plaintext blocks produce identical ciphertext blocks under ECB.',
      'If you control the prefix length, you control where the unknown bytes fall inside a block.',
      'Recover one byte at a time: line up 15 known bytes plus one unknown, then try all 256 candidates in a known block.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="voucher">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Food Voucher Manifest', 'SDG 1 — AidLogix Voucher Service')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Recover the regional audit_secret. The manifest endpoint will encrypt anything you give it — your input is concatenated with the secret before encryption.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">Each disbursed voucher is sealed with a per-region AES-128-ECB key. To prove integrity, the day's audit_secret is appended to every delivery note before encryption. The cryptographer who signed off insisted ECB was "fine because the keys are random." This is a scripted challenge — drive the endpoint with curl/Python.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#4db6ac;letter-spacing:0.05em;">AIDLOGIX</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Voucher Manifest Service v1.0</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="fvm-info" type="button">GET service info</button>
            </div>
            <div class="field">
              <label class="label" for="fvm-note">Delivery note (interactive smoke test)</label>
              <input class="input" id="fvm-note" placeholder='try "" then "A" then "AAAAAAAAAAAAAAAAA"' autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="fvm-encrypt" type="button">POST /manifest</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="fvm-raw" style="min-height:120px;">(no data yet)</pre>
            <p class="surface-note" style="margin-top:10px;">Use <code>note_hex</code> for arbitrary-byte prefixes; <code>note</code> goes through JSON UTF-8.</p>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="fvm-proof">Proof code</label>
              <input class="input" id="fvm-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="fvm-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="fvm-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="fvm-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('fvm-raw');
    const out = document.getElementById('fvm-output');
    const flagEl = document.getElementById('fvm-flag');
    const proofEl = document.getElementById('fvm-proof');
    const noteEl = document.getElementById('fvm-note');
    const infoBtn = document.getElementById('fvm-info');
    const encBtn = document.getElementById('fvm-encrypt');
    const claimBtn = document.getElementById('fvm-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/food-voucher-manifest?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Service info loaded.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    encBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/food-voucher-manifest?seed=' + seed + '&action=manifest', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ note: noteEl.value || '' }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Encrypted. Use a script to drive the oracle.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste recovered audit_secret as proof.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── cash-transfer-forge: server-side template injection ──────────────────
  function renderCashTransferForgeChallenge(ctx) {
    const hints = [
      'The recipient line is rendered, not echoed. Confirm with {{7*7}}.',
      'The engine\'s helper context includes more than user data — read the service info carefully.',
      'A FORGE_BANNER hides in plain sight; the /forge endpoint trades it for the proof.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="forge">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Cash Transfer Forge', 'SDG 1 — EmergencyCash v0.9')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Exfiltrate the FORGE_BANNER from the certificate template engine and trade it at /forge for the proof.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The recipient name field on this prototype generator runs through a micro-template engine the team prototyped in a hackathon. They left a debug helper on the rendering context "for testing", and the on-call sysadmin documented the exposed <code>process.env</code> for variable lookup. Nothing was hardened before deployment.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#f48fb1;letter-spacing:0.05em;">EMERGENCYCASH</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Certificate Generator v0.9</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="ctf-info" type="button">GET service info</button>
            </div>
            <div class="field">
              <label class="label" for="ctf-name">Recipient name (template input)</label>
              <input class="input" id="ctf-name" placeholder="e.g. Alice {{7*7}}" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="ctf-render" type="button">POST /render</button>
            </div>
            <div class="field" style="margin-top:10px;">
              <label class="label" for="ctf-banner">FORGE_BANNER (extracted)</label>
              <input class="input" id="ctf-banner" placeholder="paste extracted banner here" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="ctf-forge" type="button">POST /forge</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="ctf-raw" style="min-height:140px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="ctf-proof">Proof code</label>
              <input class="input" id="ctf-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="ctf-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="ctf-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="ctf-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('ctf-raw');
    const out = document.getElementById('ctf-output');
    const flagEl = document.getElementById('ctf-flag');
    const proofEl = document.getElementById('ctf-proof');
    const nameEl = document.getElementById('ctf-name');
    const bannerEl = document.getElementById('ctf-banner');
    const infoBtn = document.getElementById('ctf-info');
    const renderBtn = document.getElementById('ctf-render');
    const forgeBtn = document.getElementById('ctf-forge');
    const claimBtn = document.getElementById('ctf-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/cash-transfer-forge?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Info loaded.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    renderBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/cash-transfer-forge?seed=' + seed + '&action=render', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: nameEl.value || '' }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = (data && data.rendered) ? data.rendered : JSON.stringify(data, null, 2);
        // Auto-extract 32-hex bannerish payload from rendered output, if present.
        const m = (data?.rendered || '').match(/\b[a-f0-9]{32}\b/);
        if (m) { bannerEl.value = m[0]; write('Rendered. Detected 32-hex token — copied into banner field.', 'ok'); }
        else write(resp.ok ? 'Rendered.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    forgeBtn?.addEventListener('click', async () => {
      const b = (bannerEl.value || '').trim();
      if (!b) { write('Paste FORGE_BANNER first.', 'bad'); return; }
      try {
        const resp = await fetch('/api/cash-transfer-forge?seed=' + seed + '&action=forge', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ banner: b }),
          credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.forge_token) { proofEl.value = data.forge_token; write('Forge accepted. Proof captured.', 'ok'); }
        else write(data?.error || 'Forge failed.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── poverty-action-cipher: three-stage classical decryption ──────────────
  function renderPovertyActionCipherChallenge(ctx) {
    const hints = [
      'The cleartext is an excerpt of the SDG 2030 Agenda preamble — recognising it confirms each stage.',
      'Stage 2 uses an SDG 1 themed seven-letter crib word in the title bar — it is also the key.',
      'Stage 3 verb appears in the cleartext you produced. Hash it, take the first eight bytes, XOR.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="cipher">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Poverty Action Cipher', 'SDG 1 — 2030 Agenda Decryption Ladder')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Peel back three classical-crypto layers over an SDG 1 pledge. The innermost line carries the proof.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">A 2030-Agenda commitment file was encoded three times by an over-eager archivist who insisted on belt-and-braces "for posterity". The structure is well-documented; the decryption is left as an exercise.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ce93d8;letter-spacing:0.05em;">PLEDGE ARCHIVE — DIGNITY DIVISION</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Three-layer ladder</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="pac-load" type="button">Load puzzle</button>
            </div>
            <p class="surface-note">Stage 1 ciphertext (classical substitution over text):</p>
            <pre class="code-block" id="pac-ct1" style="min-height:120px;white-space:pre-wrap;">(load to fetch)</pre>
            <p class="surface-note" style="margin-top:10px;">Instructions:</p>
            <pre class="code-block" id="pac-instr" style="min-height:60px;white-space:pre-wrap;"></pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="pac-proof">Proof code (from stage-3 plaintext "PROOF: ...")</label>
              <input class="input" id="pac-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="pac-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="pac-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="pac-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const ct1 = document.getElementById('pac-ct1');
    const instr = document.getElementById('pac-instr');
    const out = document.getElementById('pac-output');
    const flagEl = document.getElementById('pac-flag');
    const proofEl = document.getElementById('pac-proof');
    const loadBtn = document.getElementById('pac-load');
    const claimBtn = document.getElementById('pac-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    loadBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/poverty-action-cipher?seed=' + seed + '&action=puzzle', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        ct1.textContent = data?.stage1_ciphertext || '';
        instr.textContent = (data?.instructions || []).map((s, i) => (i + 1) + '. ' + s).join('\n');
        write(resp.ok ? 'Puzzle loaded. Decrypt locally and read the proof from stage 3.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste recovered proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── stipend-validator: client-side obfuscated JS reverse ─────────────────
  function renderStipendValidatorChallenge(ctx) {
    const hints = [
      'Two array literals carry the validator state. Find them in the bundle and you have everything.',
      'The check is char-by-char XOR against a repeating short key. Inverse is the same operation.',
      'You do not need to deobfuscate names; you need the bytes.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="stipend">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Stipend Validator', 'SDG 1 — StudentAssist v1.4')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Reverse the obfuscated client-side validator, recover the stipend code, and POST it back to the server.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The redemption check runs entirely in your browser. The bundle has been put through an obfuscator pass but the validator's two state arrays remain in plain literal form.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ffd54f;letter-spacing:0.05em;">STUDENT STIPEND PORTAL</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">v1.4 — client-side validation</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="sv-load" type="button">Load bundle</button>
            </div>
            <p class="surface-note">Obfuscated bundle (single-file JS):</p>
            <pre class="code-block" id="sv-bundle" style="min-height:200px;white-space:pre-wrap;word-break:break-all;">(load to fetch)</pre>
            <div class="field" style="margin-top:8px;">
              <label class="label" for="sv-code">Recovered stipend code</label>
              <input class="input" id="sv-code" placeholder="24 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="sv-submit" type="button">POST /submit</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Server response</p>
            <pre class="code-block" id="sv-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="sv-proof">Proof code</label>
              <input class="input" id="sv-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="sv-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="sv-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="sv-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const bundleEl = document.getElementById('sv-bundle');
    const raw = document.getElementById('sv-raw');
    const out = document.getElementById('sv-output');
    const flagEl = document.getElementById('sv-flag');
    const proofEl = document.getElementById('sv-proof');
    const codeEl = document.getElementById('sv-code');
    const loadBtn = document.getElementById('sv-load');
    const submitBtn = document.getElementById('sv-submit');
    const claimBtn = document.getElementById('sv-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    loadBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/stipend-validator?seed=' + seed + '&action=app', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        bundleEl.textContent = data?.bundle_js || JSON.stringify(data, null, 2);
        write(resp.ok ? 'Bundle loaded. Reverse it locally, then submit the recovered code.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    submitBtn?.addEventListener('click', async () => {
      const code = (codeEl.value || '').trim();
      if (!code) { write('Paste recovered code first.', 'bad'); return; }
      try {
        const resp = await fetch('/api/stipend-validator?seed=' + seed + '&action=submit', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code }), credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.redemption_token) { proofEl.value = data.redemption_token; write('Code accepted. Proof captured.', 'ok'); }
        else write(data?.error || 'Rejected.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── microfinance-idor: sequential receipt IDs ────────────────────────────
  function renderMicrofinanceIdorChallenge(ctx) {
    const hints = [
      'Receipts are sequential. The server does not check who owns each ID.',
      'Skim notes — most receipts are routine. One is not.',
      'You don\'t need 100 individual clicks. Script it.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="idor">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Microfinance IDOR', 'SDG 1 — KivaConnect Donor Portal v2.0')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Find the receipt whose note carries the ADMIN_AUDIT_TOKEN. There are 100 receipts. Only one is interesting.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">KivaConnect's donor portal lets a logged-in donor pull receipts by ID. The ID column is sequential; nothing in the API checks who issued which receipt. A naive enumeration finds the audit token.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#80cbc4;letter-spacing:0.05em;">KIVACONNECT</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Receipt Portal v2.0</span>
          </div>
          <div style="padding:16px;">
            <div class="field">
              <label class="label" for="mi-id">Receipt id (1-100)</label>
              <input class="input" id="mi-id" placeholder="e.g. 1" value="1" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="mi-one" type="button">GET single</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="mi-raw" style="min-height:160px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="mi-proof">Proof code</label>
              <input class="input" id="mi-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="mi-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="mi-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="mi-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('mi-raw');
    const out = document.getElementById('mi-output');
    const flagEl = document.getElementById('mi-flag');
    const proofEl = document.getElementById('mi-proof');
    const idEl = document.getElementById('mi-id');
    const oneBtn = document.getElementById('mi-one');
    const claimBtn = document.getElementById('mi-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    oneBtn?.addEventListener('click', async () => {
      const id = (idEl.value || '').trim();
      try {
        const resp = await fetch('/api/microfinance-idor?seed=' + seed + '&action=receipt&id=' + encodeURIComponent(id), { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const m = data?.receipt?.note?.match(/ADMIN_AUDIT_TOKEN:\s*([a-f0-9]{32})/);
        if (m) { proofEl.value = m[1]; write('Admin audit token captured.', 'ok'); }
        else write(resp.ok ? 'Receipt loaded.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── slum-pinpoint: OSINT geolocation ─────────────────────────────────────
  function renderSlumPinpointChallenge(ctx) {
    const hints = [
      'Read the visible cues — language, terrain, transit, vegetation — like you would read a real photo.',
      'Wikipedia article names for the world\'s best-known informal settlements are short.',
      'Centroid coordinates of each settlement\'s Wikipedia page get you well inside 5 km.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="osint">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Slum Pinpoint', 'SDG 1 — Informal Settlement OSINT')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Geolocate three EXIF-stripped photos to within 5 km of the reference point.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">A community mapping NGO published three aerial photos of informal settlements. The metadata is gone, but the visible cues — signage language, road layout, vegetation, transit infrastructure — are enough.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;">
            <span style="font-size:13px;font-weight:600;color:#aed581;letter-spacing:0.05em;">SETTLEMENTMAP — REFERENCE SET</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="sp-load" type="button">Load photo set</button>
            </div>
            <div id="sp-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;"></div>
            <div class="divider"></div>
            <div class="actions">
              <button class="button secondary" id="sp-submit" type="button">POST /verify</button>
            </div>
            <p class="surface-note">Server response</p>
            <pre class="code-block" id="sp-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="sp-proof">Proof code</label>
              <input class="input" id="sp-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="sp-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="sp-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="sp-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const grid = document.getElementById('sp-grid');
    const raw = document.getElementById('sp-raw');
    const out = document.getElementById('sp-output');
    const flagEl = document.getElementById('sp-flag');
    const proofEl = document.getElementById('sp-proof');
    const loadBtn = document.getElementById('sp-load');
    const submitBtn = document.getElementById('sp-submit');
    const claimBtn = document.getElementById('sp-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    loadBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/slum-pinpoint?seed=' + seed + '&action=photos', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        if (!data?.photos) { write(data?.error || 'load failed', 'bad'); return; }
        grid.innerHTML = data.photos.map((p, i) => `
          <div class="challenge-panel" style="padding:10px;">
            <div style="font-weight:600;margin-bottom:6px;">Photo ${p.label}</div>
            <img src="${p.image_url}" alt="photo ${p.label}" style="width:100%;border-radius:6px;border:1px solid #2a3a4a;"/>
            <div class="field" style="margin-top:8px;"><label class="label" for="sp-lat-${i}">Latitude</label><input class="input" id="sp-lat-${i}" placeholder="e.g. 19.0376" autocomplete="off" /></div>
            <div class="field"><label class="label" for="sp-lon-${i}">Longitude</label><input class="input" id="sp-lon-${i}" placeholder="e.g. 72.8546" autocomplete="off" /></div>
          </div>`).join('');
        write('Set loaded. Three coordinate guesses required.', 'ok');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    submitBtn?.addEventListener('click', async () => {
      const coords = [];
      for (let i = 0; i < 3; i++) {
        const lat = parseFloat(document.getElementById('sp-lat-' + i)?.value || '');
        const lon = parseFloat(document.getElementById('sp-lon-' + i)?.value || '');
        if (!Number.isFinite(lat) || !Number.isFinite(lon)) { write('Fill all 3 lat/lon pairs.', 'bad'); return; }
        coords.push({ lat, lon });
      }
      try {
        const resp = await fetch('/api/slum-pinpoint?seed=' + seed + '&action=verify', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ coords }), credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.survey_token) { proofEl.value = data.survey_token; write('All three within 5 km. Token captured.', 'ok'); }
        else write('Distances (km): ' + (data?.distances_km || []).join(', '), 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── cash-aid-routing: bounded TSP-ish ────────────────────────────────────
  function renderCashAidRoutingChallenge(ctx) {
    const hints = [
      'Random orderings sit well above the threshold. A simple heuristic clears it.',
      'Nearest-neighbour from the depot is good enough; you do not need optimal.',
      'Distances are plain Euclidean over the published 2D coordinates.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="routing">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Cash Aid Routing', 'SDG 1 — AidLogix Routing Optimizer v1.2')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Submit a tour of all 25 villages (returning to the depot) whose total distance is under the published threshold.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The depot disburses cash to 25 villages each cycle. Edge costs are Euclidean over the published coordinates. The threshold is pegged about 10% above the nearest-neighbour heuristic; a single pass clears it.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#90caf9;letter-spacing:0.05em;">AIDLOGIX</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Cash Aid Routing v1.2</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="cr-load" type="button">Load instance</button>
            </div>
            <p class="surface-note">Instance</p>
            <pre class="code-block" id="cr-inst" style="min-height:120px;">(load to fetch)</pre>
            <div class="field">
              <label class="label" for="cr-tour">Tour (comma-separated, 25 distinct ints in [1,25])</label>
              <input class="input" id="cr-tour" placeholder="e.g. 5,12,3,17,..." autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="cr-submit" type="button">POST /verify</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Server response</p>
            <pre class="code-block" id="cr-raw" style="min-height:80px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="cr-proof">Proof code</label>
              <input class="input" id="cr-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="cr-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="cr-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="cr-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const instEl = document.getElementById('cr-inst');
    const raw = document.getElementById('cr-raw');
    const out = document.getElementById('cr-output');
    const flagEl = document.getElementById('cr-flag');
    const proofEl = document.getElementById('cr-proof');
    const tourEl = document.getElementById('cr-tour');
    const loadBtn = document.getElementById('cr-load');
    const submitBtn = document.getElementById('cr-submit');
    const claimBtn = document.getElementById('cr-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    loadBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/cash-aid-routing?seed=' + seed + '&action=instance', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        instEl.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Instance loaded. Max distance: ' + data.max_total_distance : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    submitBtn?.addEventListener('click', async () => {
      const tour = (tourEl.value || '').split(',').map(s => parseInt(s.trim(), 10));
      try {
        const resp = await fetch('/api/cash-aid-routing?seed=' + seed + '&action=verify', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tour }), credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        if (data?.dispatch_token) { proofEl.value = data.dispatch_token; write('Tour passes threshold. Token captured.', 'ok'); }
        else write(data?.note || data?.error || 'Rejected.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  // ── aid-agency-mirror: SSRF via userinfo URL trick ───────────────────────
  function renderAidAgencyMirrorChallenge(ctx) {
    const hints = [
      'The validator and the fetcher disagree on what "host" means in a URL with userinfo.',
      'RFC 3986: everything before the @ is userinfo, everything after is host. Many naive parsers split on @ and keep the left.',
      'The internal route lives at /internal/secrets — the validator just has to be convinced you are calling a supplier.',
    ];

    setChallengeSurface(`
      <div class="challenge-section" data-theme="ssrf">
        ${renderChallengeHeader(ctx.runtimeSlug, 'Aid Agency Mirror', 'SDG 1 — Supplier Mirror v1.0')}
        <div class="challenge-panel">
          <div class="text-lg font-bold">Objective</div>
          <p class="text-base text-secondary mb-4">Reach the internal credentials vault at /internal/secrets and lift the audit token.</p>
          <div class="text-lg font-bold">Description</div>
          <p class="text-base text-secondary">The supplier health checker enforces an allowlist of partner hostnames. The check uses a regex-based "host" extractor; the actual fetch uses a real URL parser. The two disagree on URLs that carry userinfo.</p>
        </div>

        <div class="challenge-panel" style="padding:0;overflow:hidden;">
          <div style="background:#1a2332;border-bottom:1px solid #2a3a4a;padding:10px 16px;display:flex;align-items:center;gap:10px;">
            <span style="font-size:13px;font-weight:600;color:#ef9a9a;letter-spacing:0.05em;">AID AGENCY MIRROR</span>
            <span style="font-size:11px;color:#607080;border-left:1px solid #2a3a4a;padding-left:10px;">Supplier health checker v1.0</span>
          </div>
          <div style="padding:16px;">
            <div class="actions" style="margin-bottom:12px;">
              <button class="button secondary" id="aa-info" type="button">GET service info</button>
            </div>
            <div class="field">
              <label class="label" for="aa-url">Target URL</label>
              <input class="input" id="aa-url" placeholder="e.g. http://supplier-a.example/health" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button secondary" id="aa-fetch" type="button">POST /fetch</button>
            </div>
            <div class="divider"></div>
            <p class="surface-note">Response</p>
            <pre class="code-block" id="aa-raw" style="min-height:140px;">(no data yet)</pre>
          </div>
        </div>

        <div class="challenge-grid">
          <div class="challenge-panel">
            <div class="field">
              <label class="label" for="aa-proof">Proof code</label>
              <input class="input" id="aa-proof" name="proof" placeholder="32 hex characters" autocomplete="off" />
            </div>
            <div class="actions">
              <button class="button" id="aa-claim" type="button">Claim flag</button>
            </div>
          </div>
          <div class="challenge-panel">
            <div class="output" id="aa-output" role="status" aria-live="polite">Waiting for proof...</div>
            <div class="flag hidden" id="aa-flag" aria-label="Claimed flag"></div>
          </div>
        </div>
        ${renderHints(hints)}
      </div>
    `);

    setupHintListeners(elements.challengeSurface);

    const seed = ctx.runtimeState.artifact_seed;
    const raw = document.getElementById('aa-raw');
    const out = document.getElementById('aa-output');
    const flagEl = document.getElementById('aa-flag');
    const proofEl = document.getElementById('aa-proof');
    const urlEl = document.getElementById('aa-url');
    const infoBtn = document.getElementById('aa-info');
    const fetchBtn = document.getElementById('aa-fetch');
    const claimBtn = document.getElementById('aa-claim');

    function write(m, k) { out.classList.remove('ok', 'bad'); if (k) out.classList.add(k); out.textContent = m; }
    function showFlag(f) { flagEl.textContent = f; flagEl.classList.remove('hidden'); }
    function hideFlag() { flagEl.textContent = ''; flagEl.classList.add('hidden'); }

    infoBtn?.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/aid-agency-mirror?seed=' + seed + '&action=info', { credentials: 'omit', cache: 'no-store' });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        write(resp.ok ? 'Info loaded. Note the allowlist.' : (data?.error || resp.status), resp.ok ? 'ok' : 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    fetchBtn?.addEventListener('click', async () => {
      const target = (urlEl.value || '').trim();
      if (!target) { write('Enter a target URL.', 'bad'); return; }
      try {
        const resp = await fetch('/api/aid-agency-mirror?seed=' + seed + '&action=fetch', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: target }), credentials: 'omit', cache: 'no-store',
        });
        const data = await resp.json().catch(() => null);
        raw.textContent = JSON.stringify(data, null, 2);
        const tok = data?.response_body?.audit_token;
        if (tok) { proofEl.value = tok; write('Internal credentials-vault reached. Token captured.', 'ok'); }
        else write(data?.error || data?.response_body?.error || 'Fetch failed.', 'bad');
      } catch (e) { write('Error: ' + e.message, 'bad'); }
    });

    claimBtn?.addEventListener('click', () => {
      const v = (proofEl.value || '').trim(); if (!v) { write('Paste proof first.', 'bad'); return; } hideFlag();
      (async () => { try { const flag = await claimFlag(ctx.launchToken, v, ctx.runtimeSlug); write('Flag claimed.', 'ok'); showFlag(flag); } catch (e) { write('Claim failed: ' + e.message, 'bad'); } })();
    });
  }

  const CHALLENGES = Object.freeze({
    // Default module if slug is unknown
    demo: renderDemoChallenge,
    // SDG 3 Easy
    'patient-portal-leak': renderPatientPortalLeakChallenge,
    'vaccine-cold-chain': renderVaccineColdChainChallenge,
    'wellness-bot-injection': renderWellnessBotInjectionChallenge,
    'dosage-calculator-overflow': renderDosageCalculatorOverflowChallenge,
    // SDG 3 Medium
    'ehr-param-pollution': renderEhrParamPollutionChallenge,
    'pharmacy-xor-oracle': renderPharmacyXorOracleChallenge,
    'health-data-nosql': renderHealthDataNosqlChallenge,
    // SDG 3 Hard
    'clinical-gateway-ssrf': renderClinicalGatewaySsrfChallenge,
    'ai-triage-jailbreak': renderAiTriageJailbreakChallenge,
    'genome-lcg-oracle': renderGenomeLcgOracleChallenge,
    // SDG 1 — No Poverty
    'welfarenet-admin': renderWelfarenetAdminChallenge,
    'poverty-registry': renderPovertyRegistryChallenge,
    'food-voucher-manifest': renderFoodVoucherManifestChallenge,
    'cash-transfer-forge': renderCashTransferForgeChallenge,
    'poverty-action-cipher': renderPovertyActionCipherChallenge,
    'stipend-validator': renderStipendValidatorChallenge,
    'microfinance-idor': renderMicrofinanceIdorChallenge,
    'slum-pinpoint': renderSlumPinpointChallenge,
    'cash-aid-routing': renderCashAidRoutingChallenge,
    'aid-agency-mirror': renderAidAgencyMirrorChallenge,
    // SDG 9 Easy
    'factory-maintenance': renderFactoryMaintenanceChallenge,
    'supply-chain-map': renderSupplyChainMapChallenge,
    'legacy-modem': renderLegacyModemChallenge,
    // SDG 9 Medium
    'iot-dashboard': renderIotDashboardChallenge,
    'smart-city-grid': renderSmartCityGridChallenge,
    'drone-flight-path': renderDroneFlightPathChallenge,
    // SDG 9 Hard
    'chemical-plant': renderChemicalPlantChallenge,
    'satellite-uplink': renderSatelliteUplinkChallenge,
    'bio-lab-airlock': renderBioLabAirlockChallenge,
    'ai-optimizer': renderAiOptimizerChallenge,
  });

  // ==========================================================================
  // UTILITY FUNCTIONS
  // ==========================================================================

  /**
   * Parse URL path to extract route parameters.
   * Supported formats:
   *   /r/:contestId/:runtimeSlug   (contest challenges)
   *   /r/:runtimeSlug              (practice challenges — no contest)
   */
  function parseRoute() {
    const path = window.location.pathname;

    // Try contest format first: /r/:contestId/:runtimeSlug
    const contestMatch = path.match(/^\/r\/([^/]+)\/([^/]+)\/?$/);
    if (contestMatch) {
      return {
        contestId: contestMatch[1],
        runtimeSlug: contestMatch[2],
      };
    }

    // Try practice format: /r/:runtimeSlug (no contest ID)
    const practiceMatch = path.match(/^\/r\/([^/]+)\/?$/);
    if (practiceMatch) {
      return {
        contestId: null,
        runtimeSlug: practiceMatch[1],
      };
    }

    return null;
  }

  /**
   * Extract token from URL query string.
   */
  function getTokenFromURL() {
    const params = new URLSearchParams(window.location.search);
    return params.get('token');
  }

  /**
   * Simple deterministic hash function for deriving values from artifact_seed.
   * This is used to create per-team variations in the challenge surface.
   *
   * NOTE: This is NOT cryptographically secure and is only used for
   * generating deterministic UI variations. Real flag derivation must
   * happen server-side using proper HMAC.
   */
  function simpleHash(seed, salt) {
    const str = seed + salt;
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash);
  }

  /**
   * Generate a deterministic hex string from seed and salt.
   * Matches backend deriveHex implementation.
   */
  function deriveHex(seed, salt) {
    let result = '';
    for (let i = 0; i < 8; i++) {
      const hash = simpleHash(seed, `${salt}:${i}`);
      result += (hash & 0xffff).toString(16).padStart(4, '0');
    }
    return result;
  }

  // ==========================================================================
  // UI UPDATES
  // ==========================================================================

  /**
   * Show loading state.
   */
  function showLoading(message) {
    elements.statusPanel.classList.remove('hidden', 'success');
    elements.statusIcon.innerHTML = '<div class="spinner"></div>';
    elements.statusText.textContent = message;
    elements.runtimeInfo.classList.add('hidden');
    elements.errorPanel.classList.add('hidden');
  }

  /**
   * Show error state.
   */
  function showError(title, message) {
    elements.statusPanel.classList.add('hidden');
    elements.runtimeInfo.classList.add('hidden');
    elements.errorPanel.classList.remove('hidden');
    elements.errorTitle.textContent = title;
    elements.errorMessage.textContent = message;
  }

  /**
   * Show success state with runtime info.
   */
  function showSuccess(runtimeState, route, launchToken) {
    elements.statusPanel.classList.add('hidden');
    elements.errorPanel.classList.add('hidden');
    elements.runtimeInfo.classList.remove('hidden');

    // Display seed and curl section
    const seed = runtimeState.artifact_seed;
    if (seed) {
      const seedRow = document.getElementById('seed-row');
      const seedEl = document.getElementById('info-seed');
      const curlSection = document.getElementById('curl-section');
      const curlExample = document.getElementById('curl-example');
      const curlCopyBtn = document.getElementById('curl-copy-btn');

      if (seedRow && seedEl) {
        seedEl.textContent = seed;
        seedEl.title = 'Click to copy seed';
        seedRow.style.display = '';
        seedEl.addEventListener('click', () => {
          navigator.clipboard.writeText(seed).then(() => {
            const prev = seedEl.textContent;
            seedEl.textContent = 'Copied!';
            setTimeout(() => { seedEl.textContent = prev; }, 1200);
          });
        });
      }

      if (curlSection && curlExample && curlCopyBtn) {
        const slug = normalizeSlug(route && route.runtimeSlug);
        const baseUrl = window.location.origin;
        const cmd = `curl "${baseUrl}/api/${slug}?seed=${seed}"`;
        curlExample.textContent = cmd;
        curlSection.style.display = '';

        curlCopyBtn.addEventListener('click', () => {
          navigator.clipboard.writeText(cmd).then(() => {
            curlCopyBtn.textContent = 'COPIED';
            curlCopyBtn.classList.add('copied');
            setTimeout(() => {
              curlCopyBtn.textContent = 'COPY';
              curlCopyBtn.classList.remove('copied');
            }, 1500);
          });
        });
      }
    }

    // Render the challenge surface selected by runtimeSlug
    renderChallengeSurface(runtimeState, route, launchToken);
  }

  /**
   * Render the challenge surface using artifact_seed to derive variations.
   *
   * IMPORTANT: This is a placeholder demonstrating how to use artifact_seed
   * to create per-team challenge variations. In a real challenge:
   * - Build vulnerable surfaces (SQLi, XSS targets, etc.) that vary by seed
   * - Derive database content, usernames, file paths, etc. from the seed
   * - NEVER derive or display the actual flag in frontend code
   */
  function renderChallengeSurface(runtimeState, route, launchToken) {
    const runtimeSlug = normalizeSlug(route && route.runtimeSlug);
    const render = CHALLENGES[runtimeSlug] || CHALLENGES.demo;
    render({ runtimeState, route, runtimeSlug, launchToken });
  }

  // ==========================================================================
  // TOKEN REDEMPTION
  // ==========================================================================

  /**
   * Redeem the launch token via the backend Edge Function.
   *
   * CRITICAL SECURITY REQUIREMENTS:
   * - credentials: "omit" - Never send cookies to the backend
   * - cache: "no-store" - Prevent caching of token responses
   * - No Supabase keys - All auth is handled server-side
   */
  async function redeemToken(token) {
    const response = await fetch(REDEEM_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // Some deployments enforce an Authorization header even for one-time
        // launch tokens. This does NOT involve cookies or Supabase keys.
        // We still send the token in the JSON body to match the runtime contract.
        'Authorization': `Bearer ${token}`,
      },
      body: JSON.stringify({ token }),
      credentials: 'omit',  // CRITICAL: Never send cookies
      cache: 'no-store',    // CRITICAL: No caching
    });

    if (!response.ok) {
      // Handle timeout responses explicitly
      if (response.status === 504 || response.status === 408) {
        throw new Error('Instance timed out. Please relaunch the challenge from the contest site.');
      }

      // Try to parse error message from response
      let errorMessage = `HTTP ${response.status}`;
      try {
        const errorData = await response.json();
        const raw = errorData.error || errorData.message || errorMessage;
        errorMessage = (typeof raw === 'string') ? raw : JSON.stringify(raw);
      } catch {
        // Response wasn't JSON, use status text
        errorMessage = response.statusText || errorMessage;
      }
      throw new Error(errorMessage);
    }

    const data = await response.json();

    // Validate required fields in response.
    // contest_id and team_id may be null in practice mode.
    const requiredFields = ['challenge_id', 'artifact_seed'];
    for (const field of requiredFields) {
      if (!data[field]) {
        throw new Error(`Invalid response: missing ${field}`);
      }
    }

    return data;
  }

  /**
   * Claim the final flag after the user solves.
   *
   * Contract:
   * - POST ${CLAIM_URL}
   * - Body: { token, proof }
   * - Response: { flag: "SDG{...}" } (or compatible)
   */
  async function claimFlag(token, proof, slug) {
    const resolvedSlug = normalizeSlug(
      slug || (parseRoute() && parseRoute().runtimeSlug) || ''
    );

    const response = await fetch(CLAIM_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // Keep compatibility with existing claim-runtime-flag deployments.
        'Authorization': `Bearer ${token}`,
      },
      body: JSON.stringify({ token, proof, slug: resolvedSlug }),
      credentials: 'omit',
      cache: 'no-store',
    });

    if (!response.ok) {
      let errorMessage = `HTTP ${response.status}`;
      try {
        const errorData = await response.json();
        errorMessage = errorData.error || errorData.message || errorMessage;
      } catch {
        errorMessage = response.statusText || errorMessage;
      }
      throw new Error(errorMessage);
    }

    const data = await response.json();

    // If the backend returns an error payload with 200, surface it.
    if (data && typeof data === 'object') {
      const errorMessage = data.error || data.message;
      if (typeof errorMessage === 'string' && errorMessage.trim()) {
        throw new Error(errorMessage);
      }
    }

    // Accept multiple compatible response shapes.
    // Examples seen in the wild:
    // - { flag: "SDG{...}" }
    // - { data: { flag: "SDG{...}" } }
    // - { result: "SDG{...}" }
    // - { data: { result: "SDG{...}" } }
    let flag = null;
    if (typeof data === 'string') {
      flag = data;
    } else if (data && typeof data === 'object') {
      flag =
        data.flag ||
        data.FLAG ||
        data.sdg_flag ||
        data.result ||
        data.correct ||
        (data.data && (data.data.flag || data.data.FLAG || data.data.sdg_flag || data.data.result)) ||
        (data.payload && (data.payload.flag || data.payload.FLAG || data.payload.sdg_flag || data.payload.result));

      // Sometimes the flag is nested inside an object.
      if (flag && typeof flag === 'object') {
        flag = flag.flag || flag.value || flag.text || null;
      }
    }

    // Some claim endpoints return `{ correct: true }` on success without returning the flag.
    // If `correct` is a boolean, treat this as a backend contract mismatch.
    if ((!flag || typeof flag !== 'string') && data && typeof data === 'object' && typeof data.correct === 'boolean') {
      const topKeys = Object.keys(data).slice(0, 12).join(', ');
      throw new Error(
        'Claim accepted (correct=true) but backend did not return a flag. ' +
        'Update claim-runtime-flag to return `{ flag: "SDG{...}" }`.' +
        (topKeys ? ` (top keys: ${topKeys})` : '')
      );
    }

    // If the backend overloads `correct` to contain the flag as a string, accept it.
    if (typeof flag === 'string') {
      const trimmed = flag.trim();
      if (/^SDG\{[^}]+\}$/.test(trimmed)) {
        return trimmed;
      }
      // Keep allowing other string shapes via existing behavior below.
      flag = trimmed;
    }

    if (!flag || typeof flag !== 'string') {
      const topKeys = data && typeof data === 'object' ? Object.keys(data).slice(0, 12).join(', ') : typeof data;
      const dataKeys =
        data && typeof data === 'object' && data.data && typeof data.data === 'object'
          ? Object.keys(data.data).slice(0, 12).join(', ')
          : '';

      throw new Error(
        'Invalid response: missing flag' +
        (topKeys ? ` (top keys: ${topKeys})` : '') +
        (dataKeys ? ` (data keys: ${dataKeys})` : '')
      );
    }

    return flag;
  }

  // ==========================================================================
  // MAIN INITIALIZATION
  // ==========================================================================

  async function initialize() {
    showLoading('Initializing runtime...');

    // Parse route (optional, for future use)
    const route = parseRoute();

    // Extract token from URL
    const token = getTokenFromURL();

    if (!token) {
      showError(
        'Missing Token',
        'No launch token provided in URL.'
      );
      return;
    }

    showLoading('Redeeming token...');

    try {
      // Redeem the token
      const runtimeState = await redeemToken(token);

      // Freeze and store the runtime state globally
      // This allows challenge-specific code to access the state
      window.__SDG_RUNTIME = Object.freeze({
        contest_id: runtimeState.contest_id || null,
        challenge_id: runtimeState.challenge_id,
        team_id: runtimeState.team_id || null,
      });

      // Show success UI
      showSuccess(runtimeState, route, token);

    } catch (error) {
      console.error('[SDG Runtime] Error:', error);

      const message = String(error && error.message ? error.message : '').toLowerCase();

      // Supabase Edge Functions may reject requests if JWT verification is enabled.
      // Your launch token is a custom one-time token and is NOT a Supabase Auth JWT.
      // To keep this runtime keyless (no anon keys embedded), the Edge Function must
      // be deployed/configured to accept the launch token (typically verify_jwt = false)
      // and perform its own validation.
      if (message.includes('invalid jwt') || message.includes('missing authorization header')) {
        showError(
          'Backend Auth Misconfigured',
          'The redeem function is treating the launch token as a Supabase Auth JWT. Configure the Edge Function to accept the launch token (no JWT verification) and validate it server-side.'
        );
        return;
      }

      // Determine error type and show appropriate message
      if (message.includes('timed out') || message.includes('instance timed out')) {
        showError(
          'Instance Timed Out',
          'The challenge instance has timed out. Please relaunch the challenge from the contest site.'
        );
      } else if (error instanceof TypeError && error.message.includes('fetch')) {
        showError(
          'Network Error',
          'Failed to connect to the challenge server. Please check your internet connection.'
        );
      } else if (error.message.includes('401') || error.message.includes('403')) {
        showError(
          'Token Invalid',
          'This token is invalid, expired, or has already been used.'
        );
      } else if (error.message.includes('404')) {
        showError(
          'Challenge Not Found',
          'The requested challenge does not exist or is not available.'
        );
      } else if (error.message.includes('5')) {
        showError(
          'Server Error',
          'The challenge server encountered an error. Please try again later.'
        );
      } else {
        showError(
          'Redemption Failed',
          error.message || 'An unexpected error occurred.'
        );
      }
    }
  }

  // Start initialization when DOM is ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initialize);
  } else {
    initialize();
  }

})();
