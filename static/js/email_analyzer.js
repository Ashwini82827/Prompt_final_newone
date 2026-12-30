// =============================================================================
// Email Content Security Analyzer Frontend Logic
// =============================================================================

function _clsBadgeClass(classification) {
    const cls = String(classification || '').toUpperCase();
    if (cls === 'SAFE') return 'bg-success';
    if (cls === 'SPAM') return 'bg-warning text-dark';
    if (cls === 'PHISHING') return 'bg-danger';
    return 'bg-info text-dark';
}

function _decisionBadgeClass(dec) {
    const d = String(dec || '').toUpperCase();
    if (d === 'ALLOW') return 'bg-success';
    if (d === 'SANITIZE') return 'bg-info text-dark';
    if (d === 'FLAG') return 'bg-warning text-dark';
    return 'bg-danger';
}

function renderEmailAnalysisResult(data) {
    const placeholder = document.getElementById('emailResultPlaceholder');
    const panel = document.getElementById('emailResultPanel');
    if (placeholder) placeholder.classList.add('d-none');
    if (panel) panel.classList.remove('d-none');

    document.getElementById('resultAnalysisId').textContent = data.analysis_id || '-';

    const clsBadge = document.getElementById('resClassificationBadge');
    clsBadge.textContent = data.classification || 'SUSPICIOUS';
    clsBadge.className = `badge fs-6 ${_clsBadgeClass(data.classification)}`;

    document.getElementById('resRiskScoreText').textContent = `${Number(data.risk_score || 0).toFixed(1)} / 100 (${data.risk_level || 'LOW'})`;

    const gwBadge = document.getElementById('resGatewayDecisionBadge');
    gwBadge.textContent = data.gateway_decision || 'ALLOW';
    gwBadge.className = `badge ${_decisionBadgeClass(data.gateway_decision)}`;
    document.getElementById('resPromptInjectionFlag').textContent = data.prompt_injection_detected
        ? 'Prompt-injection pattern detected'
        : 'No prompt-injection override detected';

    document.getElementById('resAuthDisclaimer').textContent = data.sender_authentication_note || '';

    const gemStatusEl = document.getElementById('resGeminiStatusText');
    const gemBoxEl = document.getElementById('resGeminiSummaryBox');
    if (data.gemini_called && data.gemini_summary) {
        gemStatusEl.textContent = 'SAFE email summarized with strict <<<UNTRUSTED_EMAIL_START>>> boundary isolation and Output Guard.';
        gemBoxEl.classList.remove('d-none');
        gemBoxEl.textContent = data.gemini_summary;
    } else if (data.gemini_blocked_reason) {
        gemStatusEl.textContent = data.gemini_blocked_reason;
        gemBoxEl.classList.add('d-none');
        gemBoxEl.textContent = '';
    } else {
        gemStatusEl.textContent = data.is_safe_for_ai
            ? 'Gemini not invoked (summary checkbox unchecked).'
            : 'Blocked: non-SAFE emails cannot reach Gemini.';
        gemBoxEl.classList.add('d-none');
        gemBoxEl.textContent = '';
    }

    // Detection reasons (safe textContent rendering)
    const reasonsUl = document.getElementById('resReasonsList');
    reasonsUl.innerHTML = '';
    (data.detection_reasons || []).forEach((reason) => {
        const li = document.createElement('li');
        li.className = 'list-group-item bg-transparent text-light border-secondary border-opacity-25 px-0 py-1';
        li.textContent = reason;
        reasonsUl.appendChild(li);
    });

    // Passive URL table (plain text ONLY, never clickable <a href>)
    const urlTbody = document.getElementById('resUrlsTableBody');
    urlTbody.innerHTML = '';
    const urls = data.extracted_urls || [];
    if (!urls.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 4;
        td.className = 'text-center text-secondary py-2';
        td.textContent = 'No URLs found in email.';
        tr.appendChild(td);
        urlTbody.appendChild(tr);
    } else {
        urls.forEach((u) => {
            const tr = document.createElement('tr');

            const tdUrl = document.createElement('td');
            const code = document.createElement('code');
            code.className = 'text-break';
            code.textContent = u.url || '';
            tdUrl.appendChild(code);

            const tdDom = document.createElement('td');
            tdDom.className = 'font-monospace';
            tdDom.textContent = u.domain || '-';

            const tdStat = document.createElement('td');
            const badge = document.createElement('span');
            badge.className = `badge ${u.suspicious ? 'bg-danger' : 'bg-secondary'}`;
            badge.textContent = u.suspicious ? 'SUSPICIOUS' : 'UNFLAGGED';
            tdStat.appendChild(badge);

            const tdFlags = document.createElement('td');
            tdFlags.textContent = (u.flags || []).join('; ') || 'None';

            tr.append(tdUrl, tdDom, tdStat, tdFlags);
            urlTbody.appendChild(tr);
        });
    }

    const hiddenEl = document.getElementById('resHiddenFindings');
    hiddenEl.textContent = (data.hidden_content_findings || []).length
        ? data.hidden_content_findings.join(' | ')
        : 'No hidden HTML or obfuscated Unicode encodings found.';

    const rulesEl = document.getElementById('resTriggeredRules');
    rulesEl.textContent = (data.triggered_rules || []).length
        ? data.triggered_rules.join(', ')
        : 'None';
}

async function loadEmailHistory() {
    const tbody = document.getElementById('emailHistoryBody');
    if (!tbody) return;

    const cls = document.getElementById('emailHistoryFilter')?.value || '';
    const search = document.getElementById('emailHistorySearch')?.value?.trim() || '';
    const params = new URLSearchParams({ limit: '50' });
    if (cls) params.set('classification', cls);
    if (search) params.set('search', search);

    try {
        const res = await gatewayFetch(`/api/email-security/history?${params.toString()}`);
        const data = await res.json();
        const rows = data.analyses || [];
        tbody.innerHTML = '';

        if (!rows.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 8;
            td.className = 'text-center text-secondary py-4';
            td.textContent = 'No analyzed emails recorded yet.';
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        rows.forEach((row) => {
            const tr = document.createElement('tr');

            const tdTime = document.createElement('td');
            tdTime.className = 'font-monospace text-secondary text-nowrap';
            tdTime.textContent = row.analyzed_at || '-';

            const tdSender = document.createElement('td');
            tdSender.className = 'font-monospace text-info text-break';
            tdSender.textContent = row.sender_email || '-';

            const tdSubj = document.createElement('td');
            tdSubj.className = 'text-break';
            tdSubj.textContent = row.subject || '-';

            const tdCls = document.createElement('td');
            const cBadge = document.createElement('span');
            cBadge.className = `badge ${_clsBadgeClass(row.classification)}`;
            cBadge.textContent = row.classification || '-';
            tdCls.appendChild(cBadge);

            const tdRisk = document.createElement('td');
            tdRisk.className = 'fw-bold';
            tdRisk.textContent = `${Number(row.risk_score || 0).toFixed(1)} (${row.risk_level || 'LOW'})`;

            const tdInj = document.createElement('td');
            const iBadge = document.createElement('span');
            iBadge.className = `badge ${row.prompt_injection_detected ? 'bg-danger' : 'bg-secondary'}`;
            iBadge.textContent = row.prompt_injection_detected ? 'DETECTED' : 'CLEAR';
            tdInj.appendChild(iBadge);

            const tdGem = document.createElement('td');
            tdGem.textContent = row.gemini_called ? 'SUMMARIZED' : 'BLOCKED/SKIPPED';

            const tdReason = document.createElement('td');
            tdReason.className = 'text-secondary';
            tdReason.textContent = ((row.detection_reasons || [])[0] || '').slice(0, 120);

            tr.append(tdTime, tdSender, tdSubj, tdCls, tdRisk, tdInj, tdGem, tdReason);
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = '';
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.className = 'text-center text-danger py-3';
        td.textContent = `Error loading email history: ${e.message}`;
        tr.appendChild(td);
        tbody.appendChild(tr);
    }
}

document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('emailAnalysisForm');
    const errBox = document.getElementById('emailFormErrorBox');
    const spinner = document.getElementById('analyzeEmailSpinner');
    const clearBtn = document.getElementById('clearEmailFormBtn');

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            form.reset();
            errBox.classList.add('d-none');
        });
    }

    if (form) {
        form.addEventListener('submit', async (ev) => {
            ev.preventDefault();
            errBox.classList.add('d-none');
            spinner.classList.remove('d-none');

            const payload = {
                sender_email: document.getElementById('emailSenderInput').value.trim(),
                recipient_email: document.getElementById('emailRecipientInput').value.trim(),
                subject: document.getElementById('emailSubjectInput').value.trim(),
                body: document.getElementById('emailBodyInput').value,
                summarize_with_gemini: document.getElementById('emailSummarizeGeminiCheck').checked
            };

            try {
                const res = await gatewayFetch('/api/email-security/analyze', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json();
                if (!res.ok) {
                    errBox.classList.remove('d-none');
                    errBox.textContent = data.error || data.message || 'Validation failed.';
                    return;
                }
                renderEmailAnalysisResult(data);
                loadEmailHistory();
            } catch (e) {
                errBox.classList.remove('d-none');
                errBox.textContent = e.message;
            } finally {
                spinner.classList.add('d-none');
            }
        });
    }

    document.getElementById('refreshEmailHistoryBtn')?.addEventListener('click', loadEmailHistory);
    document.getElementById('emailHistoryFilter')?.addEventListener('change', loadEmailHistory);
    document.getElementById('emailHistorySearch')?.addEventListener('input', () => {
        clearTimeout(window._emailHistTimer);
        window._emailHistTimer = setTimeout(loadEmailHistory, 300);
    });

    loadEmailHistory();
});
