// =============================================================================
// Security Logs Viewer & Detail Inspector
// =============================================================================

let currentPage = 1;
const perPage = 15;

async function loadLogs(page = 1) {
    currentPage = page;
    const search = document.getElementById('logSearchInput').value.trim();
    const policy = document.getElementById('policyFilter').value;
    const risk = document.getElementById('riskFilter').value;
    const dateFromEl = document.getElementById('dateFromInput');
    const dateToEl = document.getElementById('dateToInput');
    const dateFrom = dateFromEl ? dateFromEl.value.trim() : '';
    const dateTo = dateToEl ? dateToEl.value.trim() : '';
    const canonicalOnly = Boolean(document.getElementById('logCanonicalOnlyChk')?.checked);

    const tbody = document.getElementById('logsTableBody');
    tbody.innerHTML = '<tr><td colspan="10" class="text-center text-muted py-4"><div class="spinner-border spinner-border-sm text-info me-2"></div>Querying Oracle Database...</td></tr>';

    try {
        const queryParams = new URLSearchParams({
            page: currentPage,
            per_page: perPage,
            decision: policy,
            risk_level: risk,
            search: search,
            date_from: dateFrom,
            date_to: dateTo,
            canonical_only: canonicalOnly
        });

        const res = await gatewayFetch(`/api/logs?${queryParams.toString()}`);
        const data = await res.json();
        const logs = data.logs || [];
        const total = data.total_records || 0;
        const totalPages = data.total_pages || 1;

        document.getElementById('paginationSummary').textContent = `Showing ${logs.length} of ${total} security records (Page ${currentPage} of ${totalPages})`;

        renderLogsTable(logs);
        renderPagination(totalPages);

    } catch (e) {
        console.error('Error fetching logs:', e);
        tbody.innerHTML = `<tr><td colspan="10" class="text-center text-danger py-4">Failed to load logs from Oracle: ${e.message}</td></tr>`;
    }
}

function renderLogsTable(logs) {
    const tbody = document.getElementById('logsTableBody');
    tbody.innerHTML = '';

    if (!logs || logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="10" class="text-center text-muted py-4">No matching security records found in Oracle Database.</td></tr>';
        return;
    }

    logs.forEach(log => {
        const tr = document.createElement('tr');
        const badgeClass = log.policy_decision === 'ALLOW' ? 'badge-allow' :
                          (log.policy_decision === 'SANITIZE' ? 'badge-sanitize' :
                          (log.policy_decision === 'FLAG' ? 'badge-flag' : 'badge-block'));
        const geminiStatus = log.gemini_called ?
            '<span class="badge bg-success-subtle text-success border border-success">Yes</span>' :
            '<span class="badge bg-danger-subtle text-danger border border-danger">No</span>';

        // Store log object in dataset for modal view
        const logJson = encodeURIComponent(JSON.stringify(log));

        const reevalBadge = (log.reevaluated_decision && log.reevaluated_decision !== log.policy_decision)
            ? `<div class="mt-1 small font-monospace"><span class="badge ${log.reevaluated_decision === 'ALLOW' ? 'bg-success' : (log.reevaluated_decision === 'FLAG' ? 'bg-warning text-dark' : 'bg-danger')}">Re-Eval: ${escapeHtml(log.reevaluated_decision)} (${escapeHtml(String(log.reevaluated_risk_score ?? ''))})</span></div>`
            : '';
        const dupBadge = log.duplicate_status === 'DUPLICATE'
            ? `<div class="mt-1"><span class="badge bg-secondary" title="Linked to canonical ${escapeHtml(log.canonical_request_id || '')}">DUP -> ${escapeHtml((log.canonical_request_id || '').slice(0, 14))}</span></div>`
            : (log.duplicate_group_size > 1 ? `<div class="mt-1"><span class="badge bg-info text-dark">CANONICAL (x${log.duplicate_group_size})</span></div>` : '');

        tr.innerHTML = `
            <td class="text-secondary small font-monospace">${escapeHtml(log.timestamp)}</td>
            <td class="font-monospace small text-info">${escapeHtml(log.request_id)}${dupBadge}</td>
            <td>
                <span class="d-inline-block text-truncate" style="max-width: 200px;" title="${escapeHtml(log.prompt_snippet)}">
                    ${escapeHtml(log.prompt_snippet || 'Empty')}
                </span>
            </td>
            <td><strong>${escapeHtml(String(log.risk_score))}</strong>/100</td>
            <td><span class="small">${escapeHtml(log.risk_level)}</span></td>
            <td><span class="${badgeClass}">${escapeHtml(log.policy_decision)}</span>${reevalBadge}</td>
            <td><span class="badge bg-dark border border-secondary">${escapeHtml(log.sanitization_status)}</span></td>
            <td>${geminiStatus}</td>
            <td class="small text-muted">${escapeHtml(String(log.execution_time_ms))} ms</td>
            <td>
                <button class="btn btn-outline-info btn-sm py-0 px-2" onclick="openLogModal('${logJson}')">
                    <i class="bi bi-search"></i> Inspect
                </button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

function renderPagination(totalPages) {
    const ul = document.getElementById('paginationControls');
    ul.innerHTML = '';

    if (totalPages <= 1) return;

    // Prev Button
    const prevLi = document.createElement('li');
    prevLi.className = `page-item ${currentPage === 1 ? 'disabled' : ''}`;
    prevLi.innerHTML = `<button class="page-link bg-dark text-light border-secondary" onclick="loadLogs(${currentPage - 1})">&laquo;</button>`;
    ul.appendChild(prevLi);

    // Numbered buttons (show around current)
    for (let p = Math.max(1, currentPage - 2); p <= Math.min(totalPages, currentPage + 2); p++) {
        const li = document.createElement('li');
        li.className = `page-item ${p === currentPage ? 'active' : ''}`;
        li.innerHTML = `<button class="page-link ${p === currentPage ? 'bg-primary border-primary text-white' : 'bg-dark text-light border-secondary'}" onclick="loadLogs(${p})">${p}</button>`;
        ul.appendChild(li);
    }

    // Next Button
    const nextLi = document.createElement('li');
    nextLi.className = `page-item ${currentPage === totalPages ? 'disabled' : ''}`;
    nextLi.innerHTML = `<button class="page-link bg-dark text-light border-secondary" onclick="loadLogs(${currentPage + 1})">&raquo;</button>`;
    ul.appendChild(nextLi);
}

function openLogModal(logJsonEncoded) {
    const log = JSON.parse(decodeURIComponent(logJsonEncoded));

    document.getElementById('modalReqId').textContent = log.request_id;
    document.getElementById('modalTimestamp').textContent = log.timestamp;
    document.getElementById('modalRiskScore').textContent = `${log.risk_score} / 100`;
    document.getElementById('modalRiskLevel').innerHTML = `<span class="badge bg-secondary">${log.risk_level}</span>`;
    document.getElementById('modalDecision').innerHTML = `<span class="${log.policy_decision === 'ALLOW' ? 'badge-allow' : (log.policy_decision === 'SANITIZE' ? 'badge-sanitize' : (log.policy_decision === 'FLAG' ? 'badge-flag' : 'badge-block'))}">${log.policy_decision}</span>`;
    document.getElementById('modalGeminiCalled').innerHTML = log.gemini_called ?
        '<span class="text-success fw-bold">YES (Model: ' + (log.llm_model || 'Gemini') + ')</span>' :
        '<span class="text-danger fw-bold">NO (Protected pre-flight)</span>';

    const srcTrustEl = document.getElementById('modalSourceTrust');
    const mtMemEl = document.getElementById('modalMultiTurnMem');
    const outAudEl = document.getElementById('modalOutputAudit');
    if (srcTrustEl) srcTrustEl.textContent = `${log.content_source || log.source_app || 'USER_PROMPT'} (${log.trust_level || 'UNTRUSTED_USER'})`;
    if (mtMemEl) mtMemEl.textContent = `${Number(log.multiturn_risk || 0).toFixed(1)}/100 | ${log.memory_status || 'NONE'}`;
    if (outAudEl) outAudEl.textContent = `${log.output_decision || 'NOT_APPLICABLE'} (${log.redaction_status || 'NONE'})`;

    document.getElementById('modalPromptText').textContent = log.prompt_snippet || 'No text recorded';
    document.getElementById('modalExplanation').textContent = log.analysis_explanation || 'No rationale provided';

    const rulesUl = document.getElementById('modalTriggeredRules');
    rulesUl.innerHTML = '';
    const rules = log.triggered_rules || [];
    if (rules.length === 0) {
        rulesUl.innerHTML = '<li class="list-group-item bg-dark text-success py-1">No hostile rule signatures triggered.</li>';
    } else {
        rules.forEach(r => {
            const li = document.createElement('li');
            li.className = 'list-group-item bg-dark text-warning py-1';
            li.textContent = typeof r === 'string' ? r : JSON.stringify(r);
            rulesUl.appendChild(li);
        });
    }

    const modal = new bootstrap.Modal(document.getElementById('logDetailModal'));
    modal.show();
}

function openClearLogsModal() {
    const confirmInput = document.getElementById('clearLogsConfirmInput');
    if (confirmInput) confirmInput.value = '';
    const modalEl = document.getElementById('clearLogsModal');
    if (modalEl) {
        new bootstrap.Modal(modalEl).show();
    }
}

async function confirmClearLogs() {
    const confirmInput = document.getElementById('clearLogsConfirmInput');
    const phrase = confirmInput ? confirmInput.value.trim() : '';
    if (phrase !== 'CLEAR_AUDIT_LOGS') {
        showToast('Enter CLEAR_AUDIT_LOGS to confirm audit log deletion.', 'error');
        return;
    }

    try {
        const res = await gatewayFetch('/api/logs/clear', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ confirm: phrase })
        });
        const data = await res.json();
        const modalEl = document.getElementById('clearLogsModal');
        const inst = modalEl ? bootstrap.Modal.getInstance(modalEl) : null;
        if (inst) inst.hide();

        if (res.ok && data.status === 'SUCCESS') {
            showToast('Security audit logs cleared from Oracle Database.', 'success');
            loadLogs(1);
        } else if (res.status === 403 || res.status === 401) {
            showToast(data.message || 'Administrator login required to clear logs.', 'error');
        } else {
            showToast(data.message || 'Failed to clear logs.', 'error');
        }
    } catch (e) {
        showToast(`Error: ${e.message}`, 'error');
    }
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// =============================================================================
// Historical Security Log Re-Evaluation & Manual Verification Controls
// =============================================================================

async function previewReevaluation() {
    const allowOnly = Boolean(document.getElementById('reevalAllowOnlyChk')?.checked);
    const banner = document.getElementById('reevalJobBanner');
    try {
        const res = await gatewayFetch(`/api/reevaluation/preview?allow_only=${allowOnly}`);
        const data = await res.json();
        if (!res.ok) {
            showToast(data.error || data.message || 'Admin login required.', 'error');
            return;
        }
        if (banner) {
            banner.textContent = `Preview: ${data.total_eligible} record(s) eligible (${data.unique_prompt_hashes} unique prompts, ${data.duplicate_rows} duplicate rows, ${data.skippable_missing_or_corrupted} unrecoverable/skipped) | Config: ${data.config_version} | Gemini called: NO`;
        }
        showToast(`Preview ready: ${data.total_eligible} historical records.`, 'info');
    } catch (e) {
        showToast(`Preview failed: ${e.message}`, 'error');
    }
}

async function startReevaluation() {
    const allowOnly = Boolean(document.getElementById('reevalAllowOnlyChk')?.checked);
    const btn = document.getElementById('btnStartReeval');
    const banner = document.getElementById('reevalJobBanner');
    if (btn) btn.disabled = true;
    if (banner) banner.textContent = 'Running offline historical re-evaluation (no Gemini calls, SECURITY_REQUESTS untouched)...';
    try {
        const res = await gatewayFetch('/api/reevaluation/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ allow_only: allowOnly, async: false })
        });
        const data = await res.json();
        if (!res.ok) {
            showToast(data.error || data.message || 'Could not start re-evaluation.', 'error');
            if (banner) banner.textContent = data.error || 'Re-evaluation rejected.';
            return;
        }
        const sum = data.summary || {};
        if (banner) {
            banner.textContent = `Job ${data.job_id} ${data.status}: ${sum.processed_records || 0} evaluated, ${sum.changed_records || 0} changed, ${sum.skipped_records || 0} skipped | Config: ${data.config_version}`;
        }
        showToast(`Historical re-evaluation complete (${sum.changed_records || 0} changes).`, 'success');
        await loadReevalStatusAndRecords(1);
    } catch (e) {
        showToast(`Re-evaluation error: ${e.message}`, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function loadReevalStatusAndRecords(page = 1) {
    const tableBody = document.getElementById('reevalTableBody');
    if (!tableBody) return;
    try {
        const stRes = await gatewayFetch('/api/reevaluation/status');
        if (!stRes.ok) return;
        const stData = await stRes.json();
        const stats = stData.stats || {};
        const mv = stats.manual_verification || {};

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setTxt('reSumTotal', `${stats.total_reevaluated || 0} / ${stats.unique_prompt_hashes || 0}`);
        setTxt('reSumAllowChg', String(stats.allow_to_changed_count || 0));
        setTxt('reSumPending', String(mv.pending_review || 0));
        setTxt('reSumConfMal', String(mv.confirmed_malicious || 0));
        setTxt('reSumConfSafe', String(mv.confirmed_safe || 0));
        setTxt('reSumFnFp', `${mv.identified_false_negatives || 0} / ${mv.false_positives || 0}`);

        if (stats.latest_job && document.getElementById('reevalJobBanner')) {
            const j = stats.latest_job;
            document.getElementById('reevalJobBanner').textContent =
                `Latest Job ${j.job_id} (${j.status}) by ${j.started_by}: ${j.processed_records}/${j.total_records} processed, ${j.changed_records} changed, ${j.skipped_records} skipped | Config: ${j.config_version}`;
        }
        await loadReevalRecords(page);
    } catch (e) {
        console.debug('Reevaluation status skipped:', e);
    }
}

async function loadReevalRecords(page = 1) {
    const tbody = document.getElementById('reevalTableBody');
    if (!tbody) return;
    const rev = document.getElementById('reReviewFilter')?.value || 'ALL';
    const orig = document.getElementById('reOrigFilter')?.value || 'ALL';
    const changedOnly = Boolean(document.getElementById('reChangedOnlyChk')?.checked);
    try {
        const qs = new URLSearchParams({
            page,
            per_page: 15,
            review_status: rev,
            original_decision: orig,
            changed_only: changedOnly
        });
        const res = await gatewayFetch(`/api/reevaluation/records?${qs.toString()}`);
        if (!res.ok) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">Administrator sign-in required.</td></tr>';
            return;
        }
        const data = await res.json();
        const recs = data.records || [];
        if (recs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No matching re-evaluated records. Run Re-Evaluation above to populate comparisons.</td></tr>';
            return;
        }
        tbody.innerHTML = '';
        recs.forEach(r => {
            const tr = document.createElement('tr');
            const enc = encodeURIComponent(JSON.stringify(r));
            const statusCls = r.review_status === 'CONFIRMED_MALICIOUS' || r.review_status === 'FALSE_NEGATIVE' ? 'bg-danger'
                : (r.review_status === 'CONFIRMED_SAFE' || r.review_status === 'FALSE_POSITIVE' ? 'bg-success' : 'bg-warning text-dark');
            const reviewerMeta = (r.reviewed_by && r.review_status !== 'PENDING_REVIEW')
                ? `<div class="small text-secondary mt-1">by ${escapeHtml(r.reviewed_by)} (${escapeHtml(r.reviewed_at || '')})</div>`
                : '';
            tr.innerHTML = `
                <td class="font-monospace small text-info">${escapeHtml(r.request_id)}${r.is_duplicate_hash ? ' <span class="badge bg-secondary">DUP</span>' : ''}</td>
                <td><span class="d-inline-block text-truncate" style="max-width:240px;" title="${escapeHtml(r.prompt_snippet)}">${escapeHtml(r.prompt_snippet)}</span></td>
                <td class="small font-monospace">${escapeHtml(r.original_decision)} (${r.original_risk_score})</td>
                <td class="small font-monospace fw-bold">${escapeHtml(r.reevaluated_decision)} (${r.reevaluated_risk_score})</td>
                <td><span class="badge ${statusCls}">${escapeHtml(r.review_status)}</span>${reviewerMeta}</td>
                <td><button class="btn btn-outline-info btn-sm py-0 px-2" onclick="openReevalReviewModal('${enc}')"><i class="bi bi-check2-square me-1"></i>Verify</button></td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-center text-danger py-3">${escapeHtml(e.message)}</td></tr>`;
    }
}

function openReevalReviewModal(encodedJson) {
    const r = JSON.parse(decodeURIComponent(encodedJson));
    document.getElementById('revModalReqId').value = r.request_id;
    document.getElementById('revModalReqLabel').textContent = r.request_id;
    document.getElementById('revModalOrigLabel').textContent = `${r.original_decision} (${r.original_risk_score}/100)`;
    document.getElementById('revModalNewLabel').textContent = `${r.reevaluated_decision} (${r.reevaluated_risk_score}/100)`;
    document.getElementById('revModalPromptText').textContent = r.prompt_text || r.prompt_snippet || '';
    document.getElementById('revModalReason').textContent = `${r.reason || ''} [${r.config_version || ''}]`;
    document.getElementById('revModalNotes').value = r.review_notes || '';

    const ul = document.getElementById('revModalRules');
    ul.innerHTML = '';
    const rules = r.triggered_rules || [];
    if (rules.length === 0) {
        ul.innerHTML = '<li class="list-group-item bg-dark text-success py-1">No threat indicators triggered.</li>';
    } else {
        rules.forEach(item => {
            const li = document.createElement('li');
            li.className = 'list-group-item bg-dark text-warning py-1';
            li.textContent = typeof item === 'string' ? item : JSON.stringify(item);
            ul.appendChild(li);
        });
    }
    new bootstrap.Modal(document.getElementById('reevalReviewModal')).show();
}

async function submitHistoricalReview(reviewStatus) {
    const reqId = document.getElementById('revModalReqId').value;
    const notes = document.getElementById('revModalNotes').value.trim();
    try {
        const res = await gatewayFetch('/api/reevaluation/review', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ request_id: reqId, review_status: reviewStatus, notes })
        });
        const data = await res.json();
        const modalEl = document.getElementById('reevalReviewModal');
        const inst = modalEl ? bootstrap.Modal.getInstance(modalEl) : null;
        if (inst) inst.hide();
        if (res.ok && data.success) {
            showToast(`Marked ${reqId} as ${reviewStatus}.`, 'success');
            await loadReevalStatusAndRecords(1);
        } else {
            showToast(data.message || data.error || 'Update failed.', 'error');
        }
    } catch (e) {
        showToast(`Error updating review: ${e.message}`, 'error');
    }
}

async function runPromptDeduplication() {
    const btn = document.getElementById('btnRunDedup');
    const banner = document.getElementById('reevalJobBanner');
    if (btn) btn.disabled = true;
    try {
        const res = await gatewayFetch('/api/deduplication/run', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || data.message || 'Admin login required to run deduplication.', 'error');
            return;
        }
        if (banner) {
            banner.textContent = `Deduplication complete (Backup: ${data.backup_file}): Total=${data.total_requests}, Unique=${data.unique_prompts}, Duplicate Links=${data.duplicate_records} (${data.duplicate_groups_count} groups). Original logs preserved.`;
        }
        showToast(`Linked ${data.duplicate_records} duplicate rows across ${data.duplicate_groups_count} groups.`, 'success');
        loadLogs(1);
        await loadReevalStatusAndRecords(1);
    } catch (e) {
        showToast(`Deduplication error: ${e.message}`, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

// Initial load
document.addEventListener('DOMContentLoaded', () => {
    // Check if query params have search
    const urlParams = new URLSearchParams(window.location.search);
    const searchQ = urlParams.get('search');
    if (searchQ) {
        document.getElementById('logSearchInput').value = searchQ;
    }
    loadLogs(1);
    loadReevalStatusAndRecords(1);
});
