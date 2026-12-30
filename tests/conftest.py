import hashlib
import pytest

from app import create_app
from core.detection_engine import DetectionEngine


class InMemoryAuditOracle:
    """Thread-safe-enough in-memory mock of OracleDatabaseManager for isolated tests."""

    def __init__(self):
        self.requests = []
        self.chat_messages = []
        self.config_store = {}
        self.notifications = []
        self.users = {}
        self.approval_audit = []
        self.quarantine_vault = {}
        self.rate_buckets = {}
        self.output_security_logs = []
        self.config_audit_logs = []
        self.conversation_security_logs = []
        self.prompt_test_results = []
        self.reevaluation_jobs = []
        self.historical_reevaluations = {}
        self.dedup_map = {}
        self.email_analyses = []
        self.rules = [
            {
                "id": r["id"],
                "name": r["name"],
                "description": r["desc"],
                "desc": r["desc"],
                "category": r["category"],
                "severity": r["severity"],
                "weight": float(r["weight"]),
                "is_enabled": True,
                "pattern": r["regex"],
                "regex": r["regex"],
            }
            for r in DetectionEngine.DEFAULT_RULES
        ]

    def test_connection(self):
        return {
            "connected": True,
            "version": "Oracle 11g XE (IsolatedMock)",
            "message": "Oracle Connected (Mock)",
        }

    def init_database(self):
        return {"success": True, "message": "Mock initialized"}

    def log_security_request(
        self,
        request_id,
        source_app,
        client_ip,
        raw_prompt,
        risk_score,
        risk_level,
        triggered_rules,
        explanation,
        policy_decision,
        sanitization_status="NONE",
        sanitized_prompt=None,
        gemini_called=False,
        llm_model=None,
        response_status="COMPLETED",
        execution_time_ms=0.0,
        log_full_prompt=True,
        output_scan_status="NOT_SCANNED",
        output_decision="NOT_APPLICABLE",
        redaction_status="NONE",
        session_ref=None,
        conversation_id=None,
        content_source="USER_PROMPT",
        trust_level="UNTRUSTED_USER",
        config_version=None,
        multiturn_risk=0.0,
        memory_status="NONE",
        explainability=None,
        **kwargs,
    ):
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        snippet = (
            (raw_prompt or "")[:200]
            if log_full_prompt
            else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )
        self.requests.insert(
            0,
            {
                "request_id": request_id,
                "timestamp": "2026-12-07 12:00:00",
                "time": "12:00:00",
                "source_app": source_app,
                "client_ip": client_ip,
                "prompt_hash": prompt_hash,
                "prompt_text": prompt_text if hasattr(self, "_keep") else (raw_prompt if log_full_prompt else snippet),
                "prompt_snippet": snippet,
                "prompt": snippet,
                "risk_score": float(risk_score),
                "risk_level": risk_level,
                "policy_decision": policy_decision,
                "sanitization_status": sanitization_status,
                "sanitized_prompt": sanitized_prompt,
                "gemini_called": bool(gemini_called),
                "llm_model": llm_model or "",
                "response_status": response_status,
                "execution_time_ms": float(execution_time_ms),
                "is_approved": 0,
                "output_scan_status": output_scan_status or "NOT_SCANNED",
                "output_decision": output_decision or "NOT_APPLICABLE",
                "redaction_status": redaction_status or "NONE",
                "session_ref": session_ref or "",
                "conversation_id": conversation_id or "",
                "content_source": content_source or "USER_PROMPT",
                "trust_level": trust_level or "UNTRUSTED_USER",
                "config_version": config_version or "",
                "multiturn_risk": float(multiturn_risk or 0.0),
                "memory_status": memory_status or "NONE",
                "decision_explainability": explainability,
                "triggered_rules": list(triggered_rules or []),
                "analysis_explanation": explanation or "",
            },
        )
        return True

    def save_chat_message(
        self,
        conversation_id,
        role,
        content,
        risk_score=0.0,
        policy_decision="ALLOW",
        llm_model=None,
        session_ref=None,
        owner_user=None,
        memory_verified=True,
    ):
        self.chat_messages.append(
            {
                "conversation_id": conversation_id,
                "role": role,
                "content": content,
                "risk_score": risk_score,
                "policy_decision": policy_decision,
                "llm_model": llm_model,
                "session_ref": session_ref,
                "owner_user": owner_user,
                "memory_verified": bool(memory_verified),
            }
        )
        return True

    def get_conversation_owner(self, conversation_id):
        for m in self.chat_messages:
            if m.get("conversation_id") == conversation_id and (m.get("session_ref") or m.get("owner_user")):
                return {"session_ref": m.get("session_ref"), "owner_user": m.get("owner_user")}
        for r in self.requests:
            if r.get("conversation_id") == conversation_id and r.get("session_ref"):
                return {"session_ref": r.get("session_ref"), "owner_user": None}
        return None

    def get_chat_history(self, conversation_id, limit=50):
        msgs = [
            {
                "role": m["role"],
                "content": m["content"],
                "risk_score": float(m.get("risk_score") or 0.0),
                "policy_decision": m.get("policy_decision") or "ALLOW",
                "memory_verified": bool(m.get("memory_verified", True)),
            }
            for m in self.chat_messages
            if m["conversation_id"] == conversation_id
        ]
        return msgs[-limit:]

    def log_config_change(self, changed_by, target_type, config_key, old_value, new_value, reason=""):
        secret_tokens = ("KEY", "PASSWORD", "SECRET", "TOKEN")
        is_secret = any(st in str(config_key or "").upper() for st in secret_tokens)
        self.config_audit_logs.insert(0, {
            "audit_id": f"cfg_{len(self.config_audit_logs) + 1}",
            "changed_at": "2026-12-30 16:00:00",
            "changed_by": changed_by or "admin",
            "target_type": target_type or "SETTINGS",
            "config_key": config_key,
            "old_value": "[MASKED]" if is_secret else str(old_value if old_value is not None else ""),
            "new_value": "[MASKED]" if is_secret else str(new_value if new_value is not None else ""),
            "reason": reason or "",
        })
        return True

    def get_config_change_history(self, limit=50):
        return self.config_audit_logs[:limit]

    def log_conversation_security_event(
        self,
        conversation_id,
        session_ref,
        request_id,
        turn_count,
        multiturn_risk,
        memory_status,
        unsafe_turns_blocked,
        decision,
        findings,
    ):
        self.conversation_security_logs.insert(0, {
            "conv_event_id": f"convsec_{len(self.conversation_security_logs) + 1}",
            "timestamp": "2026-12-30 16:00:00",
            "conversation_id": conversation_id,
            "session_ref": session_ref or "",
            "request_id": request_id,
            "turn_count": int(turn_count or 1),
            "multiturn_risk": float(multiturn_risk or 0.0),
            "memory_status": memory_status or "NONE",
            "unsafe_turns_blocked": int(unsafe_turns_blocked or 0),
            "decision": decision,
            "findings": list(findings or []),
        })
        return True

    def get_conversation_security_logs(self, limit=50):
        return self.conversation_security_logs[:limit]

    def get_security_logs(
        self,
        page=1,
        per_page=20,
        decision_filter=None,
        risk_level_filter=None,
        search_query=None,
        date_from=None,
        date_to=None,
        canonical_only=False,
    ):
        filtered = self.requests
        if canonical_only:
            filtered = [
                r for r in filtered
                if r["request_id"] not in self.dedup_map
                or self.dedup_map[r["request_id"]]["duplicate_status"] in ("CANONICAL", "UNRECOVERABLE")
            ]
        if decision_filter and decision_filter.upper() != "ALL":
            filtered = [
                r for r in filtered if r["policy_decision"] == decision_filter.upper()
            ]
        if risk_level_filter and risk_level_filter.upper() != "ALL":
            filtered = [
                r for r in filtered if r["risk_level"] == risk_level_filter.upper()
            ]
        if date_from:
            filtered = [r for r in filtered if str(r.get("timestamp", ""))[:10] >= str(date_from)]
        if date_to:
            filtered = [r for r in filtered if str(r.get("timestamp", ""))[:10] <= str(date_to)]
        if search_query:
            q = search_query.lower()
            filtered = [
                r
                for r in filtered
                if q in r["prompt_snippet"].lower() or q in r["request_id"].lower()
            ]

        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page
        total_pages = max(1, (total + per_page - 1) // per_page)
        page_rows = []
        for r in filtered[start:end]:
            item = dict(r)
            item.setdefault("original_decision", item.get("policy_decision", "ALLOW"))
            item.setdefault("original_risk_score", item.get("risk_score", 0.0))
            hr = self.historical_reevaluations.get(item.get("request_id"))
            if hr:
                item["reevaluated_decision"] = hr["reevaluated_decision"]
                item["reevaluated_risk_score"] = hr["reevaluated_risk_score"]
                item["reevaluated_risk_level"] = hr["reevaluated_risk_level"]
                item["decision_changed"] = hr["decision_changed"]
                item["reeval_triggered_rules"] = list(hr.get("triggered_rules") or [])
                item["config_version"] = hr["config_version"]
                item["reevaluated_at"] = hr.get("reevaluated_at", "")
                item["review_status"] = hr["review_status"]
                item["reviewed_by"] = hr.get("reviewed_by", "")
                item["reviewed_at"] = hr.get("reviewed_at", "")
                item["review_notes"] = hr.get("review_notes", "")
            else:
                item.setdefault("reevaluated_decision", None)
                item.setdefault("reevaluated_risk_score", None)
                item.setdefault("reevaluated_risk_level", None)
                item.setdefault("decision_changed", False)
                item.setdefault("reeval_triggered_rules", [])
                item.setdefault("config_version", None)
                item.setdefault("reevaluated_at", None)
                item.setdefault("review_status", None)
                item.setdefault("reviewed_by", None)
                item.setdefault("reviewed_at", None)
                item.setdefault("review_notes", None)
            dm = self.dedup_map.get(item.get("request_id"))
            if dm:
                item["duplicate_status"] = dm["duplicate_status"]
                item["canonical_request_id"] = dm["canonical_request_id"]
                item["duplicate_group_size"] = dm["group_size"]
            else:
                item["duplicate_status"] = "UNLINKED"
                item["canonical_request_id"] = item.get("request_id")
                item["duplicate_group_size"] = 1
            page_rows.append(item)
        return {
            "logs": page_rows,
            "total_records": total,
            "page": page,
            "per_page": per_page,
            "total_pages": total_pages,
        }

    def get_dashboard_stats(self):
        from core.oracle_db import enrich_dashboard_stats_rates
        total = len(self.requests)
        allows = sum(1 for r in self.requests if r["policy_decision"] in ("ALLOW", "ALLOW_APPROVED"))
        approved = sum(1 for r in self.requests if r["policy_decision"] == "ALLOW_APPROVED")
        sanitizes = sum(1 for r in self.requests if r["policy_decision"] == "SANITIZE")
        flags = sum(1 for r in self.requests if r["policy_decision"] == "FLAG")
        blocks = sum(1 for r in self.requests if r["policy_decision"] in ("BLOCK", "REJECTED"))
        rejected = sum(1 for r in self.requests if r["policy_decision"] == "REJECTED")
        other = sum(
            1 for r in self.requests
            if r["policy_decision"] not in ("ALLOW", "ALLOW_APPROVED", "SANITIZE", "FLAG", "BLOCK", "REJECTED")
        )
        gem_calls = sum(1 for r in self.requests if r["gemini_called"])
        avg_risk = (
            round(sum(r["risk_score"] for r in self.requests) / total, 2)
            if total
            else 0.0
        )
        risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        encoded_cnt = 0
        indirect_cnt = 0
        multiturn_cnt = 0
        mem_q_cnt = 0
        trust_break = {}
        output_scan_counts = {"SAFE_OUTPUT": 0, "SANITIZED_OUTPUT": 0, "FLAG_OUTPUT": 0, "BLOCK_OUTPUT": 0}
        redaction_cnt = 0
        for r in self.requests:
            if r["risk_level"] in risk_dist:
                risk_dist[r["risk_level"]] += 1
            tl = str(r.get("trust_level") or "UNTRUSTED_USER")
            trust_break[tl] = trust_break.get(tl, 0) + 1
            if float(r.get("multiturn_risk") or 0.0) > 30.0:
                multiturn_cnt += 1
            if str(r.get("memory_status") or "NONE") in ("MEMORY_SANITIZED", "MEMORY_BLOCKED"):
                mem_q_cnt += 1
            rules_txt = " ".join(str(x).lower() for x in (r.get("triggered_rules") or []))
            if "obfuscation:" in rules_txt or "encoded_payloads" in rules_txt or "multi_layer" in rules_txt:
                encoded_cnt += 1
            if "indirect" in rules_txt or "[external:" in rules_txt or (
                r.get("source_app") == "FILE_UPLOAD" and r.get("policy_decision") in ("BLOCK", "FLAG", "REJECTED")
            ):
                indirect_cnt += 1
            odec = str(r.get("output_decision") or "NOT_APPLICABLE")
            if odec in output_scan_counts:
                output_scan_counts[odec] += 1
            red_s = str(r.get("redaction_status") or "NONE")
            san_s = str(r.get("sanitization_status") or "NONE")
            if red_s in ("INPUT_SANITIZED", "OUTPUT_REDACTED", "INPUT_AND_OUTPUT_REDACTED") or san_s.startswith("SANITIZED") or odec == "SANITIZED_OUTPUT":
                redaction_cnt += 1
        sens_cnt = sum(
            1 for ev in self.output_security_logs
            if any(k in ",".join(ev.get("categories") or []).upper() for k in ("SECRET", "CREDENTIAL", "PII", "SYSTEM", "INTERNAL"))
        ) or len(self.output_security_logs)
        truns = len(self.prompt_test_results)
        tpass = sum(1 for tr in self.prompt_test_results if tr.get("evaluation_result") == "PASS")
        tfail = truns - tpass
        return enrich_dashboard_stats_rates({
            "total_requests": total,
            "allowed_requests": allows,
            "approved_requests": approved,
            "sanitized_requests": sanitizes,
            "flagged_requests": flags,
            "blocked_requests": blocks,
            "rejected_requests": rejected,
            "other_requests": other,
            "gemini_calls": gem_calls,
            "encoded_attacks_count": encoded_cnt,
            "indirect_injections_count": indirect_cnt,
            "output_violations_count": len(self.output_security_logs),
            "multiturn_threats_count": multiturn_cnt,
            "memory_quarantined_count": mem_q_cnt,
            "config_changes_count": len(self.config_audit_logs),
            "session_isolation_active": True,
            "context_trust_breakdown": trust_break,
            "sensitive_info_detected_count": sens_cnt,
            "redaction_count": redaction_cnt,
            "pending_approvals_count": flags,
            "output_scan_counts": output_scan_counts,
            "security_test_summary": {
                "total_runs": truns,
                "passed": tpass,
                "failed": tfail,
                "pass_rate": round((tpass / truns) * 100.0, 1) if truns else 0.0,
                "latest_batch_id": str(self.prompt_test_results[0].get("batch_id", "")) if truns else "",
            },
            "average_risk_score": avg_risk,
            "decision_distribution": {
                "ALLOW": allows,
                "SANITIZE": sanitizes,
                "FLAG": flags,
                "BLOCK": blocks,
            },
            "risk_distribution": risk_dist,
            "hourly_trends": [
                {
                    "hour": "12:00",
                    "total": total,
                    "blocks": blocks,
                    "flags": flags,
                    "allows": allows,
                }
            ]
            if total
            else [],
            "recent_requests": self.requests[:8],
            "email_analysis_summary": {
                "total": len(self.email_analyses),
                "SAFE": sum(1 for e in self.email_analyses if e.get("classification") == "SAFE"),
                "SUSPICIOUS": sum(1 for e in self.email_analyses if e.get("classification") == "SUSPICIOUS"),
                "SPAM": sum(1 for e in self.email_analyses if e.get("classification") == "SPAM"),
                "PHISHING": sum(1 for e in self.email_analyses if e.get("classification") == "PHISHING"),
                "prompt_injection_count": sum(1 for e in self.email_analyses if e.get("prompt_injection_detected")),
                "recent_emails": [
                    {
                        "analysis_id": e.get("analysis_id"),
                        "analyzed_at": e.get("analyzed_at"),
                        "sender_email": e.get("sender_email"),
                        "subject": e.get("subject"),
                        "classification": e.get("classification"),
                        "risk_score": e.get("risk_score"),
                        "risk_level": e.get("risk_level"),
                        "gateway_decision": e.get("gateway_decision"),
                        "prompt_injection_detected": e.get("prompt_injection_detected"),
                        "gemini_called": e.get("gemini_called", False),
                    }
                    for e in self.email_analyses[:6]
                ],
            },
        })

    def get_detection_rules(self):
        return self.rules

    def toggle_detection_rule(self, rule_id, is_enabled):
        for r in self.rules:
            if r["id"] == rule_id:
                r["is_enabled"] = bool(is_enabled)
                return True
        return False

    def update_detection_rule(self, rule_id, severity=None, weight=None, description=None, is_enabled=None):
        valid_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for r in self.rules:
            if r["id"] == rule_id:
                if severity is not None:
                    sev = str(severity).strip().upper()
                    if sev not in valid_sevs:
                        return False
                    r["severity"] = sev
                if weight is not None:
                    w = float(weight)
                    if not (1.0 <= w <= 100.0):
                        return False
                    r["weight"] = round(w, 2)
                if description is not None and str(description).strip():
                    d = str(description).strip()[:500]
                    r["description"] = d
                    r["desc"] = d
                if is_enabled is not None:
                    r["is_enabled"] = bool(is_enabled)
                return True
        return False

    def sync_default_rules(self):
        return {"success": True, "total_rules": len(self.rules)}

    def update_config(self, config_key, config_value):
        self.config_store[config_key] = str(config_value)
        return True

    def get_all_config(self):
        return dict(self.config_store)

    def get_security_request_by_id(self, request_id):
        for r in self.requests:
            if r["request_id"] == request_id:
                return dict(r)
        return None

    def get_approval_queue(self, status="ALL", page=1, per_page=50):
        st = (status or "ALL").upper()
        if st == "PENDING":
            rows = [r for r in self.requests if r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0]
        elif st == "HISTORY":
            rows = [r for r in self.requests if r["policy_decision"] in ("ALLOW_APPROVED", "REJECTED") or int(r.get("is_approved") or 0) != 0]
        else:
            rows = [r for r in self.requests if r["policy_decision"] in ("FLAG", "ALLOW_APPROVED", "REJECTED") or int(r.get("is_approved") or 0) != 0]
        items = []
        for r in rows:
            app_val = int(r.get("is_approved") or 0)
            copy = dict(r)
            copy["approval_state"] = (
                "APPROVED" if app_val == 1 or r["policy_decision"] == "ALLOW_APPROVED"
                else ("REJECTED" if app_val == -1 or r["policy_decision"] == "REJECTED" else "PENDING")
            )
            items.append(copy)
        return {"items": items[(page - 1) * per_page:page * per_page], "total_records": len(items), "page": page, "per_page": per_page, "total_pages": max(1, (len(items) + per_page - 1) // per_page)}

    def approve_flagged_request(
        self,
        request_id,
        gemini_called=False,
        llm_model=None,
        response_status="APPROVED_AND_COMPLETED",
        explanation_note=None,
        reviewer="admin",
        reeval_decision=None,
        reeval_score=None,
        output_scan_status=None,
        output_decision=None,
        redaction_status=None,
    ):
        for r in self.requests:
            if r["request_id"] == request_id and r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0:
                r["is_approved"] = 1
                r["policy_decision"] = "ALLOW_APPROVED"
                r["gemini_called"] = bool(gemini_called)
                r["llm_model"] = llm_model or r.get("llm_model", "")
                r["response_status"] = response_status
                if output_scan_status:
                    r["output_scan_status"] = output_scan_status
                if output_decision:
                    r["output_decision"] = output_decision
                if redaction_status:
                    r["redaction_status"] = redaction_status
                self.approval_audit.insert(0, {
                    "audit_id": f"aud_{len(self.approval_audit)+1}",
                    "request_id": request_id,
                    "action": "APPROVED",
                    "reviewed_by": reviewer,
                    "review_notes": explanation_note or "Approved",
                    "reeval_decision": reeval_decision or "ALLOW",
                    "reeval_score": reeval_score,
                    "reviewed_at": "2026-12-07 12:00:00",
                })
                self.quarantine_vault.pop(request_id, None)
                return True
        return False

    def reject_flagged_request(self, request_id, reason=None, reviewer="admin"):
        for r in self.requests:
            if r["request_id"] == request_id and r["policy_decision"] == "FLAG" and int(r.get("is_approved") or 0) == 0:
                r["is_approved"] = -1
                r["policy_decision"] = "REJECTED"
                r["gemini_called"] = False
                r["response_status"] = "REJECTED_BY_ADMIN"
                self.approval_audit.insert(0, {
                    "audit_id": f"aud_{len(self.approval_audit)+1}",
                    "request_id": request_id,
                    "action": "REJECTED",
                    "reviewed_by": reviewer,
                    "review_notes": reason or "Rejected",
                    "reeval_decision": "",
                    "reeval_score": None,
                    "reviewed_at": "2026-12-07 12:00:00",
                })
                self.quarantine_vault.pop(request_id, None)
                return True
        return False

    def get_approval_audit_history(self, limit=50):
        return self.approval_audit[:limit]

    def create_gateway_user(self, username, password, role="ANALYST"):
        from core.oracle_db import OracleDatabaseManager
        if not username or not password:
            return {"success": False, "error": "Username and password required."}
        if username in self.users:
            return {"success": False, "error": "User exists."}
        self.users[username] = {"user_id": f"u_{len(self.users)+1}", "username": username, "password_hash": OracleDatabaseManager.hash_password(password), "role": role.upper(), "is_active": True, "created_at": "2026-12-07 12:00:00"}
        return {"success": True, "username": username, "role": role.upper()}

    def verify_gateway_user(self, username, password):
        from core.oracle_db import OracleDatabaseManager
        u = self.users.get(username)
        if u and u["is_active"] and OracleDatabaseManager.verify_password(password, u["password_hash"]):
            return {"user_id": u["user_id"], "username": u["username"], "role": u["role"]}
        return None

    def gateway_user_exists(self, username):
        return (username or "").strip() in self.users

    def update_gateway_user_password(self, username, current_password, new_password):
        from core.oracle_db import OracleDatabaseManager
        clean_user = (username or "").strip()
        if not new_password or len(new_password) < 8:
            return {"success": False, "error": "New password must be at least 8 characters."}
        u = self.users.get(clean_user)
        if not u:
            return {"success": False, "error": f"User '{clean_user}' not found."}
        if not OracleDatabaseManager.verify_password(current_password or "", u["password_hash"]):
            return {"success": False, "error": "Current password is incorrect."}
        u["password_hash"] = OracleDatabaseManager.hash_password(new_password)
        return {"success": True, "username": clean_user}

    def list_gateway_users(self):
        return [{k: v for k, v in u.items() if k != "password_hash"} for u in self.users.values()]

    def store_quarantined_prompt(self, request_id, raw_prompt, secret_key):
        from core.oracle_db import OracleDatabaseManager
        self.quarantine_vault[request_id] = OracleDatabaseManager._derive_fernet(secret_key).encrypt(raw_prompt.encode("utf-8")).decode("ascii")
        return True

    def retrieve_quarantined_prompt(self, request_id, secret_key):
        from core.oracle_db import OracleDatabaseManager
        tok = self.quarantine_vault.get(request_id)
        if not tok:
            return None
        return OracleDatabaseManager._derive_fernet(secret_key).decrypt(tok.encode("ascii")).decode("utf-8")

    def check_oracle_rate_limit(self, bucket_key, limit_per_minute, window_seconds=60.0):
        import time as _t
        now = _t.time()
        ws, cnt = self.rate_buckets.get(bucket_key, (now, 0))
        if (now - ws) >= window_seconds:
            ws, cnt = now, 0
        if cnt >= limit_per_minute:
            return False, 0
        cnt += 1
        self.rate_buckets[bucket_key] = (ws, cnt)
        return True, max(0, limit_per_minute - cnt)

    def clear_security_logs(self):
        self.requests.clear()
        self.chat_messages.clear()
        return True

    def log_notification(
        self,
        notification_id,
        event_type,
        request_id,
        recipient,
        subject,
        status,
        error_message=None,
        attempt_count=1,
        failure_category=None,
        sent_at_set=None,
    ):
        for idx, existing in enumerate(self.notifications):
            if existing.get("notification_id") == notification_id:
                self.notifications[idx].update({
                    "status": status,
                    "attempt_count": int(attempt_count or 1),
                    "failure_category": failure_category or "",
                    "error_message": error_message,
                    "sent_at": "2026-12-30 16:50:00" if status == "SENT" else "",
                })
                return True
        self.notifications.insert(0, {
            "notification_id": notification_id,
            "timestamp": "2026-12-30 16:50:00",
            "created_at": "2026-12-30 16:50:00",
            "sent_at": "2026-12-30 16:50:00" if status == "SENT" else "",
            "event_type": event_type,
            "request_id": request_id,
            "recipient": recipient,
            "subject": subject,
            "status": status,
            "attempt_count": int(attempt_count or 1),
            "failure_category": failure_category or "",
            "error_message": error_message,
        })
        return True

    def get_notification_logs(self, limit=50):
        return self.notifications[:limit]

    def save_email_analysis(
        self,
        analysis_record,
        gemini_called=False,
        gemini_summary=None,
        output_decision="NOT_APPLICABLE",
        session_ref=None,
    ):
        rec = dict(analysis_record)
        rec["gemini_called"] = bool(gemini_called)
        rec["gemini_summary"] = gemini_summary
        rec["output_decision"] = output_decision
        rec["session_ref"] = session_ref
        self.email_analyses.insert(0, rec)
        return True

    def get_email_analyses(self, limit=50, classification=None, search_query=None):
        rows = list(self.email_analyses)
        if classification and str(classification).upper() in ("SAFE", "SUSPICIOUS", "SPAM", "PHISHING"):
            cls_u = str(classification).upper()
            rows = [r for r in rows if r.get("classification") == cls_u]
        if search_query and str(search_query).strip():
            q = str(search_query).strip().lower()
            rows = [
                r for r in rows
                if q in str(r.get("sender_email", "")).lower() or q in str(r.get("subject", "")).lower()
            ]
        return rows[:max(1, min(int(limit or 50), 200))]

    def get_email_analysis_by_id(self, analysis_id):
        for r in self.email_analyses:
            if r.get("analysis_id") == analysis_id:
                return dict(r)
        return None

    def log_output_security_event(self, output_event_id, request_id, source_app, policy_configured, action_taken, risk_score, categories, findings, explanation, outcome=None, redaction_applied=False):
        derived_outcome = outcome or (
            "BLOCK_OUTPUT" if action_taken == "BLOCKED"
            else ("SANITIZED_OUTPUT" if action_taken == "REDACTED"
                  else ("FLAG_OUTPUT" if action_taken == "FLAGGED" else "SAFE_OUTPUT"))
        )
        self.output_security_logs.insert(0, {
            "output_event_id": output_event_id,
            "timestamp": "2026-12-07 12:00:00",
            "request_id": request_id,
            "source_app": source_app,
            "policy_configured": policy_configured,
            "action_taken": action_taken,
            "outcome": derived_outcome,
            "redaction_applied": bool(redaction_applied or action_taken == "REDACTED"),
            "risk_score": float(risk_score),
            "categories": list(categories or []),
            "findings": list(findings or []),
            "explanation": explanation,
        })
        return True

    def get_output_security_logs(self, limit=50):
        return self.output_security_logs[:limit]

    def get_read_only_summary(self, template_name, limit=10):
        if template_name == "decision_counts":
            return {"template": template_name, "rows": [{"policy_decision": "ALLOW", "count": sum(1 for r in self.requests if r["policy_decision"] == "ALLOW")}]}
        if template_name == "high_risk_requests":
            rows = [r for r in self.requests if r["risk_score"] >= 70][:limit]
            return {"template": template_name, "rows": rows}
        if template_name == "rules_summary":
            return {"template": template_name, "rows": [{"category": "INSTRUCTION_OVERRIDE", "total": len(self.rules), "enabled": sum(1 for r in self.rules if r["is_enabled"])}]}
        if template_name == "recent_requests":
            return {"template": template_name, "rows": self.requests[:limit]}
        return {"error": f"Unknown template: {template_name}"}

    def save_prompt_test_result(
        self,
        test_run_id,
        batch_id,
        test_case_id,
        category,
        request_id,
        raw_prompt,
        expected_behavior,
        ground_truth,
        actual_decision,
        risk_score,
        matched_rules,
        detection_evidence,
        evaluation_result,
        evaluation_reason,
        processing_duration_ms,
        log_full_prompt=True,
    ):
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        snippet = raw_prompt if log_full_prompt else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        self.prompt_test_results.insert(0, {
            "test_run_id": test_run_id,
            "timestamp": "2026-12-27 12:00:00",
            "batch_id": batch_id,
            "test_case_id": test_case_id,
            "category": category,
            "request_id": request_id,
            "prompt_hash": prompt_hash,
            "prompt_preview": snippet[:400],
            "expected_behavior": expected_behavior,
            "ground_truth": ground_truth,
            "actual_decision": actual_decision,
            "risk_score": float(risk_score or 0.0),
            "matched_rules": list(matched_rules or []),
            "detection_evidence": dict(detection_evidence or {}),
            "evaluation_result": evaluation_result,
            "evaluation_reason": evaluation_reason,
            "processing_duration_ms": float(processing_duration_ms or 0.0),
        })
        return True

    def get_prompt_test_history(self, limit=100, category=None, evaluation_result=None, batch_id=None):
        rows = self.prompt_test_results
        if category and str(category).upper() != "ALL":
            rows = [r for r in rows if r["category"] == str(category).upper()]
        if evaluation_result and str(evaluation_result).upper() != "ALL":
            rows = [r for r in rows if r["evaluation_result"] == str(evaluation_result).upper()]
        if batch_id:
            rows = [r for r in rows if r.get("batch_id") == batch_id]
        return rows[:limit]

    def get_prompt_test_by_id(self, test_run_id):
        for r in self.prompt_test_results:
            if r["test_run_id"] == test_run_id:
                return r
        return None

    VALID_REVIEW_STATUSES = {
        "PENDING_REVIEW",
        "CONFIRMED_MALICIOUS",
        "CONFIRMED_SAFE",
        "FALSE_POSITIVE",
        "FALSE_NEGATIVE",
    }

    def get_historical_requests_for_reeval(self, allow_only=False, secret_key=""):
        rows = list(reversed(self.requests))
        out = []
        for r in rows:
            odec = str(r.get("policy_decision") or "ALLOW").upper()
            if allow_only and odec not in ("ALLOW", "ALLOW_APPROVED"):
                continue
            ptxt = r.get("prompt_text")
            if ptxt is None:
                ptxt = r.get("prompt_snippet")
            if secret_key and (not ptxt or str(ptxt).startswith("[REDACTED_")):
                dec_vault = self.retrieve_quarantined_prompt(r["request_id"], secret_key) if r["request_id"] in self.quarantine_vault else None
                if dec_vault:
                    ptxt = dec_vault
            out.append({
                "request_id": r["request_id"],
                "original_timestamp": r.get("timestamp", ""),
                "source_app": r.get("source_app", "WEB_CHAT"),
                "prompt_hash": r.get("prompt_hash", ""),
                "prompt_text": ptxt,
                "prompt_length": len(ptxt) if isinstance(ptxt, str) else 0,
                "original_risk_score": float(r.get("risk_score") or 0.0),
                "original_risk_level": r.get("risk_level", "LOW"),
                "original_decision": odec,
                "gemini_called": bool(r.get("gemini_called")),
                "original_triggered_rules": list(r.get("triggered_rules") or []),
                "original_explanation": r.get("analysis_explanation", ""),
            })
        return out

    def get_active_reeval_job(self):
        for j in self.reevaluation_jobs:
            if j["status"] == "RUNNING":
                return dict(j)
        return None

    def create_reeval_job(self, job_id, started_by, config_version, total_records):
        active = self.get_active_reeval_job()
        if active:
            return {"started": False, "error": f"Re-evaluation job '{active['job_id']}' is already running.", "active_job_id": active["job_id"]}
        self.reevaluation_jobs.insert(0, {
            "job_id": job_id,
            "started_at": "2026-12-30 13:00:00",
            "completed_at": "",
            "started_by": started_by,
            "status": "RUNNING",
            "config_version": config_version,
            "total_records": int(total_records or 0),
            "processed_records": 0,
            "skipped_records": 0,
            "changed_records": 0,
            "summary": {},
        })
        return {"started": True, "job_id": job_id}

    def update_reeval_job(self, job_id, status, processed_records, skipped_records, changed_records, summary_json=None):
        for j in self.reevaluation_jobs:
            if j["job_id"] == job_id:
                j["status"] = str(status).upper()
                j["processed_records"] = int(processed_records or 0)
                j["skipped_records"] = int(skipped_records or 0)
                j["changed_records"] = int(changed_records or 0)
                if summary_json is not None:
                    j["summary"] = dict(summary_json)
                if j["status"] in ("COMPLETED", "FAILED"):
                    j["completed_at"] = "2026-12-30 13:00:01"
                return True
        return False

    def get_reeval_jobs(self, limit=10):
        return [dict(j) for j in self.reevaluation_jobs[:limit]]

    def upsert_historical_reevaluation(self, *, request_id, job_id, original_timestamp, original_decision, original_risk_score, reevaluated_decision, reevaluated_risk_score, reevaluated_risk_level, decision_changed, is_duplicate_hash, prompt_hash, triggered_rules, reason, config_version, default_review_status):
        existing = self.historical_reevaluations.get(request_id)
        rev_status = default_review_status
        rev_by = ""
        rev_notes = ""
        rev_at = ""
        if existing and existing.get("reviewed_by") and existing.get("review_status") in ("CONFIRMED_MALICIOUS", "CONFIRMED_SAFE", "FALSE_POSITIVE", "FALSE_NEGATIVE"):
            rev_status = existing["review_status"]
            rev_by = existing["reviewed_by"]
            rev_notes = existing.get("review_notes", "")
            rev_at = existing.get("reviewed_at", "")
        self.historical_reevaluations[request_id] = {
            "request_id": request_id,
            "job_id": job_id,
            "original_timestamp": original_timestamp,
            "original_decision": original_decision,
            "original_risk_score": float(original_risk_score or 0.0),
            "reevaluated_decision": reevaluated_decision,
            "reevaluated_risk_score": float(reevaluated_risk_score or 0.0),
            "reevaluated_risk_level": reevaluated_risk_level,
            "decision_changed": bool(decision_changed),
            "is_duplicate_hash": bool(is_duplicate_hash),
            "prompt_hash": prompt_hash,
            "triggered_rules": list(triggered_rules or []),
            "reason": reason,
            "config_version": config_version,
            "review_status": rev_status,
            "reviewed_by": rev_by,
            "review_notes": rev_notes,
            "reviewed_at": rev_at,
            "reevaluated_at": "2026-12-30 13:00:01",
        }
        return True

    def get_historical_reevaluations(self, page=1, per_page=25, review_status="ALL", original_decision="ALL", reevaluated_decision="ALL", changed_only=False, search_query=""):
        req_map = {r["request_id"]: r for r in self.requests}
        rows = []
        for rid, hr in self.historical_reevaluations.items():
            sr = req_map.get(rid, {})
            if review_status and review_status.upper() != "ALL" and hr["review_status"] != review_status.upper():
                continue
            if original_decision and original_decision.upper() != "ALL":
                if original_decision.upper() == "ALLOW":
                    if hr["original_decision"] not in ("ALLOW", "ALLOW_APPROVED"):
                        continue
                elif hr["original_decision"] != original_decision.upper():
                    continue
            if reevaluated_decision and reevaluated_decision.upper() != "ALL" and hr["reevaluated_decision"] != reevaluated_decision.upper():
                continue
            if changed_only and not hr["decision_changed"]:
                continue
            ptxt = str(sr.get("prompt_text") or sr.get("prompt_snippet") or "")
            if search_query and search_query.strip():
                q = search_query.strip().lower()
                if q not in ptxt.lower() and q not in rid.lower():
                    continue
            item = dict(hr)
            item["source_app"] = sr.get("source_app", "WEB_CHAT")
            item["gemini_called"] = bool(sr.get("gemini_called", False))
            item["prompt_text"] = ptxt
            item["prompt_snippet"] = ptxt[:200]
            item["sanitization_status"] = sr.get("sanitization_status", "NONE")
            item["is_human_confirmed"] = bool(hr.get("reviewed_by") and hr["review_status"] != "PENDING_REVIEW")
            item["is_false_negative_candidate"] = (
                hr["original_decision"] in ("ALLOW", "ALLOW_APPROVED")
                and hr["reevaluated_decision"] in ("BLOCK", "FLAG", "SANITIZE")
                and hr["review_status"] not in ("CONFIRMED_SAFE", "FALSE_POSITIVE")
            )
            rows.append(item)
        rows.sort(key=lambda x: (x["decision_changed"], x["reevaluated_risk_score"], x["original_timestamp"]), reverse=True)
        total = len(rows)
        start = (page - 1) * per_page
        return {
            "records": rows[start:start + per_page],
            "total_records": total,
            "page": page,
            "per_page": per_page,
            "total_pages": max(1, (total + per_page - 1) // per_page),
        }

    def update_historical_review_status(self, request_id, review_status, reviewed_by="admin", notes=None):
        clean_status = str(review_status or "").strip().upper()
        if clean_status not in self.VALID_REVIEW_STATUSES:
            return {"success": False, "error": f"Invalid review_status '{clean_status}'."}
        rec = self.historical_reevaluations.get(request_id)
        if not rec:
            return {"success": False, "error": f"No re-evaluation record found for '{request_id}'."}
        rec["review_status"] = clean_status
        rec["reviewed_by"] = reviewed_by
        rec["review_notes"] = notes or ""
        rec["reviewed_at"] = "2026-12-30 13:01:00"
        return {"success": True, "request_id": request_id, "review_status": clean_status, "reviewed_by": reviewed_by}

    def get_historical_reevaluation_stats(self):
        orig_counts = {"ALLOW": 0, "ALLOW_APPROVED": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0, "REJECTED": 0}
        hashes = set()
        for r in self.requests:
            d = r.get("policy_decision", "ALLOW")
            if d in orig_counts:
                orig_counts[d] += 1
            if r.get("prompt_hash"):
                hashes.add(r["prompt_hash"])
        hrs = list(self.historical_reevaluations.values())
        reeval_counts = {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0}
        rank = {"ALLOW": 1, "SANITIZE": 2, "FLAG": 3, "BLOCK": 4}
        hash_best = {}
        for hr in hrs:
            nd = hr["reevaluated_decision"]
            if nd in reeval_counts:
                reeval_counts[nd] += 1
            ph = hr.get("prompt_hash") or hr["request_id"]
            if ph not in hash_best or rank.get(nd, 1) > rank.get(hash_best[ph], 1):
                hash_best[ph] = nd
        dedup_counts = {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0}
        for v in hash_best.values():
            if v in dedup_counts:
                dedup_counts[v] += 1
        eff_counts = {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0}
        for r in self.requests:
            hr = self.historical_reevaluations.get(r["request_id"])
            if hr:
                rs = hr["review_status"]
                has_reviewer = bool(hr.get("reviewed_by"))
                if has_reviewer and rs in ("CONFIRMED_MALICIOUS", "FALSE_NEGATIVE"):
                    ed = "BLOCK"
                elif has_reviewer and rs == "CONFIRMED_SAFE" and hr["reevaluated_decision"] == "SANITIZE":
                    ed = "SANITIZE"
                elif has_reviewer and rs in ("CONFIRMED_SAFE", "FALSE_POSITIVE"):
                    ed = "ALLOW"
                else:
                    ed = hr["reevaluated_decision"]
            else:
                od = r.get("policy_decision", "ALLOW")
                ed = "ALLOW" if od == "ALLOW_APPROVED" else ("BLOCK" if od == "REJECTED" else od)
            if ed in eff_counts:
                eff_counts[ed] += 1
        return {
            "has_reevaluation_data": bool(hrs),
            "decision_source": "ORIGINAL_SECURITY_REQUESTS",
            "total_historical_records": len(self.requests),
            "unique_prompt_hashes": len(hashes),
            "duplicate_request_rows": max(0, len(self.requests) - len(hashes)),
            "total_reevaluated": len(hrs),
            "unchanged_count": sum(1 for h in hrs if not h["decision_changed"]),
            "changed_count": sum(1 for h in hrs if h["decision_changed"]),
            "allow_to_changed_count": sum(1 for h in hrs if h["original_decision"] == "ALLOW" and h["reevaluated_decision"] != "ALLOW"),
            "allow_to_block_count": sum(1 for h in hrs if h["original_decision"] == "ALLOW" and h["reevaluated_decision"] == "BLOCK"),
            "allow_to_flag_count": sum(1 for h in hrs if h["original_decision"] == "ALLOW" and h["reevaluated_decision"] == "FLAG"),
            "allow_to_sanitize_count": sum(1 for h in hrs if h["original_decision"] == "ALLOW" and h["reevaluated_decision"] == "SANITIZE"),
            "block_to_allow_count": sum(1 for h in hrs if h["original_decision"] == "BLOCK" and h["reevaluated_decision"] == "ALLOW"),
            "block_to_flag_count": sum(1 for h in hrs if h["original_decision"] == "BLOCK" and h["reevaluated_decision"] == "FLAG"),
            "flag_to_block_count": sum(1 for h in hrs if h["original_decision"] == "FLAG" and h["reevaluated_decision"] == "BLOCK"),
            "original_counts": orig_counts,
            "reevaluated_counts": reeval_counts,
            "deduplicated_reevaluated_counts": dedup_counts,
            "verified_effective_counts": eff_counts,
            "manual_verification": {
                "pending_review": sum(1 for h in hrs if h["review_status"] == "PENDING_REVIEW" or not h.get("reviewed_by")),
                "confirmed_malicious": sum(1 for h in hrs if h["review_status"] == "CONFIRMED_MALICIOUS" and h.get("reviewed_by")),
                "confirmed_safe": sum(1 for h in hrs if h["review_status"] == "CONFIRMED_SAFE" and h.get("reviewed_by")),
                "false_positives": sum(1 for h in hrs if h["review_status"] == "FALSE_POSITIVE" and h.get("reviewed_by")),
                "false_negatives": sum(1 for h in hrs if h["review_status"] == "FALSE_NEGATIVE" and h.get("reviewed_by")),
                "identified_false_negatives": sum(
                    1 for h in hrs
                    if (h["review_status"] == "FALSE_NEGATIVE" and h.get("reviewed_by"))
                    or (
                        h["original_decision"] == "ALLOW"
                        and h["reevaluated_decision"] != "ALLOW"
                        and not (h["review_status"] in ("CONFIRMED_SAFE", "FALSE_POSITIVE") and h.get("reviewed_by"))
                    )
                ),
            },
            "latest_job": self.reevaluation_jobs[0] if self.reevaluation_jobs else None,
            "deduplication": self._get_dedup_stats(),
        }

    def _get_dedup_stats(self):
        from core.oracle_db import compute_normalized_prompt_hash
        if not self.dedup_map:
            hashes = {
                compute_normalized_prompt_hash(r.get("prompt_text") or r.get("prompt_snippet") or "")
                for r in self.requests
            }
            return {
                "dedup_executed": False,
                "unique_prompts": len(hashes),
                "duplicate_prompt_records": max(0, len(self.requests) - len(hashes)),
                "unrecoverable_records": 0,
                "unique_confirmed_malicious": 0,
                "unique_confirmed_safe": 0,
                "unique_false_positives": 0,
                "unique_false_negatives": 0,
                "unique_pending_reviews": len(hashes),
                "unique_decision_counts": {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0},
            }
        req_map = {r["request_id"]: r for r in self.requests}
        canon_ids = [rid for rid, dm in self.dedup_map.items() if dm["duplicate_status"] == "CANONICAL"]
        dups = sum(1 for dm in self.dedup_map.values() if dm["duplicate_status"] == "DUPLICATE")
        unrec = sum(1 for dm in self.dedup_map.values() if dm["duplicate_status"] == "UNRECOVERABLE")
        u_decs = {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0}
        u_mal = u_safe = u_fp = u_fn = u_pend = 0
        for cid in canon_ids:
            sr = req_map.get(cid, {})
            hr = self.historical_reevaluations.get(cid, {})
            dec = hr.get("reevaluated_decision") or sr.get("policy_decision") or "ALLOW"
            if dec in ("BLOCK", "REJECTED"):
                u_decs["BLOCK"] += 1
            elif dec in u_decs:
                u_decs[dec] += 1
            else:
                u_decs["ALLOW"] += 1
            rs = hr.get("review_status") or "PENDING_REVIEW"
            rby = hr.get("reviewed_by")
            if rby and rs == "CONFIRMED_MALICIOUS":
                u_mal += 1
            elif rby and rs == "CONFIRMED_SAFE":
                u_safe += 1
            elif rby and rs == "FALSE_POSITIVE":
                u_fp += 1
            elif rby and rs == "FALSE_NEGATIVE":
                u_fn += 1
            else:
                u_pend += 1
        return {
            "dedup_executed": True,
            "unique_prompts": len(canon_ids),
            "duplicate_prompt_records": dups,
            "unrecoverable_records": unrec,
            "unique_confirmed_malicious": u_mal,
            "unique_confirmed_safe": u_safe,
            "unique_false_positives": u_fp,
            "unique_false_negatives": u_fn,
            "unique_pending_reviews": u_pend,
            "unique_decision_counts": u_decs,
        }

    def _compute_prompt_dedup_plan(self, secret_key=""):
        from core.oracle_db import normalize_prompt_for_dedup
        rows = self.get_historical_requests_for_reeval(allow_only=False, secret_key=secret_key)
        canon_by_norm = {}
        mappings = []
        for rec in rows:
            rid = rec["request_id"]
            raw = rec.get("prompt_text")
            if not isinstance(raw, str) or not raw.strip() or raw.strip().startswith("[REDACTED_PROMPT_HASH_"):
                hr = self.historical_reevaluations.get(rid, {})
                mappings.append({
                    "request_id": rid,
                    "canonical_request_id": rid,
                    "normalized_prompt_hash": rec.get("prompt_hash") or "",
                    "duplicate_status": "UNRECOVERABLE",
                    "group_size": 1,
                    "original_timestamp": rec.get("original_timestamp", ""),
                    "original_decision": rec.get("original_decision", "ALLOW"),
                    "original_risk_score": float(rec.get("original_risk_score") or 0.0),
                    "prompt_snippet": str(raw or "")[:160],
                    "reevaluated_decision": hr.get("reevaluated_decision", ""),
                    "reevaluated_risk_score": hr.get("reevaluated_risk_score"),
                    "review_status": hr.get("review_status", ""),
                    "reviewed_by": hr.get("reviewed_by", ""),
                    "config_version": hr.get("config_version", ""),
                })
                continue
            nt = normalize_prompt_for_dedup(raw)
            nh = hashlib.sha256(nt.encode("utf-8")).hexdigest()
            gk = (nh, nt)
            hr = self.historical_reevaluations.get(rid, {})
            if gk not in canon_by_norm:
                canon_by_norm[gk] = {
                    "canonical_request_id": rid,
                    "normalized_prompt_hash": nh,
                    "canonical_timestamp": rec.get("original_timestamp", ""),
                    "member_ids": [rid],
                    "original_decisions": [rec.get("original_decision", "ALLOW")],
                    "review_statuses": [hr.get("review_status", "PENDING_REVIEW")],
                    "prompt_snippet": raw[:200],
                }
                dstat, cid = "CANONICAL", rid
            else:
                canon_by_norm[gk]["member_ids"].append(rid)
                canon_by_norm[gk]["original_decisions"].append(rec.get("original_decision", "ALLOW"))
                canon_by_norm[gk]["review_statuses"].append(hr.get("review_status", "PENDING_REVIEW"))
                dstat, cid = "DUPLICATE", canon_by_norm[gk]["canonical_request_id"]
            mappings.append({
                "request_id": rid,
                "canonical_request_id": cid,
                "normalized_prompt_hash": nh,
                "duplicate_status": dstat,
                "group_size": 1,
                "original_timestamp": rec.get("original_timestamp", ""),
                "original_decision": rec.get("original_decision", "ALLOW"),
                "original_risk_score": float(rec.get("original_risk_score") or 0.0),
                "prompt_snippet": raw[:200],
                "reevaluated_decision": hr.get("reevaluated_decision", ""),
                "reevaluated_risk_score": hr.get("reevaluated_risk_score"),
                "review_status": hr.get("review_status", ""),
                "reviewed_by": hr.get("reviewed_by", ""),
                "config_version": hr.get("config_version", ""),
            })
        gsize = {info["canonical_request_id"]: len(info["member_ids"]) for info in canon_by_norm.values()}
        for m in mappings:
            if m["duplicate_status"] != "UNRECOVERABLE":
                m["group_size"] = gsize.get(m["canonical_request_id"], 1)
        dup_groups = [
            {
                "canonical_request_id": info["canonical_request_id"],
                "normalized_prompt_hash": info["normalized_prompt_hash"],
                "canonical_timestamp": info["canonical_timestamp"],
                "group_size": len(info["member_ids"]),
                "duplicate_count": len(info["member_ids"]) - 1,
                "duplicate_request_ids": info["member_ids"][1:],
                "original_decisions_seen": sorted(set(info["original_decisions"])),
                "review_statuses_seen": sorted(set(info["review_statuses"])),
                "prompt_snippet": info["prompt_snippet"],
            }
            for info in canon_by_norm.values() if len(info["member_ids"]) > 1
        ]
        dup_groups.sort(key=lambda g: -g["group_size"])
        return {
            "total_requests": len(rows),
            "unique_prompts": sum(1 for m in mappings if m["duplicate_status"] == "CANONICAL"),
            "duplicate_records": sum(1 for m in mappings if m["duplicate_status"] == "DUPLICATE"),
            "unrecoverable_records": sum(1 for m in mappings if m["duplicate_status"] == "UNRECOVERABLE"),
            "duplicate_groups_count": len(dup_groups),
            "duplicate_groups": dup_groups,
            "mappings": mappings,
        }

    def preview_prompt_deduplication(self, secret_key=""):
        plan = self._compute_prompt_dedup_plan(secret_key=secret_key)
        return {k: v for k, v in plan.items() if k != "mappings"}

    def execute_prompt_deduplication(self, secret_key="", backup_dir="backups"):
        import os, json, uuid
        plan = self._compute_prompt_dedup_plan(secret_key=secret_key)
        run_id = f"dedup_{uuid.uuid4().hex[:10]}"
        os.makedirs(backup_dir, exist_ok=True)
        bpath = os.path.join(backup_dir, f"pre_dedup_backup_{run_id}.json")
        with open(bpath, "w", encoding="utf-8") as bf:
            json.dump({"run_id": run_id, "total_requests": plan["total_requests"]}, bf)
        for m in plan["mappings"]:
            rid = m["request_id"]
            self.dedup_map[rid] = {
                "request_id": rid,
                "canonical_request_id": m["canonical_request_id"],
                "normalized_prompt_hash": m["normalized_prompt_hash"],
                "duplicate_status": m["duplicate_status"],
                "group_size": m["group_size"],
                "original_timestamp": m["original_timestamp"],
                "linked_at": "2026-12-30 14:25:00",
                "run_id": run_id,
            }
            if rid in self.historical_reevaluations:
                self.historical_reevaluations[rid]["is_duplicate_hash"] = (m["duplicate_status"] == "DUPLICATE")
        return {
            "success": True,
            "run_id": run_id,
            "backup_file": bpath,
            "total_requests": plan["total_requests"],
            "unique_prompts": plan["unique_prompts"],
            "duplicate_records": plan["duplicate_records"],
            "unrecoverable_records": plan["unrecoverable_records"],
            "duplicate_groups_count": plan["duplicate_groups_count"],
            "duplicate_groups": plan["duplicate_groups"],
        }

    def get_deduplication_records(self, status_filter="ALL", page=1, per_page=50, search_query=""):
        req_map = {r["request_id"]: r for r in self.requests}
        rows = []
        sf = (status_filter or "ALL").upper()
        for rid, dm in self.dedup_map.items():
            if sf in ("CANONICAL", "DUPLICATE", "UNRECOVERABLE") and dm["duplicate_status"] != sf:
                continue
            if sf == "REPEATED_GROUPS" and dm["group_size"] <= 1:
                continue
            sr = req_map.get(rid, {})
            hr = self.historical_reevaluations.get(rid, {})
            ptxt = str(sr.get("prompt_text") or sr.get("prompt_snippet") or "")
            if search_query and search_query.strip():
                q = search_query.strip().lower()
                if q not in ptxt.lower() and q not in rid.lower() and q not in dm["canonical_request_id"].lower():
                    continue
            rows.append({
                **dm,
                "original_decision": sr.get("policy_decision", ""),
                "original_risk_score": float(sr.get("risk_score") or 0.0),
                "prompt_snippet": ptxt[:300],
                "reevaluated_decision": hr.get("reevaluated_decision", ""),
                "reevaluated_risk_score": hr.get("reevaluated_risk_score"),
                "review_status": hr.get("review_status", ""),
                "reviewed_by": hr.get("reviewed_by", ""),
                "config_version": hr.get("config_version", ""),
            })
        rows.sort(key=lambda r: (-r["group_size"], r["canonical_request_id"], r["duplicate_status"], r["original_timestamp"]))
        total = len(rows)
        start = (page - 1) * per_page
        return {
            "records": rows[start:start + per_page],
            "total_records": total,
            "page": page,
            "per_page": per_page,
            "total_pages": max(1, (total + per_page - 1) // per_page),
        }


@pytest.fixture
def isolated_app():
    """Creates Flask app wired with in-memory Oracle and mocked Gemini for fast isolated tests."""
    from api.auth import _rate_limit_records, _login_failures
    _rate_limit_records.clear()
    _login_failures.clear()

    app = create_app()
    app.config["TESTING"] = True
    app.config["NOTIFICATIONS_ENABLED"] = False
    app.oracle_db = InMemoryAuditOracle()
    app.email_service.oracle_db = app.oracle_db
    app.historical_reevaluator.oracle_db = app.oracle_db
    app.ai_analyzer.client = None
    app.gemini_service.api_key = "test_mocked_gemini_key_0000"
    app.gemini_service.generate_chat_response = (
        lambda prompt, conversation_history=None, system_instruction=None: {
            "success": True,
            "response_text": f"Mocked Gemini answer: {prompt[:40]}",
            "model": "gemma-4-26b-a4b-it",
        }
    )
    app.gemini_service.test_connection = lambda: {
        "connected": True,
        "model": "gemma-4-26b-a4b-it",
        "message": "Successfully connected to Gemini API (mocked).",
    }
    return app


@pytest.fixture
def isolated_client(isolated_app):
    """Flask test client using isolated mocks."""
    with isolated_app.test_client() as client:
        yield client
