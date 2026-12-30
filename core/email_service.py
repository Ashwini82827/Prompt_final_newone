import hashlib
import html
import logging
import re
import smtplib
import socket
import threading
import time
import uuid
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class EmailNotificationService:
    """
    Centralized SMTP email & security alert dispatcher.

    Supports:
      - Gmail STARTTLS / custom TLS / SSL authentication via env vars
      - Three security alert classes:
          1) CRITICAL_ATTACK / BLOCKED_REQUEST
          2) REPEATED_SUSPICIOUS_ACTIVITY (with configurable window + cooldown)
          3) FLAGGED_REQUEST (Admin Approval pending, never auto-approved)
      - Duplicate alert prevention & per-actor cooldowns
      - Failure classification & credential redaction (never exposes passwords)
      - Non-blocking background dispatch for gateway traffic when enabled
      - Oracle NOTIFICATION_LOGS persistence with fail-open email delivery
        (email failures NEVER alter the gateway's ALLOW/FLAG/BLOCK/SANITIZE decision)
    """

    DEDUP_TTL_SECONDS = 300.0

    def __init__(self, oracle_db, config_getter):
        self.oracle_db = oracle_db
        self._config_getter = config_getter
        self._lock = threading.Lock()
        self._dedup_cache: Dict[tuple, float] = {}
        self._actor_events: Dict[str, List[float]] = {}
        self._actor_cooldowns: Dict[str, float] = {}
        self._history: List[Dict[str, Any]] = []

    def _cfg(self, key: str, default: Any = None) -> Any:
        cfg = self._config_getter() if callable(self._config_getter) else {}
        return cfg.get(key, default)

    @staticmethod
    def validate_email_address(address: str) -> bool:
        return bool(isinstance(address, str) and _EMAIL_RE.match(address.strip()))

    def parse_recipients(self, raw: Optional[str] = None) -> tuple[List[str], List[str]]:
        source = (
            raw
            if raw is not None
            else str(self._cfg("ALERT_RECIPIENTS") or self._cfg("ADMIN_EMAIL") or "")
        )
        valid: List[str] = []
        invalid: List[str] = []
        for token in source.split(","):
            addr = token.strip()
            if not addr:
                continue
            if self.validate_email_address(addr):
                if addr not in valid:
                    valid.append(addr)
            else:
                invalid.append(addr)
        return valid, invalid

    def _mask_secret_in_text(self, text: str) -> str:
        msg = str(text or "")
        pwd = str(self._cfg("SMTP_PASSWORD", "") or "").strip()
        if pwd and pwd in msg:
            msg = msg.replace(pwd, "[REDACTED_SMTP_PASSWORD]")
        return msg[:500]

    @staticmethod
    def _classify_smtp_error(exc: Exception) -> str:
        if isinstance(exc, smtplib.SMTPAuthenticationError):
            return "AUTH_FAILURE"
        if isinstance(
            exc,
            (
                smtplib.SMTPConnectError,
                smtplib.SMTPServerDisconnected,
                ConnectionError,
                TimeoutError,
                socket.timeout,
                socket.gaierror,
                OSError,
            ),
        ):
            return "CONNECTION_ERROR"
        if isinstance(exc, smtplib.SMTPRecipientsRefused):
            return "INVALID_RECIPIENT"
        if isinstance(exc, smtplib.SMTPException):
            return "SMTP_SERVER_ERROR"
        return "DELIVERY_ERROR"

    def validate_configuration(self) -> Dict[str, Any]:
        host = str(self._cfg("SMTP_HOST", "") or "").strip()
        port = int(self._cfg("SMTP_PORT", 587) or 587)
        username = str(self._cfg("SMTP_USERNAME", "") or "").strip()
        password = str(self._cfg("SMTP_PASSWORD", "") or "")
        from_email = (
            str(self._cfg("SMTP_FROM_EMAIL") or self._cfg("SMTP_SENDER") or "").strip()
            or username
        )
        valid_recp, invalid_recp = self.parse_recipients()

        errors: List[str] = []
        if not host:
            errors.append("SMTP_HOST is not configured.")
        if not (1 <= port <= 65535):
            errors.append("SMTP_PORT must be between 1 and 65535.")
        if "gmail.com" in host.lower() and not username:
            errors.append("SMTP_USERNAME is required for Gmail SMTP.")
        if username and not password:
            errors.append("SMTP_PASSWORD (App Password) is required when SMTP_USERNAME is set.")
        if from_email and not self.validate_email_address(from_email):
            errors.append("SMTP_FROM_EMAIL / SMTP_SENDER is invalid.")
        if invalid_recp:
            errors.append(f"Invalid recipient email address(es): {', '.join(invalid_recp)}")

        history = self.get_history(limit=25)
        last_failure = next(
            (h for h in history if h.get("status") in ("FAILED", "VALIDATION_ERROR")),
            None,
        )

        return {
            "valid": len(errors) == 0,
            "enabled": bool(self._cfg("NOTIFICATIONS_ENABLED", False)),
            "smtp_host": host,
            "smtp_port": port,
            "smtp_use_tls": bool(self._cfg("SMTP_USE_TLS", True)),
            "smtp_use_ssl": bool(self._cfg("SMTP_USE_SSL", False)),
            "smtp_username": username,
            "smtp_password_set": bool(password),
            "from_email": from_email,
            "admin_recipients": valid_recp,
            "recipients_count": len(valid_recp),
            "invalid_recipients": invalid_recp,
            "repeated_suspicious_threshold": int(self._cfg("REPEATED_SUSPICIOUS_THRESHOLD", 3) or 3),
            "repeated_suspicious_window_seconds": int(self._cfg("REPEATED_SUSPICIOUS_WINDOW_SECONDS", 300) or 300),
            "alert_cooldown_seconds": int(self._cfg("ALERT_COOLDOWN_SECONDS", 300) or 300),
            "notify_critical_risk_min": int(self._cfg("NOTIFY_CRITICAL_RISK_MIN", 71) or 71),
            "last_failure_reason": (last_failure or {}).get("error_message", ""),
            "last_failure_category": (last_failure or {}).get("failure_category", ""),
            "last_failure_at": (last_failure or {}).get("timestamp", ""),
            "errors": errors,
        }

    def _open_smtp_client(self):
        host = str(self._cfg("SMTP_HOST", "") or "").strip()
        port = int(self._cfg("SMTP_PORT", 587) or 587)
        timeout = max(2, int(self._cfg("SMTP_TIMEOUT_SECONDS", 10) or 10))
        use_ssl = bool(self._cfg("SMTP_USE_SSL", False))
        use_tls = bool(self._cfg("SMTP_USE_TLS", True))
        username = str(self._cfg("SMTP_USERNAME", "") or "").strip()
        password = str(self._cfg("SMTP_PASSWORD", "") or "")

        client = None
        try:
            if use_ssl:
                client = smtplib.SMTP_SSL(host=host, port=port, timeout=timeout)
            else:
                client = smtplib.SMTP(host=host, port=port, timeout=timeout)
                client.ehlo()
                if use_tls:
                    client.starttls()
                    client.ehlo()

            if username and password:
                client.login(username, password)
            return client
        except Exception:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    pass
            raise

    @staticmethod
    def _close_client_safely(client) -> None:
        if client is None:
            return
        try:
            client.quit()
        except Exception:
            try:
                client.close()
            except Exception:
                pass

    def test_connection(self) -> Dict[str, Any]:
        validation = self.validate_configuration()
        if not validation["valid"] and validation["errors"]:
            return {
                "connected": False,
                "failure_category": "CONFIG_MISSING",
                "message": "; ".join(validation["errors"]),
            }

        client = None
        try:
            client = self._open_smtp_client()
            code, _ = client.noop()
            return {
                "connected": True,
                "smtp_host": validation["smtp_host"],
                "smtp_port": validation["smtp_port"],
                "smtp_use_tls": validation["smtp_use_tls"],
                "message": f"SMTP connection verified (code={code}).",
            }
        except Exception as exc:
            fcat = self._classify_smtp_error(exc)
            clean_err = self._mask_secret_in_text(f"{type(exc).__name__}: {exc}")
            logger.warning("SMTP connection test failed (%s): %s", fcat, clean_err)
            return {
                "connected": False,
                "failure_category": fcat,
                "smtp_host": validation["smtp_host"],
                "smtp_port": validation["smtp_port"],
                "message": f"SMTP connection failed ({fcat}): {clean_err}",
            }
        finally:
            self._close_client_safely(client)

    @staticmethod
    def _infer_category(triggered_rules: Optional[List[str]]) -> str:
        joined = " ".join(str(r) for r in (triggered_rules or [])).lower()
        if "indirect" in joined or "[external:" in joined:
            return "INDIRECT_PROMPT_INJECTION"
        if "obfuscation" in joined or "encoded" in joined or "base64" in joined:
            return "OBFUSCATED_ENCODING"
        if "override" in joined:
            return "INSTRUCTION_OVERRIDE"
        if "jailbreak" in joined or "dan" in joined:
            return "JAILBREAK"
        if "prompt" in joined or "credential" in joined or "secret" in joined:
            return "PROMPT_OR_CREDENTIAL_EXTRACTION"
        if "multi-turn" in joined:
            return "MULTI_TURN_ESCALATION"
        return "SECURITY_POLICY_VIOLATION"

    @staticmethod
    def _redact_preview(prompt_preview: str) -> str:
        text = str(prompt_preview or "").strip()
        if not text:
            return "[NONE]"
        text = re.sub(r"\bAIza[0-9A-Za-z_-]{16,}\b", "[REDACTED_API_KEY]", text)
        text = re.sub(r"\bsk-[A-Za-z0-9_-]{16,}\b", "[REDACTED_SECRET]", text)
        text = re.sub(
            r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+",
            r"\1=[REDACTED]",
            text,
        )
        return text[:140] + ("..." if len(text) > 140 else "")

    @classmethod
    def build_alert_template(
        cls,
        event_type: str,
        request_id: str,
        risk_score: float,
        policy_decision: str,
        prompt_preview: str,
        triggered_rules: Optional[List[str]] = None,
        category: Optional[str] = None,
        reason: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> tuple[str, str, str]:
        """Build HTML-escaped, secret-free subject + plain text + HTML alert bodies."""
        evt = str(event_type or "SECURITY_ALERT").upper()
        ts = timestamp or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        det_cat = category or cls._infer_category(triggered_rules)
        raw_rules = [str(r) for r in (triggered_rules or [])[:8]]
        if evt in ("FLAGGED_REQUEST", "REPEATED_SUSPICIOUS_ACTIVITY"):
            # Strip quoted prompt snippets like ('...') so confidential prompt fragments never appear in FLAG/repeated alerts
            sanitized_rules = [re.sub(r"\s*\([^)]*'[^)]*\)", "", rule).strip() for rule in raw_rules]
            rules_str = ", ".join(sanitized_rules) or "None"
            det_reason = (
                f"Suspicious request held pending administrator approval ({det_cat}, risk {float(risk_score):.1f}/100)."
                if evt == "FLAGGED_REQUEST"
                else str(reason or f"Repeated suspicious activity ({det_cat})")[:300]
            )
        else:
            rules_str = ", ".join(raw_rules) or "None"
            det_reason = str(reason or rules_str or f"Security policy decision: {policy_decision}")[:300]

        if evt == "FLAGGED_REQUEST":
            alert_title = "Administrator Approval Required (Pending FLAG Review)"
            summary_text = "[Confidential prompt content withheld — review inside authenticated /approvals queue]"
            extra_note = (
                "Action Required: Administrator approval is PENDING inside the authenticated "
                "/approvals web interface. Requests are never approved via email."
            )
        elif evt == "REPEATED_SUSPICIOUS_ACTIVITY":
            alert_title = "Repeated Suspicious Activity Threshold Exceeded"
            summary_text = "[Prompt content omitted — repeated suspicious probes from isolated session]"
            extra_note = (
                "Multiple suspicious/blocked requests exceeded the configured sliding-window threshold."
            )
        elif evt in ("CRITICAL_ATTACK", "BLOCKED_REQUEST"):
            alert_title = "Critical Security Attack Alert"
            summary_text = cls._redact_preview(prompt_preview)
            extra_note = "Malicious request was blocked pre-flight and never forwarded to Gemini."
        elif evt == "TEST_ALERT":
            alert_title = "SMTP Alert Delivery Verification Test"
            summary_text = cls._redact_preview(prompt_preview)
            extra_note = "Confirmed live SMTP delivery from Prompt Injection Security Gateway."
        else:
            alert_title = f"Security Event Notification ({evt})"
            summary_text = cls._redact_preview(prompt_preview)
            extra_note = f"Policy decision recorded: {policy_decision}."

        safe_title = html.escape(alert_title)
        safe_event = html.escape(evt)
        safe_req = html.escape(str(request_id or "N/A"))
        safe_ts = html.escape(ts)
        safe_dec = html.escape(str(policy_decision or "UNKNOWN"))
        safe_cat = html.escape(det_cat)
        safe_reason = html.escape(det_reason)
        safe_rules = html.escape(rules_str)
        safe_preview = html.escape(summary_text)
        safe_note = html.escape(extra_note)

        subject = f"[Prompt Injection Gateway] {alert_title} | {policy_decision} (Risk {float(risk_score):.1f}/100)"
        plain_body = (
            f"{alert_title}\n"
            f"==================================================\n"
            f"Event Type         : {evt}\n"
            f"Request ID         : {request_id}\n"
            f"Timestamp          : {ts}\n"
            f"Security Decision  : {policy_decision}\n"
            f"Risk Score         : {float(risk_score):.2f}/100\n"
            f"Detection Category : {det_cat}\n"
            f"Detection Reason   : {det_reason}\n"
            f"Triggered Rules    : {rules_str}\n"
            f"Prompt Summary     : {summary_text}\n"
            f"Notice             : {extra_note}\n"
        )
        html_body = (
            f"<html><body>"
            f"<h3>{safe_title}</h3>"
            f"<ul>"
            f"<li><strong>Event Type:</strong> {safe_event}</li>"
            f"<li><strong>Request ID:</strong> <code>{safe_req}</code></li>"
            f"<li><strong>Detection Timestamp:</strong> {safe_ts}</li>"
            f"<li><strong>Security Decision:</strong> {safe_dec}</li>"
            f"<li><strong>Risk Score:</strong> {float(risk_score):.2f}/100</li>"
            f"<li><strong>Detection Category:</strong> {safe_cat}</li>"
            f"<li><strong>Detection Reason:</strong> {safe_reason}</li>"
            f"<li><strong>Triggered Rules:</strong> {safe_rules}</li>"
            f"</ul>"
            f"<p><strong>Safely Redacted Prompt Summary:</strong><br><pre>{safe_preview}</pre></p>"
            f"<p><em>{safe_note}</em></p>"
            f"</body></html>"
        )
        return subject, plain_body, html_body

    def _dedup_window(self) -> float:
        try:
            return max(5.0, float(self._cfg("ALERT_COOLDOWN_SECONDS", self.DEDUP_TTL_SECONDS) or self.DEDUP_TTL_SECONDS))
        except (TypeError, ValueError):
            return self.DEDUP_TTL_SECONDS

    def _is_duplicate(self, event_type: str, request_id: str) -> bool:
        now = time.time()
        ttl = self._dedup_window()
        evt_norm = str(event_type or "").upper()
        if evt_norm == "CRITICAL_ATTACK":
            evt_norm = "BLOCKED_REQUEST"
        key = (evt_norm, str(request_id or ""))
        with self._lock:
            expired = [k for k, ts in self._dedup_cache.items() if (now - ts) > ttl]
            for k in expired:
                self._dedup_cache.pop(k, None)
            if key in self._dedup_cache:
                return True
            self._dedup_cache[key] = now
            return False

    def _record_attempt(
        self,
        notification_id: str,
        event_type: str,
        request_id: Optional[str],
        recipient: str,
        subject: str,
        status: str,
        error_message: Optional[str] = None,
        attempt_count: int = 1,
        failure_category: Optional[str] = None,
        sent_at: Optional[str] = None,
    ) -> None:
        safe_err = self._mask_secret_in_text(error_message or "")
        created_ts = time.strftime("%Y-%m-%d %H:%M:%S")
        item = {
            "notification_id": notification_id,
            "timestamp": created_ts,
            "created_at": created_ts,
            "sent_at": sent_at or (created_ts if status == "SENT" else ""),
            "event_type": event_type,
            "request_id": request_id or "",
            "recipient": recipient,
            "subject": subject,
            "status": status,
            "attempt_count": int(attempt_count or 1),
            "failure_category": failure_category or ("NONE" if status == "SENT" else status),
            "error_message": safe_err,
        }
        with self._lock:
            # Update in-place if transitioning QUEUED -> SENT/FAILED
            updated = False
            for idx, existing in enumerate(self._history):
                if existing.get("notification_id") == notification_id:
                    self._history[idx] = item
                    updated = True
                    break
            if not updated:
                self._history.insert(0, item)
                self._history = self._history[:200]
        try:
            import inspect
            log_fn = getattr(self.oracle_db, "log_notification", None)
            if callable(log_fn):
                sig = inspect.signature(log_fn)
                kwargs = {
                    "notification_id": notification_id,
                    "event_type": event_type,
                    "request_id": request_id,
                    "recipient": recipient,
                    "subject": subject,
                    "status": status,
                    "error_message": safe_err or None,
                }
                if "attempt_count" in sig.parameters:
                    kwargs["attempt_count"] = int(attempt_count or 1)
                if "failure_category" in sig.parameters:
                    kwargs["failure_category"] = failure_category or ("NONE" if status == "SENT" else status)
                if "sent_at_set" in sig.parameters:
                    kwargs["sent_at_set"] = (status == "SENT")
                log_fn(**kwargs)
        except Exception:
            pass

    def get_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            mem_rows = list(self._history)
        try:
            db_fn = getattr(self.oracle_db, "get_notification_logs", None)
            if callable(db_fn):
                db_rows = db_fn(limit=limit) or []
                seen = {r["notification_id"]: r for r in mem_rows}
                for dr in db_rows:
                    nid = dr.get("notification_id")
                    if nid and nid not in seen:
                        mem_rows.append(dr)
                        seen[nid] = dr
                mem_rows.sort(key=lambda r: str(r.get("created_at") or r.get("timestamp") or ""), reverse=True)
        except Exception:
            pass
        return mem_rows[:limit]

    def _send_email_message(self, recipients: List[str], subject: str, plain_body: str, html_body: str) -> None:
        from_email = (
            str(self._cfg("SMTP_FROM_EMAIL") or self._cfg("SMTP_SENDER") or "").strip()
            or str(self._cfg("SMTP_USERNAME", "") or "").strip()
            or "gateway-alerts@localhost"
        )
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = from_email
        msg["To"] = ", ".join(recipients)
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        client = None
        try:
            client = self._open_smtp_client()
            client.send_message(msg)
        finally:
            self._close_client_safely(client)

    def _execute_send(
        self,
        nid: str,
        evt: str,
        request_id: Optional[str],
        recipients: List[str],
        subject: str,
        plain_body: str,
        html_body: str,
    ) -> Dict[str, Any]:
        recipient_str = ", ".join(recipients)
        try:
            self._send_email_message(recipients, subject, plain_body, html_body)
            self._record_attempt(
                nid, evt, request_id, recipient_str, subject, "SENT",
                error_message=None, attempt_count=1, failure_category="NONE",
                sent_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
            return {"sent": True, "status": "SENT", "recipients": recipients, "notification_id": nid}
        except Exception as exc:
            fcat = self._classify_smtp_error(exc)
            err = self._mask_secret_in_text(f"SMTP delivery failed ({fcat}): {type(exc).__name__}: {exc}")
            logger.warning(err)
            self._record_attempt(
                nid, evt, request_id, recipient_str, subject, "FAILED",
                error_message=err, attempt_count=1, failure_category=fcat,
            )
            return {
                "sent": False,
                "status": "FAILED",
                "failure_category": fcat,
                "error": err,
                "notification_id": nid,
            }

    def notify_security_event(
        self,
        event_type: str,
        request_id: str,
        risk_score: float,
        policy_decision: str,
        prompt_preview: str,
        triggered_rules: Optional[List[str]] = None,
        category: Optional[str] = None,
        reason: Optional[str] = None,
        async_dispatch: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Dispatch security alert when enabled and configured, preventing duplicates.
        Never raises or alters gateway policy decisions on SMTP failure.
        """
        nid = f"notif_{uuid.uuid4().hex[:14]}"
        evt = str(event_type or "").upper()

        if not bool(self._cfg("NOTIFICATIONS_ENABLED", False)):
            return {"sent": False, "status": "DISABLED", "notification_id": nid}

        crit_min = float(self._cfg("NOTIFY_CRITICAL_RISK_MIN", 71) or 71)
        if evt in ("BLOCKED_REQUEST", "CRITICAL_ATTACK"):
            if not bool(self._cfg("NOTIFY_ON_BLOCK", True)) and float(risk_score or 0.0) < crit_min:
                return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}
        if evt == "FLAGGED_REQUEST" and not bool(self._cfg("NOTIFY_ON_FLAG", True)):
            return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}
        if evt in ("APPROVAL_APPROVED", "APPROVAL_REJECTED") and not bool(self._cfg("NOTIFY_ON_APPROVAL", True)):
            return {"sent": False, "status": "EVENT_DISABLED", "notification_id": nid}

        if self._is_duplicate(evt, request_id):
            self._record_attempt(
                nid, evt, request_id, "dedup", evt, "SKIPPED_DUPLICATE",
                error_message="Duplicate notification suppressed.", attempt_count=0,
                failure_category="DEDUP_SUPPRESSED",
            )
            return {"sent": False, "status": "SKIPPED_DUPLICATE", "notification_id": nid}

        recipients, invalid = self.parse_recipients()
        if invalid:
            err = f"Invalid recipient email address(es): {', '.join(invalid)}"
            self._record_attempt(
                nid, evt, request_id, ", ".join(invalid), evt, "VALIDATION_ERROR",
                error_message=err, attempt_count=0, failure_category="INVALID_RECIPIENT",
            )
            return {"sent": False, "status": "VALIDATION_ERROR", "failure_category": "INVALID_RECIPIENT", "error": err, "notification_id": nid}

        if not recipients:
            err = "No alert recipients (ALERT_RECIPIENTS / ADMIN_EMAIL) configured."
            self._record_attempt(
                nid, evt, request_id, "none", evt, "VALIDATION_ERROR",
                error_message=err, attempt_count=0, failure_category="CONFIG_MISSING",
            )
            return {"sent": False, "status": "VALIDATION_ERROR", "failure_category": "CONFIG_MISSING", "error": err, "notification_id": nid}

        privacy_full = bool(self._cfg("PRIVACY_LOG_FULL_PROMPT", True))
        safe_preview = prompt_preview if privacy_full else "[REDACTED_BY_PRIVACY_POLICY]"
        subject, plain_body, html_body = self.build_alert_template(
            event_type=evt,
            request_id=request_id,
            risk_score=risk_score,
            policy_decision=policy_decision,
            prompt_preview=safe_preview,
            triggered_rules=triggered_rules,
            category=category,
            reason=reason,
        )

        validation = self.validate_configuration()
        if not validation["valid"]:
            err = "; ".join(validation["errors"])
            self._record_attempt(
                nid, evt, request_id, ", ".join(recipients), subject, "FAILED",
                error_message=err, attempt_count=0, failure_category="CONFIG_MISSING",
            )
            return {"sent": False, "status": "FAILED", "failure_category": "CONFIG_MISSING", "error": err, "notification_id": nid}

        use_async = (
            bool(async_dispatch)
            if async_dispatch is not None
            else (not bool(self._cfg("TESTING", False)) and bool(self._cfg("SMTP_ASYNC_DISPATCH", True)))
        )
        if use_async:
            self._record_attempt(
                nid, evt, request_id, ", ".join(recipients), subject, "QUEUED",
                error_message=None, attempt_count=0, failure_category="NONE",
            )
            worker = threading.Thread(
                target=self._execute_send,
                args=(nid, evt, request_id, recipients, subject, plain_body, html_body),
                daemon=True,
            )
            worker.start()
            return {"sent": False, "queued": True, "status": "QUEUED", "recipients": recipients, "notification_id": nid}

        return self._execute_send(nid, evt, request_id, recipients, subject, plain_body, html_body)

    def record_and_check_repeated_activity(
        self,
        actor_key: str,
        request_id: str,
        risk_score: float,
        policy_decision: str,
        triggered_rules: Optional[List[str]] = None,
        async_dispatch: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Track repeated FLAG/BLOCK/high-risk events for an authenticated user or isolated session
        and dispatch at most one REPEATED_SUSPICIOUS_ACTIVITY alert per cooldown window.
        Uses hashed server-side actor identity — never untrusted prompt text.
        """
        actor_hash = hashlib.sha256(str(actor_key or "anonymous").encode("utf-8")).hexdigest()[:12]
        now = time.time()
        threshold = max(2, int(self._cfg("REPEATED_SUSPICIOUS_THRESHOLD", 3) or 3))
        window_sec = max(10.0, float(self._cfg("REPEATED_SUSPICIOUS_WINDOW_SECONDS", 300) or 300))
        cooldown_sec = max(10.0, float(self._cfg("ALERT_COOLDOWN_SECONDS", 300) or 300))

        with self._lock:
            history = [t for t in self._actor_events.get(actor_hash, []) if (now - t) <= window_sec]
            history.append(now)
            self._actor_events[actor_hash] = history
            count_in_window = len(history)

            if count_in_window < threshold:
                return {"triggered": False, "count": count_in_window, "threshold": threshold}

            last_alert_at = self._actor_cooldowns.get(actor_hash, 0.0)
            if (now - last_alert_at) < cooldown_sec:
                return {
                    "triggered": False,
                    "cooldown_active": True,
                    "count": count_in_window,
                    "status": "SKIPPED_COOLDOWN",
                }
            self._actor_cooldowns[actor_hash] = now

        return self.notify_security_event(
            event_type="REPEATED_SUSPICIOUS_ACTIVITY",
            request_id=request_id,
            risk_score=risk_score,
            policy_decision=policy_decision,
            prompt_preview="",
            triggered_rules=triggered_rules,
            category="REPEATED_SUSPICIOUS_ACTIVITY",
            reason=(
                f"Detected {count_in_window} suspicious/blocked events within "
                f"{int(window_sec)}s from session fingerprint sess_{actor_hash}."
            ),
            async_dispatch=async_dispatch,
        )

    def send_test_email(self, recipient: Optional[str] = None) -> Dict[str, Any]:
        nid = f"notif_{uuid.uuid4().hex[:14]}"
        if recipient:
            if not self.validate_email_address(recipient):
                err = f"Invalid email address: {recipient}"
                self._record_attempt(
                    nid, "TEST_ALERT", "test_connection_001", str(recipient),
                    "TEST_ALERT", "VALIDATION_ERROR", error_message=err,
                    attempt_count=0, failure_category="INVALID_RECIPIENT",
                )
                return {"sent": False, "status": "VALIDATION_ERROR", "failure_category": "INVALID_RECIPIENT", "error": err}
            recipients = [recipient.strip()]
        else:
            recipients, invalid = self.parse_recipients()
            if invalid:
                err = f"Invalid recipient address(es): {', '.join(invalid)}"
                return {"sent": False, "status": "VALIDATION_ERROR", "failure_category": "INVALID_RECIPIENT", "error": err}
            if not recipients:
                return {"sent": False, "status": "VALIDATION_ERROR", "failure_category": "CONFIG_MISSING", "error": "No valid recipient specified or configured."}

        validation = self.validate_configuration()
        if not validation["valid"]:
            err = "; ".join(validation["errors"])
            self._record_attempt(
                nid, "TEST_ALERT", "test_connection_001", ", ".join(recipients),
                "TEST_ALERT", "FAILED", error_message=err,
                attempt_count=0, failure_category="CONFIG_MISSING",
            )
            return {"sent": False, "status": "FAILED", "failure_category": "CONFIG_MISSING", "error": err}

        subject, plain_body, html_body = self.build_alert_template(
            event_type="TEST_ALERT",
            request_id="test_connection_001",
            risk_score=0.0,
            policy_decision="INFO",
            prompt_preview="Administrative SMTP alert verification test.",
            triggered_rules=[],
            category="SYSTEM_VERIFICATION",
            reason="Administrator triggered live SMTP delivery test from Gateway Settings.",
        )
        res = self._execute_send(nid, "TEST_ALERT", "test_connection_001", recipients, subject, plain_body, html_body)
        if res.get("sent"):
            res["message"] = f"Test notification email delivered to {', '.join(recipients)}."
        return res
