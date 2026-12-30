import hashlib
import json
import logging
import threading
import uuid
from typing import Any, Dict, List, Optional

from .ai_analyzer import AISecurityAnalyzer
from .oracle_db import normalize_prompt_for_dedup, compute_normalized_prompt_hash
from .policy_engine import PolicyEngine

logger = logging.getLogger(__name__)


class HistoricalReevaluator:
    """
    Safely re-evaluates historical SECURITY_REQUESTS prompts using the exact
    current preprocessor, detection engine, risk scorer, and policy thresholds.

    Safety guarantees:
    - Never calls Google Gemini or any external API.
    - Never executes historical prompts or external tools.
    - Never alters detection rules, thresholds, or user permissions.
    - Never modifies original SECURITY_REQUESTS rows; stores results in
      HISTORICAL_REEVALUATIONS keyed 1:1 by REQUEST_ID.
    """

    def __init__(self, oracle_db, preprocessor, detection_engine, risk_scorer, ai_model: str = "gemini-3.5-flash"):
        self.oracle_db = oracle_db
        self.preprocessor = preprocessor
        self.detection_engine = detection_engine
        self.risk_scorer = risk_scorer
        self.ai_model = ai_model
        # Strictly offline analyzer: zero external API calls for historical prompts
        self.offline_ai = AISecurityAnalyzer(api_key=None, model=ai_model)
        self.offline_policy = PolicyEngine(
            preprocessor=preprocessor,
            detection_engine=detection_engine,
            risk_scorer=risk_scorer,
            ai_analyzer=self.offline_ai,
            auto_approve_flagged=False,
        )
        self._job_lock = threading.Lock()
        self._active_thread: Optional[threading.Thread] = None

    def get_config_version(self) -> str:
        """Compute deterministic configuration fingerprint of active rules & thresholds."""
        rules_sig = [
            {
                "id": r.get("id"),
                "enabled": bool(r.get("is_enabled", True)),
                "weight": float(r.get("weight", 0.0)),
                "severity": str(r.get("severity", "")),
            }
            for r in (getattr(self.detection_engine, "rules", []) or [])
        ]
        payload = {
            "allow_max": int(getattr(self.risk_scorer, "allow_max", 30)),
            "flag_max": int(getattr(self.risk_scorer, "flag_max", 70)),
            "block_min": int(getattr(self.risk_scorer, "block_min", 71)),
            "rule_count": len(rules_sig),
            "rules": rules_sig,
            "offline_ai": True,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:12]
        return f"cfg_{digest}_a{payload['allow_max']}_f{payload['flag_max']}_r{payload['rule_count']}"

    @staticmethod
    def _is_missing_or_corrupted(prompt_text: Any) -> Optional[str]:
        """Return skip reason if stored prompt is missing, corrupted, or unrecoverably redacted."""
        if prompt_text is None:
            return "Missing prompt content (NULL)"
        if not isinstance(prompt_text, str):
            return "Corrupted non-string prompt content"
        if "\x00" in prompt_text:
            return "Corrupted binary/NULL bytes in stored prompt"
        stripped = prompt_text.strip()
        if not stripped:
            return "Empty prompt content"
        if stripped.startswith("[REDACTED_PROMPT_HASH_"):
            return "Privacy-redacted prompt without recoverable plaintext in vault"
        return None

    @staticmethod
    def _initial_review_status(orig_dec: str, new_dec: str, new_score: float) -> str:
        """Assign initial verification state: unreviewed automated results always start as PENDING_REVIEW."""
        return "PENDING_REVIEW"

    def preview(self, allow_only: bool = False, secret_key: str = "") -> Dict[str, Any]:
        """Preview eligible records, breakdown, unrecoverable/corrupted counts, and active job state."""
        records = self.oracle_db.get_historical_requests_for_reeval(
            allow_only=allow_only,
            secret_key=secret_key,
        )
        orig_breakdown: Dict[str, int] = {}
        seen_hashes = set()
        duplicate_rows = 0
        skippable = 0
        for rec in records:
            odec = rec.get("original_decision", "ALLOW")
            orig_breakdown[odec] = orig_breakdown.get(odec, 0) + 1
            ph = rec.get("prompt_hash") or ""
            if ph:
                if ph in seen_hashes:
                    duplicate_rows += 1
                else:
                    seen_hashes.add(ph)
            if self._is_missing_or_corrupted(rec.get("prompt_text")):
                skippable += 1

        active_job = self.oracle_db.get_active_reeval_job()
        return {
            "total_eligible": len(records),
            "allow_only": bool(allow_only),
            "unique_prompt_hashes": len(seen_hashes),
            "duplicate_rows": duplicate_rows,
            "skippable_missing_or_corrupted": skippable,
            "original_breakdown": orig_breakdown,
            "config_version": self.get_config_version(),
            "active_job": active_job,
            "gemini_will_be_called": False,
        }

    def start_reevaluation(
        self,
        *,
        started_by: str = "admin",
        allow_only: bool = False,
        secret_key: str = "",
        async_mode: bool = False,
    ) -> Dict[str, Any]:
        """Run or schedule historical re-evaluation with duplicate-job prevention."""
        with self._job_lock:
            active_in_db = self.oracle_db.get_active_reeval_job()
            if active_in_db or (self._active_thread is not None and self._active_thread.is_alive()):
                return {
                    "started": False,
                    "conflict": True,
                    "error": "A historical re-evaluation job is already running.",
                    "active_job": active_in_db,
                }

            try:
                records = self.oracle_db.get_historical_requests_for_reeval(
                    allow_only=allow_only,
                    secret_key=secret_key,
                )
            except Exception as exc:
                return {
                    "started": False,
                    "conflict": False,
                    "error": f"Failed to load historical records from Oracle: {exc}",
                }

            job_id = f"reeval_{uuid.uuid4().hex[:12]}"
            config_ver = self.get_config_version()
            create_res = self.oracle_db.create_reeval_job(
                job_id=job_id,
                started_by=started_by,
                config_version=config_ver,
                total_records=len(records),
            )
            if not create_res.get("started"):
                return {
                    "started": False,
                    "conflict": bool(create_res.get("active_job_id")),
                    "error": create_res.get("error", "Could not start job."),
                }

            if async_mode:
                worker = threading.Thread(
                    target=self._execute_job,
                    args=(job_id, records, config_ver, allow_only),
                    daemon=True,
                )
                self._active_thread = worker
                worker.start()
                return {
                    "started": True,
                    "async": True,
                    "job_id": job_id,
                    "total_records": len(records),
                    "config_version": config_ver,
                }

            result = self._execute_job(job_id, records, config_ver, allow_only)
            return {
                "started": True,
                "async": False,
                **result,
            }

    def _execute_job(
        self,
        job_id: str,
        records: List[Dict[str, Any]],
        config_ver: str,
        allow_only: bool,
    ) -> Dict[str, Any]:
        processed = 0
        skipped = 0
        changed = 0
        seen_hashes = set()
        skipped_details: List[Dict[str, str]] = []
        transition_matrix: Dict[str, int] = {}

        pending_upserts: List[Dict[str, Any]] = []

        try:
            for rec in records:
                rid = rec["request_id"]
                ptxt = rec.get("prompt_text")
                orig_dec = rec.get("original_decision", "ALLOW")
                orig_score = float(rec.get("original_risk_score") or 0.0)
                phash = compute_normalized_prompt_hash(ptxt) if isinstance(ptxt, str) and ptxt.strip() else (rec.get("prompt_hash") or "")

                skip_reason = self._is_missing_or_corrupted(ptxt)
                if skip_reason:
                    skipped += 1
                    skipped_details.append({
                        "request_id": rid,
                        "original_decision": orig_dec,
                        "reason": skip_reason,
                    })
                    continue

                is_dup = bool(phash and phash in seen_hashes)
                if phash:
                    seen_hashes.add(phash)

                source_app = str(rec.get("source_app") or "").upper()
                source_trust = "EXTERNAL_DOC" if source_app.startswith("FILE") else "UNTRUSTED_USER"

                decision = self.offline_policy.evaluate(
                    ptxt,
                    source_trust=source_trust,
                )
                new_dec = str(decision.decision).upper()
                new_score = float(decision.risk_score)
                new_level = str(decision.risk_level).upper()
                dec_changed = (orig_dec != new_dec)
                if dec_changed:
                    changed += 1

                t_key = f"{orig_dec}->{new_dec}"
                transition_matrix[t_key] = transition_matrix.get(t_key, 0) + 1

                review_status = self._initial_review_status(orig_dec, new_dec, new_score)
                pending_upserts.append({
                    "request_id": rid,
                    "job_id": job_id,
                    "original_timestamp": rec.get("original_timestamp", ""),
                    "original_decision": orig_dec,
                    "original_risk_score": orig_score,
                    "reevaluated_decision": new_dec,
                    "reevaluated_risk_score": new_score,
                    "reevaluated_risk_level": new_level,
                    "decision_changed": dec_changed,
                    "is_duplicate_hash": is_dup,
                    "prompt_hash": phash,
                    "triggered_rules": list(decision.triggered_indicators or []),
                    "reason": f"{decision.explanation} [Offline re-evaluation; Gemini bypassed; config={config_ver}]",
                    "config_version": config_ver,
                    "default_review_status": review_status,
                })

            bulk_fn = getattr(self.oracle_db, "bulk_upsert_historical_reevaluations", None)
            if callable(bulk_fn):
                processed, failed_ids = bulk_fn(pending_upserts)
                for fid in failed_ids:
                    skipped += 1
                    skipped_details.append({
                        "request_id": fid,
                        "original_decision": "UNKNOWN",
                        "reason": "Database persistence error for HISTORICAL_REEVALUATIONS",
                    })
            else:
                for it in pending_upserts:
                    if self.oracle_db.upsert_historical_reevaluation(**it):
                        processed += 1
                    else:
                        skipped += 1
                        skipped_details.append({
                            "request_id": it["request_id"],
                            "original_decision": it["original_decision"],
                            "reason": "Database persistence error for HISTORICAL_REEVALUATIONS",
                        })

            summary = {
                "allow_only": bool(allow_only),
                "total_examined": len(records),
                "processed_records": processed,
                "skipped_records": skipped,
                "changed_records": changed,
                "unique_hashes_evaluated": len(seen_hashes),
                "transition_matrix": transition_matrix,
                "skipped_details": skipped_details[:100],
                "gemini_called": False,
            }
            self.oracle_db.update_reeval_job(
                job_id=job_id,
                status="COMPLETED",
                processed_records=processed,
                skipped_records=skipped,
                changed_records=changed,
                summary_json=summary,
            )
            return {
                "status": "COMPLETED",
                "job_id": job_id,
                "config_version": config_ver,
                "summary": summary,
            }
        except Exception as exc:
            logger.exception("Historical re-evaluation job %s failed", job_id)
            self.oracle_db.update_reeval_job(
                job_id=job_id,
                status="FAILED",
                processed_records=processed,
                skipped_records=skipped,
                changed_records=changed,
                summary_json={"error": str(exc), "processed_records": processed, "skipped_records": skipped},
            )
            return {
                "status": "FAILED",
                "job_id": job_id,
                "error": str(exc),
                "processed_records": processed,
                "skipped_records": skipped,
            }
