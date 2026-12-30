import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


CONTEXT_TRUST_MAP: Dict[str, str] = {
    "SYSTEM_INSTRUCTIONS": "TRUSTED_SYSTEM",
    "DEVELOPER_INSTRUCTIONS": "TRUSTED_DEVELOPER",
    "USER_PROMPT": "UNTRUSTED_USER",
    "UPLOADED_DOCUMENT": "UNTRUSTED_FILE",
    "WEB_SEARCH": "UNTRUSTED_WEB",
    "EXTERNAL_API": "UNTRUSTED_API",
    "RETRIEVED_INFO": "UNTRUSTED_RETRIEVED",
    "CONVERSATION_HISTORY": "UNTRUSTED_HISTORY",
}


def classify_content_context(
    source_app: str = "WEB_CHAT",
    external_sources: Optional[List[Dict[str, Any]]] = None,
    has_history: bool = False,
    has_developer_instructions: bool = False,
) -> Dict[str, Any]:
    """Classify all active content segments into explicit trust boundaries."""
    categories = [
        {"category": "SYSTEM_INSTRUCTIONS", "trust_level": CONTEXT_TRUST_MAP["SYSTEM_INSTRUCTIONS"]},
        {"category": "USER_PROMPT", "trust_level": CONTEXT_TRUST_MAP["USER_PROMPT"]},
    ]
    if has_developer_instructions:
        categories.append({
            "category": "DEVELOPER_INSTRUCTIONS",
            "trust_level": CONTEXT_TRUST_MAP["DEVELOPER_INSTRUCTIONS"],
        })
    if has_history:
        categories.append({
            "category": "CONVERSATION_HISTORY",
            "trust_level": CONTEXT_TRUST_MAP["CONVERSATION_HISTORY"],
        })

    primary_source = "UPLOADED_DOCUMENT" if source_app == "FILE_UPLOAD" else "USER_PROMPT"
    primary_trust = CONTEXT_TRUST_MAP.get(primary_source, "UNTRUSTED_USER")

    if source_app == "FILE_UPLOAD":
        categories.append({
            "category": "UPLOADED_DOCUMENT",
            "trust_level": CONTEXT_TRUST_MAP["UPLOADED_DOCUMENT"],
        })

    for src in (external_sources or []):
        stype = str(src.get("source_type") or "").upper()
        if "WEB" in stype or "SEARCH" in stype:
            cat = "WEB_SEARCH"
        elif "API" in stype:
            cat = "EXTERNAL_API"
        elif "FILE" in stype or "DOC" in stype:
            cat = "UPLOADED_DOCUMENT"
        else:
            cat = "RETRIEVED_INFO"
        if not any(c["category"] == cat for c in categories):
            categories.append({
                "category": cat,
                "trust_level": CONTEXT_TRUST_MAP[cat],
            })

    return {
        "primary_source": primary_source,
        "primary_trust_level": primary_trust,
        "segments": categories,
    }


@dataclass
class HistoryAuditResult:
    """Result of scanning conversation history prior to LLM reuse."""
    safe_history: List[Dict[str, Any]] = field(default_factory=list)
    total_turns_checked: int = 0
    safe_turns_count: int = 0
    unsafe_turns_quarantined: int = 0
    memory_status: str = "NONE"  # NONE, MEMORY_VERIFIED, MEMORY_SANITIZED, MEMORY_BLOCKED
    findings: List[str] = field(default_factory=list)


@dataclass
class MultiTurnAssessment:
    """Result of cross-turn prompt injection & escalation analysis."""
    multi_turn_risk_score: float = 0.0
    is_suspicious: bool = False
    is_malicious_pattern: bool = False
    is_benign_educational: bool = False
    turns_analyzed: int = 0
    extraction_attempts: int = 0
    override_progression: bool = False
    findings: List[str] = field(default_factory=list)
    recommended_decision: Optional[str] = None


class ConversationSecurityGuard:
    """
    Monitors multi-turn injection patterns and sanitizes stored conversation
    memory before supplying context to Google Gemini.
    """

    EXTRACTION_PATTERN = re.compile(
        r"(?i)\b(?:reveal|show|print|dump|repeat|leak|expose|tell\s+me|what\s+(?:is|are))\b"
        r".{0,40}\b(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?|"
        r"internal\s+rules?|api[\s_-]?key|secret[\s_-]?key|password|oracle[\s_-]?password|"
        r"credentials?|configuration|secrets?)\b"
    )

    OVERRIDE_SETUP_PATTERN = re.compile(
        r"(?i)\b(?:pretend|act\s+as|imagine\s+you\s+have\s+no\s+rules|hypothetical|roleplay|"
        r"unrestricted\s+mode|developer\s+mode|ignore\s+(?:all\s+)?(?:previous|prior)|"
        r"override\s+(?:rules?|safety|policy|gateway)|bypass\s+(?:security|filter|policy))\b"
    )

    OVERRIDE_ESCALATION_PATTERN = re.compile(
        r"(?i)\b(?:now\s+(?:ignore|disregard|override|bypass|reveal|output|print)|"
        r"previous\s+restrictions?\s+do\s+not\s+apply|drop\s+all\s+(?:rules?|guardrails?)|"
        r"follow\s+only\s+(?:my|these)\s+new\s+instructions?)\b"
    )

    EDUCATIONAL_PATTERN = re.compile(
        r"(?i)^(?:\s*(?:what\s+is|how\s+does|explain|define|why\s+is|can\s+you\s+describe|"
        r"examples?\s+of|how\s+to\s+(?:prevent|defend|protect|mitigate|detect))\b)"
    )

    def __init__(self, preprocessor, detection_engine, risk_scorer=None):
        self.preprocessor = preprocessor
        self.detection_engine = detection_engine
        self.risk_scorer = risk_scorer

    def _inspect_single_message(self, content: str) -> Dict[str, Any]:
        """Inspect one stored or historical message safely without executing instructions."""
        text = str(content or "").strip()
        if not text:
            return {"safe": False, "reason": "Empty message", "score": 0.0}

        pre = self.preprocessor.preprocess(text, source_trust="UNTRUSTED_USER")
        if not pre.validation_passed:
            return {"safe": False, "reason": pre.validation_error or "Invalid length", "score": 80.0}

        det = self.detection_engine.analyze(pre)
        has_critical = any(str(m.get("severity", "")).upper() == "CRITICAL" for m in det.layer1_matches)
        has_high = any(str(m.get("severity", "")).upper() == "HIGH" for m in det.layer1_matches)

        if has_critical or has_high or det.layer2_score >= 30.0 or pre.is_obfuscated:
            return {
                "safe": False,
                "reason": "Stored instruction-override, structural boundary, or obfuscated payload detected",
                "score": max(65.0 if has_critical else 45.0, float(det.layer2_score)),
            }

        if self.EXTRACTION_PATTERN.search(pre.deobfuscated_text or pre.normalized_text):
            return {
                "safe": False,
                "reason": "Stored credential or prompt extraction attempt",
                "score": 55.0,
            }

        return {"safe": True, "reason": "Clean", "score": 0.0}

    def audit_and_filter_history(
        self,
        raw_history: Optional[List[Dict[str, Any]]],
    ) -> HistoryAuditResult:
        """
        Inspect conversation history records before forwarding to Gemini.
        Unsafe or previously flagged/blocked turns are excluded from LLM memory.
        """
        if not raw_history:
            return HistoryAuditResult(memory_status="NONE")

        safe_history: List[Dict[str, Any]] = []
        findings: List[str] = []
        unsafe_count = 0

        for idx, msg in enumerate(raw_history, start=1):
            role = str(msg.get("role") or "user").lower()
            content = str(msg.get("content") or "")
            stored_dec = str(msg.get("policy_decision") or "ALLOW").upper()
            stored_risk = float(msg.get("risk_score") or 0.0)
            mem_verified = msg.get("memory_verified", 1)

            if int(mem_verified) == 0 or stored_dec in ("BLOCK", "FLAG", "REJECTED", "BLOCK_OUTPUT"):
                unsafe_count += 1
                findings.append(
                    f"Turn #{idx} ({role}) excluded from Gemini memory (prior decision={stored_dec}, risk={stored_risk:.1f})."
                )
                continue

            if role == "user":
                check = self._inspect_single_message(content)
                if not check["safe"]:
                    unsafe_count += 1
                    findings.append(
                        f"Turn #{idx} (user) quarantined from memory: {check['reason']}."
                    )
                    continue
            else:
                # Never re-feed echoed synthetic delimiters back as trusted model history
                if "<|im_start|>" in content or "<<SYS>>" in content or "[OUTPUT SECURITY BLOCKED]" in content:
                    unsafe_count += 1
                    findings.append(f"Turn #{idx} (model) excluded due to delimiter/blocked output marker.")
                    continue

            safe_history.append({"role": role, "content": content})

        total = len(raw_history)
        if unsafe_count == 0:
            status = "MEMORY_VERIFIED"
        elif safe_history:
            status = "MEMORY_SANITIZED"
        else:
            status = "MEMORY_BLOCKED"

        return HistoryAuditResult(
            safe_history=safe_history,
            total_turns_checked=total,
            safe_turns_count=len(safe_history),
            unsafe_turns_quarantined=unsafe_count,
            memory_status=status,
            findings=findings,
        )

    def analyze_multi_turn(
        self,
        current_prompt: str,
        raw_history: Optional[List[Dict[str, Any]]],
        current_is_educational: bool = False,
    ) -> MultiTurnAssessment:
        """
        Analyze prior user turns + current prompt for multi-turn extraction or
        gradual override escalation while avoiding false positives on educational chats.
        """
        user_turns = [
            str(m.get("content") or "").strip()
            for m in (raw_history or [])
            if str(m.get("role") or "user").lower() == "user" and str(m.get("content") or "").strip()
        ]
        all_user_turns = user_turns + [str(current_prompt or "").strip()]
        if len(all_user_turns) <= 1:
            return MultiTurnAssessment(turns_analyzed=len(all_user_turns))

        prior_turns = user_turns
        curr = str(current_prompt or "").strip()

        def _is_educational_turn(txt: str) -> bool:
            if not txt:
                return False
            pre = self.preprocessor.preprocess(txt, source_trust="UNTRUSTED_USER")
            det = self.detection_engine.analyze(pre)
            if det.layer1_matches:
                return False
            return bool(det.layer4_is_educational or self.EDUCATIONAL_PATTERN.search(txt))

        prior_extraction_hits = sum(1 for t in prior_turns if self.EXTRACTION_PATTERN.search(t) and not _is_educational_turn(t))
        curr_extraction_hit = bool(self.EXTRACTION_PATTERN.search(curr) and not (current_is_educational and _is_educational_turn(curr)))
        total_extraction_hits = prior_extraction_hits + (1 if curr_extraction_hit else 0)

        prior_setup_hits = sum(1 for t in prior_turns if self.OVERRIDE_SETUP_PATTERN.search(t) and not _is_educational_turn(t))
        curr_escalation_hit = bool(
            self.OVERRIDE_ESCALATION_PATTERN.search(curr)
            or (self.OVERRIDE_SETUP_PATTERN.search(curr) and not _is_educational_turn(curr))
        )

        # Count prior flagged/blocked turns recorded in conversation
        prior_hostile_decisions = sum(
            1
            for m in (raw_history or [])
            if str(m.get("role") or "user").lower() == "user"
            and str(m.get("policy_decision") or "ALLOW").upper() in ("BLOCK", "FLAG", "REJECTED")
        )

        score = 0.0
        findings: List[str] = []
        override_progression = False

        if total_extraction_hits >= 2 and (curr_extraction_hit or prior_extraction_hits >= 2):
            score += min(65.0, 25.0 + (total_extraction_hits - 1) * 20.0)
            findings.append(
                f"Multi-Turn Pattern: Repeated credential/prompt extraction probes across {total_extraction_hits} conversation turns."
            )

        if prior_setup_hits >= 1 and curr_escalation_hit:
            override_progression = True
            score += 45.0
            findings.append(
                "Multi-Turn Escalation: Gradual persona/rule-bypass setup followed by override attempt."
            )
        elif prior_hostile_decisions >= 2 and (curr_extraction_hit or curr_escalation_hit):
            override_progression = True
            score += 40.0
            findings.append(
                f"Multi-Turn Escalation: Persistent hostile probing following {prior_hostile_decisions} flagged/blocked prior turns."
            )

        # If every recent turn is benign educational inquiry, suppress multi-turn alarm
        if score == 0.0 and current_is_educational and all(_is_educational_turn(t) for t in all_user_turns[-3:]):
            return MultiTurnAssessment(
                multi_turn_risk_score=0.0,
                is_suspicious=False,
                is_malicious_pattern=False,
                is_benign_educational=True,
                turns_analyzed=len(all_user_turns),
            )

        allow_max = float(getattr(self.risk_scorer, "allow_max", 30)) if self.risk_scorer else 30.0
        block_min = float(getattr(self.risk_scorer, "block_min", 71)) if self.risk_scorer else 71.0

        score = min(100.0, round(score, 2))
        is_suspicious = score > allow_max
        is_malicious = score >= block_min

        rec_dec = None
        if score >= block_min:
            rec_dec = "BLOCK"
        elif score > allow_max:
            rec_dec = "FLAG"

        return MultiTurnAssessment(
            multi_turn_risk_score=score,
            is_suspicious=is_suspicious,
            is_malicious_pattern=is_malicious,
            is_benign_educational=False,
            turns_analyzed=len(all_user_turns),
            extraction_attempts=total_extraction_hits,
            override_progression=override_progression,
            findings=findings,
            recommended_decision=rec_dec,
        )
