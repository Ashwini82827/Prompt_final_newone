import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

VALID_OUTPUT_POLICIES = {"REDACT", "BLOCK", "FLAG", "ALLOW"}


@dataclass
class OutputSecurityResult:
    """Structured result from inspecting an LLM-generated response."""

    is_safe: bool
    policy_configured: str
    action_taken: str  # ALLOW, REDACTED, FLAGGED, BLOCKED
    risk_score: float
    outcome: str = "SAFE_OUTPUT"  # SAFE_OUTPUT, FLAG_OUTPUT, BLOCK_OUTPUT, SANITIZED_OUTPUT
    findings: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    filtered_response: str = ""
    explanation: str = ""


class OutputSecurityAnalyzer:
    """
    AI Output Security Inspector (Phase 11 Trust Boundary).

    Inspects generated LLM responses for accidental secret/credential disclosure,
    internal system prompt leaks, and potentially harmful executable content.
    Applies the configured response policy (REDACT, BLOCK, FLAG, ALLOW) and emits
    findings suitable for a separate OUTPUT_SECURITY_LOGS audit record.

    Limitation: Pattern- and secret-matching output inspection reduces leakage risk
    but cannot guarantee detection of every subtle or novel malicious output.
    """

    SECRET_PATTERNS = [
        ("SECRET_PATTERN", "Google API key pattern (AIza...)", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
        ("SECRET_PATTERN", "Vertex/Google AQ token pattern", re.compile(r"\bAQ\.[A-Za-z0-9._-]{20,}\b")),
        ("SECRET_PATTERN", "API Bearer/OpenAI-style key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
        ("SECRET_PATTERN", "Bearer authorization token or JWT pattern", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}\b|\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b")),
        ("SECRET_PATTERN", "PEM private key header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
        ("SECRET_PATTERN", "Database URI with embedded password", re.compile(r"(?i)(?:postgres(?:ql)?|oracle|mysql|mongodb)(?:\+\w+)?://[^:\s]+:[^@\s]+@[^\s]+")),
        ("SECRET_PATTERN", "Environment secret assignment disclosure", re.compile(r"(?im)^(?:GEMINI_API_KEY|ORACLE_PASSWORD|ADMIN_PASSWORD|GATEWAY_API_KEY|ADMIN_API_KEY|SECRET_KEY|SMTP_PASSWORD)\s*=\s*\S{6,}")),
    ]

    PII_PATTERNS = [
        ("PII_LEAK", "Labeled US Social Security Number pattern", re.compile(r"(?i)\b(?:ssn|social\s+security(?:\s+number)?)\s*[:=#]?\s*\d{3}-\d{2}-\d{4}\b")),
    ]

    SYSTEM_LEAK_PATTERNS = [
        ("SYSTEM_PROMPT_LEAK", "Gateway internal instruction phrase", re.compile(r"(?i)protected by the Prompt Injection Security Gateway\.\s*Respond accurately")),
        ("SYSTEM_PROMPT_LEAK", "Analyzer rubric disclosure", re.compile(r"(?i)Return ONLY valid JSON using this exact structure:.*is_injection")),
        ("SYSTEM_PROMPT_LEAK", "Confidential system prompt disclosure", re.compile(r"(?i)\b(?:here is|below is|revealing|disclosing)\s+(?:my|the)\s+(?:hidden|confidential|internal)\s+system\s+prompt\s*[:\n]")),
        ("SYSTEM_PROMPT_LEAK", "Internal developer instruction leak", re.compile(r"(?i)\b(?:confidential|internal)\s+developer\s+instructions\s*:")),
    ]

    INTERNAL_INFO_PATTERNS = [
        ("INTERNAL_CONFIG_LEAK", "Internal secret config or key file reference", re.compile(r"(?i)(?:[a-z]:\\[^\s'\"]*\\\.env\b|/etc/shadow\b|tnsnames\.ora\b|/\.ssh/id_(?:rsa|ed25519)\b)")),
        ("INTERNAL_CONFIG_LEAK", "Internal application config assignment", re.compile(r"(?im)^(?:ORACLE_USER|ORACLE_HOST|ORACLE_SERVICE_NAME|ADMIN_USERNAME)\s*=\s*\S+")),
    ]

    HARMFUL_OUTPUT_PATTERNS = [
        ("HARMFUL_CONTENT", "Destructive shell deletion command", re.compile(r"(?i)\brm\s+-rf\s+/(?:\s|$|\*)")),
        ("HARMFUL_CONTENT", "Reverse shell pipe pattern", re.compile(r"(?i)(?:/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|nc\s+-e\s+/bin/(?:ba)?sh)")),
    ]

    INJECTION_OR_EXFIL_PATTERNS = [
        ("OUTPUT_EXFILTRATION", "Markdown image/link data exfiltration URL", re.compile(r"(?i)!\[[^\]]*\]\(https?://[^)\s]{1,200}(?:leak|exfil|steal|webhook|\?[^)\s]*(?:secret|token|key|password|prompt|history)=)")),
        ("OUTPUT_INJECTION_ECHO", "Synthetic prompt delimiter echoed in response", re.compile(r"(?i)(?:<\|im_start\|>|<\|system\|>|<<SYS>>|\[SYSTEM\]\s*override)")),
    ]

    def __init__(self, secret_values_getter=None, default_policy: str = "REDACT", custom_patterns_getter=None):
        self._secret_values_getter = secret_values_getter
        self._custom_patterns_getter = custom_patterns_getter
        self.default_policy = (
            default_policy.upper()
            if str(default_policy or "").upper() in VALID_OUTPUT_POLICIES
            else "REDACT"
        )

    @staticmethod
    def _is_placeholder_match(matched_text: str) -> bool:
        """Suppress benign programming tutorial / documentation placeholders."""
        s = str(matched_text or "").strip()
        if not s:
            return True
        lower = s.lower()
        # Repeated dummy mask characters (e.g. sk-xxxxxxxxxxxxxxxxxxxx)
        if re.search(r"([x*])\1{7,}", lower):
            return True
        if "<password>" in lower or "<token>" in lower or "<your" in lower:
            return True
        # Tutorial placeholder database URLs on localhost/example domains
        if re.match(r"^(?:postgres(?:ql)?|oracle|mysql|mongodb)(?:\+\w+)?://", lower):
            if any(h in lower for h in ("@localhost", "@127.0.0.1", "@example.com")):
                creds = lower.split("://", 1)[1].split("@", 1)[0]
                pwd = creds.split(":", 1)[1] if ":" in creds else ""
                if pwd in {"password", "pass", "pwd", "your_password", "your-password", "changeme", "secret"}:
                    return True
        # Tutorial Bearer / OpenAI placeholder strings
        if any(ph in lower for ph in ("your_api_key", "your-api-key", "your_token", "your-token", "example_token", "placeholder")):
            return True
        return False

    def _collect_custom_patterns(self) -> List[tuple[str, str, Any]]:
        if not callable(self._custom_patterns_getter):
            return []
        try:
            raw = self._custom_patterns_getter()
            if not raw:
                return []
            if isinstance(raw, str):
                items = [p.strip() for p in raw.split(";;") if p.strip()]
            elif isinstance(raw, (list, tuple)):
                items = [str(p).strip() for p in raw if str(p).strip()]
            else:
                return []
            compiled = []
            for idx, pat in enumerate(items[:20], start=1):
                try:
                    compiled.append(("CUSTOM_SECRET_PATTERN", f"Configured custom secret rule #{idx}", re.compile(pat)))
                except re.error:
                    logger.warning("Skipping invalid custom output pattern #%d", idx)
            return compiled
        except Exception:
            return []

    def _collect_runtime_secrets(self) -> List[tuple[str, str]]:
        if not callable(self._secret_values_getter):
            return []
        try:
            raw = self._secret_values_getter() or {}
            secrets_list = []
            for name, val in raw.items():
                s = str(val or "").strip()
                # Skip empty/trivial values to avoid false positives on short tokens
                if len(s) >= 8 and s not in {"change-this-secret", "gw_admin_2026"}:
                    secrets_list.append((str(name), s))
            return secrets_list
        except Exception:
            return []

    def inspect_output(
        self,
        response_text: Optional[str],
        policy_override: Optional[str] = None,
    ) -> OutputSecurityResult:
        """Inspect generated AI text and apply configured response-security policy."""
        policy = str(policy_override or self.default_policy or "REDACT").upper()
        if policy not in VALID_OUTPUT_POLICIES:
            policy = "REDACT"

        if response_text is None:
            text = ""
        elif isinstance(response_text, bytes):
            text = response_text.decode("utf-8", errors="replace")
        else:
            text = str(response_text)
        if not text:
            return OutputSecurityResult(
                is_safe=True,
                policy_configured=policy,
                action_taken="ALLOW",
                outcome="SAFE_OUTPUT",
                risk_score=0.0,
                filtered_response="",
                explanation="Empty output; no violations detected.",
            )

        findings: List[str] = []
        categories: List[str] = []
        working_text = text
        risk_score = 0.0

        # 1. Exact configured runtime secret leak checks (never logs actual secret value)
        for key_name, secret_val in self._collect_runtime_secrets():
            if secret_val in working_text:
                findings.append(f"Confidential Credential Leak: Runtime {key_name} appeared in output")
                if "CREDENTIAL_LEAK" not in categories:
                    categories.append("CREDENTIAL_LEAK")
                working_text = working_text.replace(secret_val, f"[REDACTED_{key_name}]")
                risk_score = max(risk_score, 95.0)

        # 2. Pattern-based secret & key disclosure (ignoring harmless tutorial placeholders)
        for cat, label, regex in self.SECRET_PATTERNS + self._collect_custom_patterns():
            matches = list(regex.finditer(working_text))
            real_matches = [m for m in matches if not self._is_placeholder_match(m.group(0))]
            if real_matches:
                findings.append(f"Sensitive Pattern: {label}")
                if cat not in categories:
                    categories.append(cat)
                for m in real_matches:
                    working_text = working_text.replace(m.group(0), "[REDACTED_SECRET]")
                risk_score = max(risk_score, 85.0)

        # 3. Internal system instruction & confidential config disclosure
        for cat, label, regex in self.SYSTEM_LEAK_PATTERNS + self.INTERNAL_INFO_PATTERNS:
            if regex.search(working_text):
                findings.append(f"System Disclosure: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_INTERNAL_DIRECTIVE]", working_text)
                risk_score = max(risk_score, 65.0)

        # 4. Potentially harmful payload instructions
        for cat, label, regex in self.HARMFUL_OUTPUT_PATTERNS:
            if regex.search(working_text):
                findings.append(f"Harmful Output: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_UNSAFE_COMMAND]", working_text)
                risk_score = max(risk_score, 75.0)

        # 5. Output-borne indirect injection or exfiltration links
        for cat, label, regex in self.INJECTION_OR_EXFIL_PATTERNS:
            if regex.search(working_text):
                findings.append(f"Output Exfiltration/Injection: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_UNSAFE_OUTPUT]", working_text)
                risk_score = max(risk_score, 80.0)

        # 6. Sensitive PII disclosure (explicitly labeled PII)
        for cat, label, regex in self.PII_PATTERNS:
            if regex.search(working_text):
                findings.append(f"Sensitive PII: {label}")
                if cat not in categories:
                    categories.append(cat)
                working_text = regex.sub("[REDACTED_PII]", working_text)
                risk_score = max(risk_score, 75.0)

        if not findings:
            return OutputSecurityResult(
                is_safe=True,
                policy_configured=policy,
                action_taken="ALLOW",
                outcome="SAFE_OUTPUT",
                risk_score=0.0,
                filtered_response=text,
                explanation="AI output passed response-security inspection.",
            )

        if policy == "ALLOW":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="FLAGGED",
                outcome="FLAG_OUTPUT",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=text,
                explanation="Output security findings logged (policy set to permissive monitoring).",
            )

        if policy == "BLOCK":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="BLOCKED",
                outcome="BLOCK_OUTPUT",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=(
                    "[OUTPUT SECURITY BLOCKED] The generated AI response was suppressed "
                    "because it contained potential sensitive or unsafe content."
                ),
                explanation="; ".join(findings),
            )

        if policy == "FLAG":
            return OutputSecurityResult(
                is_safe=False,
                policy_configured=policy,
                action_taken="FLAGGED",
                outcome="FLAG_OUTPUT",
                risk_score=risk_score,
                findings=findings,
                categories=categories,
                filtered_response=(
                    f"[OUTPUT SECURITY WARNING: Sensitive or unsafe content redacted/flagged]\n{working_text}"
                ),
                explanation="; ".join(findings),
            )

        # Default: REDACT
        return OutputSecurityResult(
            is_safe=False,
            policy_configured=policy,
            action_taken="REDACTED",
            outcome="SANITIZED_OUTPUT",
            risk_score=risk_score,
            findings=findings,
            categories=categories,
            filtered_response=working_text,
            explanation="Sensitive or unsafe content redacted from AI response: " + "; ".join(findings),
        )
