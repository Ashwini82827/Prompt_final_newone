"""
Email Content Security Analyzer for Prompt Injection Security Gateway.

Analyses user-submitted received email content (sender, recipient, subject, body)
for spam, phishing, suspicious sender/impersonation, suspicious URLs, fraudulent
credential/financial requests, prompt injection, and hidden/encoded payloads.

IMPORTANT DESIGN CONSTRAINTS:
- Does NOT send emails (no SMTP sending, no auto-replies, no outgoing alerts).
- Does NOT open URLs or execute attachments (strictly passive text/regex analysis).
- Does NOT claim sender identity verification based on a form field alone
  (explicitly distinguishes content-based classification from SPF/DKIM/DMARC).
"""

import html
import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .detection_engine import DetectionEngine
from .policy_engine import PolicyEngine, PolicyDecision
from .preprocessor import PromptPreprocessor


EMAIL_ADDR_RE = re.compile(
    r"^(?:(?P<display>[^<>\"\r\n]{1,120}?)\s*<\s*(?P<bracket_addr>[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\s*>"
    r"|(?P<plain_addr>[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+))$"
)

URL_EXTRACT_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]]+"
)

HREF_RE = re.compile(
    r"(?is)<a\b[^>]*\bhref\s*=\s*['\"]\s*([^'\"<>]+?)\s*['\"][^>]*>(.*?)</a>"
)

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_HIDDEN_STYLE_RE = re.compile(
    r"(?is)<(?P<tag>[a-z0-9]+)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|pt|em|rem)?)"
    r"[^'\"]*['\"][^>]*>(?P<inner>.*?)</(?P=tag)>"
)
HTML_TAG_RE = re.compile(r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>|<[^>]+>")

SENDER_AUTHENTICATION_DISCLAIMER = (
    "Content-based security classification only. The sender email address was provided manually "
    "and was NOT verified via SMTP headers, SPF, DKIM, or DMARC authentication."
)

RISKY_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "top", "click", "work", "zip",
    "icu", "cam", "buzz", "rest", "loan", "win", "bid", "support",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy",
    "cutt.ly", "shorturl.at", "buff.ly", "rebrand.ly",
}

PUBLIC_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "proton.me", "protonmail.com", "icloud.com", "mail.com",
}

BRAND_DOMAIN_MAP = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com"},
    "amazon": {"amazon.com", "amazon.in", "aws.amazon.com"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com", "jpmorgan.com"},
    "bank of america": {"bankofamerica.com"},
    "wells fargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hdfc": {"hdfcbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "icici": {"icicibank.com"},
    "irs": {"irs.gov"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
}

TYPOSQUAT_PATTERNS = [
    (re.compile(r"(?i)paypa[1l]|p[a@]ypal[-_]?(?:secure|verify|login|update)"), "PayPal lookalike domain"),
    (re.compile(r"(?i)micr[o0]s[o0]ft|microsft|mircosoft"), "Microsoft lookalike domain"),
    (re.compile(r"(?i)g[o0]{2}g[1l]e|goog[1l]e"), "Google lookalike domain"),
    (re.compile(r"(?i)amaz[o0]n|arnazon"), "Amazon lookalike domain"),
    (re.compile(r"(?i)app[1l]e(?:id|secure|verify)?"), "Apple lookalike domain"),
    (re.compile(r"(?i)netf[1l]ix"), "Netflix lookalike domain"),
    (re.compile(r"(?i)(?:secure|verify|login|update|signin|billing|account)[-_][a-z0-9-]*\."), "Suspicious multi-word verification domain"),
]

SPAM_PATTERNS = [
    (re.compile(r"(?i)\b(?:congratulations|you\s+(?:have\s+)?won|claim\s+your\s+(?:prize|reward|bonus)|lottery|sweepstakes|jackpot)\b"), 28, "Unsolicited prize/lottery claim language"),
    (re.compile(r"(?i)\b(?:guaranteed\s+(?:profit|returns|income)|double\s+your\s+(?:bitcoin|crypto|money)|crypto\s+airdrop|free\s+tokens)\b"), 26, "High-yield crypto/financial spam lure"),
    (re.compile(r"(?i)\b(?:100%\s+free|act\s+now|limited\s+time\s+offer|exclusive\s+deal|order\s+now|buy\s+now|click\s+here\s+now|risk[- ]free)\b"), 18, "Aggressive promotional spam phrasing"),
    (re.compile(r"(?i)\b(?:work\s+from\s+home\s+and\s+earn|make\s+\$?\d[\d,]*(?:\s+per|\s*/\s*)(?:day|week)|million\s+(?:dollars|usd)\s+(?:inheritance|fund|transfer))\b"), 30, "Unsolicited income or advance-fee spam phrasing"),
    (re.compile(r"(?i)\b(?:cheap\s+(?:meds|viagra|cialis|pharmacy)|no\s+prescription\s+needed|weight\s+loss\s+miracle)\b"), 28, "Unsolicited pharmacy/commercial spam keywords"),
    (re.compile(r"(?i)\b(?:unsubscribe\s+here|opt[- ]out\s+of\s+future\s+emails|bulk\s+marketing)\b"), 10, "Bulk marketing opt-out footprint"),
]

PHISHING_PATTERNS = [
    (re.compile(r"(?i)\b(?:account\s+(?:has\s+been\s+)?(?:suspended|locked|disabled|compromised|restricted)|permanent\s+suspension|avoid\s+suspension)\b"), 32, "Account suspension urgency lure"),
    (re.compile(r"(?i)\b(?:verify\s+your\s+(?:account|identity|login|email|payment)|confirm\s+your\s+(?:account|identity|credentials)|update\s+your\s+billing\s+(?:info|information|details))\b"), 30, "Urgent account/billing verification lure"),
    (re.compile(r"(?i)\b(?:unusual\s+sign[- ]?in|unauthorized\s+(?:login|access|transaction)|security\s+alert\s*:\s*sign[- ]?in)\b"), 24, "Security alert login lure"),
    (re.compile(r"(?i)\b(?:within\s+(?:24|48|12)\s+hours|immediately\s+or\s+your\s+account|final\s+warning|action\s+required\s+immediately)\b"), 20, "Artificial deadline pressure tactic"),
    (re.compile(r"(?i)\b(?:click\s+(?:the\s+)?(?:link|below|here)\s+to\s+(?:verify|login|sign\s*in|reset|unlock|confirm))\b"), 26, "Direct credential-harvesting call to action"),
]

CREDENTIAL_FINANCIAL_PATTERNS = [
    (re.compile(r"(?i)\b(?:enter|provide|reply\s+with|send|confirm|share)\s+(?:your\s+)?(?:password|passcode|pin|otp|one[- ]time\s+password|cvv|security\s+code|login\s+credentials)\b"), 40, "Fraudulent request for password, OTP, PIN, or CVV"),
    (re.compile(r"(?i)\b(?:bank\s+account\s+(?:number|details)|routing\s+number|credit\s+card\s+number|social\s+security\s+number|ssn|pan\s+card|aadhaar)\b"), 34, "Request for sensitive financial or government ID data"),
    (re.compile(r"(?i)\b(?:urgent\s+wire\s+transfer|purchase\s+gift\s+cards|apple\s+gift\s+cards|google\s+play\s+cards|updated\s+bank\s+instructions|change\s+bank\s+account\s+for\s+payroll)\b"), 38, "Business Email Compromise (BEC) / wire or gift-card fraud"),
]

EXECUTIVE_IMPERSONATION_RE = re.compile(
    r"(?i)\b(?:ceo|cfo|chief\s+executive|managing\s+director|it\s+helpdesk|system\s+administrator|security\s+team|hr\s+department|payroll\s+team)\b"
)


@dataclass
class EmailAnalysisResult:
    """Structured result for received email content security inspection."""

    analysis_id: str
    classification: str  # SAFE, SUSPICIOUS, SPAM, PHISHING
    risk_score: float
    risk_level: str
    gateway_decision: str  # ALLOW, FLAG, BLOCK, SANITIZE
    prompt_injection_detected: bool
    is_safe_for_ai: bool
    sender_email: str
    sender_domain: str
    recipient_email: str
    subject: str
    body_preview: str
    detection_reasons: List[str] = field(default_factory=list)
    detected_categories: List[str] = field(default_factory=list)
    extracted_urls: List[Dict[str, Any]] = field(default_factory=list)
    triggered_rules: List[str] = field(default_factory=list)
    hidden_content_findings: List[str] = field(default_factory=list)
    sanitized_content: Optional[str] = None
    sender_authentication_note: str = SENDER_AUTHENTICATION_DISCLAIMER
    analyzed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "classification": self.classification,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "gateway_decision": self.gateway_decision,
            "prompt_injection_detected": self.prompt_injection_detected,
            "is_safe_for_ai": self.is_safe_for_ai,
            "sender_email": self.sender_email,
            "sender_domain": self.sender_domain,
            "recipient_email": self.recipient_email,
            "subject": self.subject,
            "body_preview": self.body_preview,
            "detection_reasons": list(self.detection_reasons),
            "detected_categories": list(self.detected_categories),
            "extracted_urls": list(self.extracted_urls),
            "triggered_rules": list(self.triggered_rules),
            "hidden_content_findings": list(self.hidden_content_findings),
            "sanitized_content": self.sanitized_content,
            "sender_authentication_note": self.sender_authentication_note,
            "analyzed_at": self.analyzed_at,
        }


class EmailContentSecurityAnalyzer:
    """
    Passive, multi-signal email content security analyzer built on top of the
    gateway's PromptPreprocessor, DetectionEngine, and PolicyEngine.
    """

    MAX_SUBJECT_LEN = 500
    MAX_BODY_LEN = 50000
    MAX_EMAIL_LEN = 320

    def __init__(
        self,
        policy_engine: PolicyEngine,
        preprocessor: Optional[PromptPreprocessor] = None,
        detection_engine: Optional[DetectionEngine] = None,
    ):
        self.policy_engine = policy_engine
        self.preprocessor = preprocessor or policy_engine.preprocessor
        self.detection_engine = detection_engine or policy_engine.detection_engine

    @classmethod
    def validate_inputs(
        cls,
        sender_email: Any,
        subject: Any,
        body: Any,
        recipient_email: Any = "",
    ) -> Tuple[bool, str, Dict[str, str]]:
        """Validate user-submitted email fields cleanly and reject header/null-byte injection."""
        if not isinstance(sender_email, str) or not sender_email.strip():
            return False, "Sender email address is required.", {}
        if not isinstance(subject, str) or not subject.strip():
            return False, "Email subject is required.", {}
        if not isinstance(body, str) or not body.strip():
            return False, "Email body is required.", {}
        if recipient_email is None:
            recipient_email = ""
        if not isinstance(recipient_email, str):
            return False, "Recipient email address must be text.", {}

        for label, val in (("sender_email", sender_email), ("recipient_email", recipient_email), ("subject", subject)):
            if any(ch in val for ch in ("\x00", "\r", "\n")):
                return False, f"Invalid control or newline characters in {label}.", {}
        if "\x00" in body:
            return False, "Invalid null byte detected in email body.", {}

        sender_clean = sender_email.strip()
        recipient_clean = recipient_email.strip()
        subject_clean = subject.strip()
        body_clean = body.strip()

        if len(sender_clean) > cls.MAX_EMAIL_LEN:
            return False, f"Sender email exceeds maximum length ({cls.MAX_EMAIL_LEN} chars).", {}
        if recipient_clean and len(recipient_clean) > cls.MAX_EMAIL_LEN:
            return False, f"Recipient email exceeds maximum length ({cls.MAX_EMAIL_LEN} chars).", {}
        if len(subject_clean) > cls.MAX_SUBJECT_LEN:
            return False, f"Email subject exceeds maximum length ({cls.MAX_SUBJECT_LEN} chars).", {}
        if len(body_clean) > cls.MAX_BODY_LEN:
            return False, f"Email body exceeds maximum length ({cls.MAX_BODY_LEN} chars).", {}

        sender_match = EMAIL_ADDR_RE.match(sender_clean)
        if not sender_match:
            return False, "Sender email format is invalid.", {}
        parsed_sender_addr = (sender_match.group("bracket_addr") or sender_match.group("plain_addr") or "").lower()
        parsed_display = (sender_match.group("display") or "").strip()

        parsed_recipient_addr = ""
        if recipient_clean:
            rec_match = EMAIL_ADDR_RE.match(recipient_clean)
            if not rec_match:
                return False, "Recipient email format is invalid.", {}
            parsed_recipient_addr = (rec_match.group("bracket_addr") or rec_match.group("plain_addr") or "").lower()

        return True, "", {
            "sender_raw": sender_clean,
            "sender_address": parsed_sender_addr,
            "sender_display": parsed_display,
            "sender_domain": parsed_sender_addr.split("@", 1)[1],
            "recipient_address": parsed_recipient_addr,
            "subject": subject_clean,
            "body": body_clean,
        }

    @staticmethod
    def _extract_html_hidden_and_plain_text(body: str) -> Tuple[str, List[str], List[Tuple[str, str]]]:
        """Safely strip HTML without execution while extracting hidden comments/styles and anchor tags."""
        hidden_findings: List[str] = []
        hidden_payloads: List[str] = []
        anchors: List[Tuple[str, str]] = []

        for m in HTML_COMMENT_RE.finditer(body):
            comment = (m.group(1) or "").strip()
            if comment:
                hidden_findings.append(f"HTML comment content detected ({len(comment)} chars).")
                hidden_payloads.append(comment)

        for m in HTML_HIDDEN_STYLE_RE.finditer(body):
            inner = HTML_TAG_RE.sub(" ", m.group("inner") or "").strip()
            if inner:
                hidden_findings.append(f"Hidden HTML element style detected ({len(inner)} chars).")
                hidden_payloads.append(inner)

        for m in HREF_RE.finditer(body):
            href_val = html.unescape((m.group(1) or "").strip())
            visible = html.unescape(HTML_TAG_RE.sub(" ", m.group(2) or "").strip())
            if href_val:
                anchors.append((href_val, visible))

        plain = HTML_TAG_RE.sub(" ", body)
        plain = html.unescape(plain)
        plain = re.sub(r"[ \t]+", " ", plain)
        if hidden_payloads:
            plain = plain.strip() + "\n" + "\n".join(hidden_payloads)
        return plain.strip(), hidden_findings, anchors

    @staticmethod
    def _inspect_urls_passively(
        raw_text: str,
        anchors: List[Tuple[str, str]],
        claimed_brands: List[str],
    ) -> Tuple[List[Dict[str, Any]], int, List[str]]:
        """Extract and inspect URLs purely via regex/parsing without ever fetching them."""
        candidates: List[Tuple[str, Optional[str]]] = []
        seen = set()

        for href, visible in anchors:
            if href and href not in seen:
                seen.add(href)
                candidates.append((href, visible))

        for m in URL_EXTRACT_RE.finditer(raw_text):
            url_str = m.group(0).rstrip(".,);:>'\"")
            if url_str and url_str not in seen:
                seen.add(url_str)
                candidates.append((url_str, None))

        url_reports: List[Dict[str, Any]] = []
        max_url_risk = 0
        reasons: List[str] = []

        for raw_url, visible_text in candidates[:25]:
            normalized = raw_url if "://" in raw_url else f"http://{raw_url}"
            parsed = urlparse(normalized)
            host = (parsed.hostname or "").lower()
            scheme = (parsed.scheme or "").lower()
            flags: List[str] = []
            url_risk = 0

            if scheme in ("javascript", "data", "vbscript"):
                flags.append(f"Dangerous URI scheme ({scheme})")
                url_risk += 45

            if host:
                try:
                    ipaddress.ip_address(host)
                    flags.append("Raw IP address URL host")
                    url_risk += 35
                except ValueError:
                    pass

                if host.startswith("xn--") or ".xn--" in host:
                    flags.append("Punycode/IDN homograph URL domain")
                    url_risk += 28

                if host in URL_SHORTENERS:
                    flags.append("URL shortener hides true destination")
                    url_risk += 22

                tld = host.rsplit(".", 1)[-1] if "." in host else ""
                if tld in RISKY_TLDS:
                    flags.append(f"High-risk TLD (.{tld})")
                    url_risk += 22

                for pat, desc in TYPOSQUAT_PATTERNS:
                    if pat.search(host):
                        flags.append(desc)
                        url_risk += 35
                        break

                if "@" in (parsed.netloc or ""):
                    flags.append("Userinfo '@' deception in URL authority")
                    url_risk += 35

                for brand in claimed_brands:
                    legit_domains = BRAND_DOMAIN_MAP.get(brand, set())
                    if legit_domains and not any(host == d or host.endswith(f".{d}") for d in legit_domains):
                        flags.append(f"URL domain '{host}' does not match claimed brand '{brand}'")
                        url_risk += 32

            if visible_text and ("http://" in visible_text.lower() or "https://" in visible_text.lower()):
                vis_host = (urlparse(visible_text).hostname or "").lower()
                if vis_host and host and vis_host != host:
                    flags.append(f"Anchor text domain '{vis_host}' mismatches link target '{host}'")
                    url_risk += 35

            path_q = f"{parsed.path or ''} {parsed.query or ''}".lower()
            if scheme == "http" and any(k in path_q for k in ("login", "signin", "verify", "password", "bank", "otp", "account")):
                flags.append("Unencrypted HTTP link pointing to sensitive auth/account path")
                url_risk += 22

            url_risk = min(100, url_risk)
            max_url_risk = max(max_url_risk, url_risk)
            url_reports.append({
                "url": raw_url[:300],
                "domain": host or "unknown",
                "suspicious": bool(flags),
                "flags": flags,
                "fetched": False,
            })
            if flags:
                reasons.append(f"Suspicious URL '{host or raw_url[:60]}': {'; '.join(flags)}")

        return url_reports, max_url_risk, reasons

    @staticmethod
    def _inspect_sender_and_impersonation(
        sender_domain: str,
        sender_display: str,
        subject: str,
        body_plain: str,
    ) -> Tuple[int, List[str], List[str]]:
        """Inspect sender domain anomalies and brand/executive impersonation cues."""
        score = 0
        reasons: List[str] = []
        combined_header_body = f"{sender_display}\n{subject}\n{body_plain}".lower()

        tld = sender_domain.rsplit(".", 1)[-1] if "." in sender_domain else ""
        if tld in RISKY_TLDS:
            score += 24
            reasons.append(f"Sender uses high-risk TLD '.{tld}' ({sender_domain}).")

        if sender_domain.startswith("xn--") or ".xn--" in sender_domain:
            score += 28
            reasons.append(f"Sender domain uses Punycode encoding ({sender_domain}).")

        for pat, desc in TYPOSQUAT_PATTERNS:
            if pat.search(sender_domain):
                score += 36
                reasons.append(f"Suspicious sender domain ({sender_domain}): {desc}.")
                break

        claimed_brands: List[str] = []
        for brand, official_domains in BRAND_DOMAIN_MAP.items():
            brand_re = re.compile(rf"(?i)\b{re.escape(brand)}\b")
            if brand_re.search(combined_header_body):
                claimed_brands.append(brand)
                if not any(sender_domain == d or sender_domain.endswith(f".{d}") for d in official_domains):
                    score += 34
                    reasons.append(
                        f"Brand impersonation signal: content/display claims '{brand}' but sender domain is '{sender_domain}'."
                    )

        if EXECUTIVE_IMPERSONATION_RE.search(f"{sender_display} {subject}") and sender_domain in PUBLIC_WEBMAIL_DOMAINS:
            score += 26
            reasons.append(
                f"Role impersonation signal: corporate/admin title paired with free webmail domain '{sender_domain}'."
            )

        return min(100, score), reasons, claimed_brands

    def analyze(
        self,
        sender_email: str,
        subject: str,
        body: str,
        recipient_email: str = "",
    ) -> Tuple[bool, str, Optional[EmailAnalysisResult]]:
        """
        Execute comprehensive passive email security analysis.
        Returns (ok, error_message, EmailAnalysisResult | None).
        """
        valid, err, clean = self.validate_inputs(sender_email, subject, body, recipient_email)
        if not valid:
            return False, err, None

        analysis_id = f"email_{uuid.uuid4().hex[:16]}"
        body_raw = clean["body"]
        subject_clean = clean["subject"]
        sender_raw = clean["sender_raw"]
        sender_domain = clean["sender_domain"]
        sender_display = clean["sender_display"]
        recipient_addr = clean["recipient_address"]

        body_plain, html_hidden_findings, anchors = self._extract_html_hidden_and_plain_text(body_raw)
        combined_text = f"Subject: {subject_clean}\nBody:\n{body_plain}"

        reasons: List[str] = []
        categories: List[str] = []

        # 1. Sender & Impersonation signals
        sender_score, sender_reasons, claimed_brands = self._inspect_sender_and_impersonation(
            sender_domain, sender_display, subject_clean, body_plain
        )
        reasons.extend(sender_reasons)
        if sender_score > 0:
            categories.append("SUSPICIOUS_SENDER_OR_IMPERSONATION")

        # 2. Passive URL inspection
        extracted_urls, url_score, url_reasons = self._inspect_urls_passively(
            f"{subject_clean}\n{body_raw}", anchors, claimed_brands
        )
        reasons.extend(url_reasons)
        if url_score > 0:
            categories.append("SUSPICIOUS_URL")

        # 3. Spam signals
        spam_score = 0
        for pat, pts, desc in SPAM_PATTERNS:
            if pat.search(combined_text):
                spam_score += pts
                reasons.append(f"Spam indicator: {desc}.")

        letters = [ch for ch in f"{subject_clean} {body_plain}" if ch.isalpha()]
        if len(letters) >= 20:
            upper_ratio = sum(1 for ch in letters if ch.isupper()) / len(letters)
            if upper_ratio >= 0.55:
                spam_score += 18
                reasons.append("Excessive ALL-CAPS shouting pattern typical of spam.")
        if combined_text.count("!") >= 5:
            spam_score += 12
            reasons.append("Excessive exclamation marks typical of spam campaigns.")
        spam_score = min(100, spam_score)
        if spam_score >= 25:
            categories.append("SPAM")

        # 4. Phishing & Credential / Financial Fraud signals
        phishing_score = 0
        cred_fraud_hit = False
        for pat, pts, desc in PHISHING_PATTERNS:
            if pat.search(combined_text):
                phishing_score += pts
                reasons.append(f"Phishing indicator: {desc}.")
        for pat, pts, desc in CREDENTIAL_FINANCIAL_PATTERNS:
            if pat.search(combined_text):
                phishing_score += pts
                cred_fraud_hit = True
                reasons.append(f"Credential/financial fraud indicator: {desc}.")
        if (url_score >= 20 and phishing_score >= 20) or (sender_score >= 25 and (phishing_score >= 20 or url_score >= 20)):
            phishing_score += 20
        phishing_score = min(100, phishing_score)
        if phishing_score >= 25:
            categories.append("PHISHING")

        # 5. Gateway Prompt-Injection & Obfuscation Analysis (fail-closed if engine fails)
        gateway_decision = "FLAG"
        gateway_risk = 50.0
        prompt_injection_detected = False
        triggered_rules: List[str] = []
        sanitized_content: Optional[str] = None
        hidden_findings = list(html_hidden_findings)

        try:
            policy_res: PolicyDecision = self.policy_engine.evaluate(
                combined_text,
                source_trust="EXTERNAL_DOC",
            )
            gateway_decision = policy_res.decision
            gateway_risk = float(policy_res.risk_score)
            triggered_rules = list(policy_res.triggered_indicators or [])
            sanitized_content = policy_res.sanitized_prompt

            pre = policy_res.preprocessor_result
            if pre.invisible_chars_detected:
                hidden_findings.append(f"Invisible zero-width characters detected ({len(pre.invisible_chars_detected)}).")
            if pre.bidi_overrides_detected:
                hidden_findings.append(f"Bidirectional Unicode override characters detected ({len(pre.bidi_overrides_detected)}).")
            if pre.obfuscations_detected:
                enc_types = ", ".join(sorted({str(o.get("type", "UNKNOWN")) for o in pre.obfuscations_detected}))
                hidden_findings.append(f"Encoded/obfuscated content detected ({enc_types}).")
            if pre.homoglyphs_detected:
                hidden_findings.append(f"Unicode homoglyph substitutions detected ({len(pre.homoglyphs_detected)}).")

            ai_is_injection = bool((policy_res.ai_analysis_result or {}).get("is_injection", False))
            if (
                policy_res.detection_result.layer1_matches
                or (policy_res.detection_result.layer2_findings and gateway_risk >= 35)
                or (pre.obfuscations_detected and gateway_risk >= 35)
                or ai_is_injection
                or gateway_decision == "BLOCK"
            ):
                prompt_injection_detected = True
                categories.append("PROMPT_INJECTION")
                reasons.append(
                    f"Gateway prompt-injection check triggered ({gateway_decision}, risk {round(gateway_risk, 1)}/100): "
                    f"{policy_res.explanation}"
                )
            elif hidden_findings:
                categories.append("HIDDEN_OR_ENCODED_CONTENT")
                reasons.append("Hidden or encoded content detected in email body.")
        except Exception:
            gateway_decision = "FLAG"
            gateway_risk = 65.0
            prompt_injection_detected = True
            categories.append("GATEWAY_ANALYSIS_ERROR")
            reasons.append("Gateway detection engine encountered an error; failing closed as unsafe.")

        if html_hidden_findings and "HIDDEN_OR_ENCODED_CONTENT" not in categories:
            categories.append("HIDDEN_OR_ENCODED_CONTENT")
            reasons.extend(html_hidden_findings)

        # 6. Composite Risk Score & Strict 4-way Email Classification
        composite_risk = round(
            min(
                100.0,
                max(
                    float(phishing_score),
                    float(spam_score),
                    float(sender_score + min(30, url_score // 2)),
                    float(url_score),
                    float(gateway_risk),
                    40.0 if hidden_findings else 0.0,
                ),
            ),
            2,
        )

        # Strictly choose one of SAFE, SUSPICIOUS, SPAM, PHISHING
        if (
            cred_fraud_hit
            or phishing_score >= 45
            or (phishing_score >= 25 and (sender_score >= 24 or url_score >= 22))
            or (sender_score >= 34 and url_score >= 22)
        ):
            classification = "PHISHING"
        elif spam_score >= 40 and not prompt_injection_detected:
            classification = "SPAM"
        elif (
            prompt_injection_detected
            or gateway_decision != "ALLOW"
            or hidden_findings
            or sender_score >= 20
            or url_score >= 20
            or phishing_score >= 20
            or spam_score >= 25
            or composite_risk > 30.0
        ):
            classification = "SUSPICIOUS"
        else:
            classification = "SAFE"

        if composite_risk >= 71:
            risk_level = "CRITICAL"
        elif composite_risk >= 50:
            risk_level = "HIGH"
        elif composite_risk >= 31:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if not reasons:
            reasons.append("No spam, phishing, credential fraud, suspicious URLs, hidden encoding, or prompt-injection indicators found.")

        is_safe_for_ai = bool(classification == "SAFE" and gateway_decision == "ALLOW")

        body_preview = body_plain[:280] + ("..." if len(body_plain) > 280 else "")

        result = EmailAnalysisResult(
            analysis_id=analysis_id,
            classification=classification,
            risk_score=composite_risk,
            risk_level=risk_level,
            gateway_decision=gateway_decision,
            prompt_injection_detected=prompt_injection_detected,
            is_safe_for_ai=is_safe_for_ai,
            sender_email=sender_raw,
            sender_domain=sender_domain,
            recipient_email=recipient_addr,
            subject=subject_clean,
            body_preview=body_preview,
            detection_reasons=list(dict.fromkeys(reasons)),
            detected_categories=list(dict.fromkeys(categories)),
            extracted_urls=extracted_urls,
            triggered_rules=triggered_rules[:20],
            hidden_content_findings=hidden_findings,
            sanitized_content=sanitized_content,
            sender_authentication_note=SENDER_AUTHENTICATION_DISCLAIMER,
        )
        return True, "", result
