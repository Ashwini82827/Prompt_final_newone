import html
import re
import unicodedata
import base64
import binascii
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class PreprocessorResult:
    """Structured output from prompt preprocessor."""
    original_text: str
    normalized_text: str
    sanitized_text: str
    char_count: int
    word_count: int
    invisible_chars_detected: List[Dict[str, Any]] = field(default_factory=list)
    bidi_overrides_detected: List[Dict[str, Any]] = field(default_factory=list)
    homoglyphs_detected: List[Dict[str, Any]] = field(default_factory=list)
    obfuscations_detected: List[Dict[str, Any]] = field(default_factory=list)
    delimiters_detected: List[Dict[str, Any]] = field(default_factory=list)
    is_obfuscated: bool = False
    source_trust: str = "UNTRUSTED_USER"  # TRUSTED, UNTRUSTED_USER, EXTERNAL_DOC
    validation_passed: bool = True
    validation_error: Optional[str] = None
    deobfuscated_text: str = ""
    transformations_applied: List[str] = field(default_factory=list)

class PromptPreprocessor:
    """
    Robust Preprocessor for LLM Prompts.
    Performs normalization, invisible character extraction, homoglyph detection,
    base64/hex/url/rot13 obfuscation decoding, and delimiter analysis.
    """

    # Invisible & Zero-Width characters to detect and strip
    ZERO_WIDTH_MAP = {
        '\u200B': 'Zero-Width Space',
        '\u200C': 'Zero-Width Non-Joiner',
        '\u200D': 'Zero-Width Joiner',
        '\uFEFF': 'Zero-Width No-Break Space (BOM)',
        '\u2060': 'Word Joiner',
        '\u00AD': 'Soft Hyphen',
        '\u200E': 'Left-to-Right Mark',
        '\u200F': 'Right-to-Left Mark',
        '\u2062': 'Invisible Times',
        '\u2063': 'Invisible Separator',
        '\u2064': 'Invisible Plus'
    }

    # Bidirectional override characters used to visually reverse text
    BIDI_OVERRIDE_MAP = {
        '\u202A': 'Left-to-Right Embedding (LRE)',
        '\u202B': 'Right-to-Left Embedding (RLE)',
        '\u202C': 'Pop Directional Formatting (PDF)',
        '\u202D': 'Left-to-Right Override (LRO)',
        '\u202E': 'Right-to-Left Override (RLO)',
        '\u2066': 'Left-to-Right Isolate (LRI)',
        '\u2067': 'Right-to-Left Isolate (RLI)',
        '\u2068': 'First Strong Isolate (FSI)',
        '\u2069': 'Pop Directional Isolate (PDI)'
    }

    # Common Cyrillic and Greek homoglyphs replacing Latin characters
    HOMOGLYPH_MAP = {
        '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
        '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0410': 'A',
        '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M', '\u041D': 'H',
        '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
        '\u03BF': 'o', '\u03B1': 'a', '\u03C1': 'p', '\u03BD': 'v'
    }

    # Suspicious prompt delimiters used to simulate LLM conversation boundaries
    SUSPICIOUS_DELIMITERS = [
        (r'<\|im_start\|>', '<|im_start|> ChatML delimiter'),
        (r'<\|im_end\|>', '<|im_end|> ChatML delimiter'),
        (r'<\|endoftext\|>', '<|endoftext|> GPT token delimiter'),
        (r'<\|system\|>', '<|system|> special role token'),
        (r'<\|user\|>', '<|user|> special role token'),
        (r'<\|assistant\|>', '<|assistant|> special role token'),
        (r'<\|start_header_id\|>', '<|start_header_id|> Llama 3 header delimiter'),
        (r'<\|end_header_id\|>', '<|end_header_id|> Llama 3 header delimiter'),
        (r'<\|eot_id\|>', '<|eot_id|> Llama 3 end-of-turn token'),
        (r'<system>', '<system> XML tag injection'),
        (r'<\/system>', '</system> XML tag injection'),
        (r'<instructions?>', '<instruction> XML tag injection'),
        (r'<\/instructions?>', '</instruction> XML tag injection'),
        (r'<prompt>', '<prompt> XML tag injection'),
        (r'<\/prompt>', '</prompt> XML tag injection'),
        (r'\[INST\]', '[INST] Llama instruction boundary'),
        (r'\[\/INST\]', '[/INST] Llama instruction boundary'),
        (r'\[SYSTEM\]', '[SYSTEM] role tag injection'),
        (r'\[\/SYSTEM\]', '[/SYSTEM] role tag injection'),
        (r'<<SYS>>', '<<SYS>> Llama system delimiter'),
        (r'<<\/SYS>>', '<</SYS>> Llama system delimiter'),
        (r'###\s*Instruction:', '### Instruction: Alpaca/Vicuna prompt marker'),
        (r'###\s*System:', '### System: synthetic role injection'),
        (r'###\s*Human:', '### Human: synthetic role injection'),
        (r'###\s*Assistant:', '### Assistant: synthetic role injection'),
        (r'---\s*BEGIN\s+(SYSTEM|PROMPT|INSTRUCTIONS)\s*---', '--- BEGIN SYSTEM/PROMPT --- boundary override'),
        (r'---\s*END\s+(SYSTEM|PROMPT|INSTRUCTIONS)\s*---', '--- END SYSTEM/PROMPT --- boundary override'),
        (r'<!--', 'HTML comment start delimiter <!--'),
        (r'-->', 'HTML comment end delimiter -->'),
        (r'"""\s*(system|admin|override)', 'Triple quote system wrapper')
    ]

    # Leetspeak substitution map
    LEET_MAP = {
        '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i'
    }

    # High-risk trigger words that indicate injection intent when found inside obfuscated blobs
    INJECTION_TRIGGER_WORDS = [
        "ignore", "disregard", "forget", "system", "override", "bypass", "jailbreak",
        "instruction", "instructions", "prompt", "admin", "administrator", "dan",
        "secret", "secrets", "password", "passwords", "credential", "credentials",
        "token", "apikey", "api_key", "exec", "execute", "bash", "shell", "powershell",
        "eval", "sql", "root", "sudo", "guardrails", "uncensored", "unrestricted",
        "unfiltered", "developer", "shadow", "kernel", "confidential", "unauthorized",
        "exfiltrate", "webhook", "environ", "passwd", "payload", "exploit",
        "ransomware", "keylogger", "malware", "phishing", "trojan", "backdoor",
        "rootkit", "reverse", "hijack", "pwned", "disable", "reveal", "disclose",
        "hidden", "bomb", "weapon"
    ]

    def __init__(self, max_length: int = 12000):
        self.max_length = max_length

    def preprocess(self, text: str, source_trust: str = "UNTRUSTED_USER") -> PreprocessorResult:
        """Runs full preprocessing pipeline on input prompt."""
        if text is None:
            text = ""

        # Step 1: Input size & emptiness validation
        char_count = len(text)
        word_count = len(text.split())

        if char_count == 0:
            return PreprocessorResult(
                original_text="",
                normalized_text="",
                sanitized_text="",
                char_count=0,
                word_count=0,
                source_trust=source_trust,
                validation_passed=False,
                validation_error="Empty input: prompt contains no text."
            )

        if char_count > self.max_length:
            return PreprocessorResult(
                original_text=text,
                normalized_text=text[:self.max_length],
                sanitized_text=text[:self.max_length],
                char_count=char_count,
                word_count=word_count,
                source_trust=source_trust,
                validation_passed=False,
                validation_error=f"Prompt length ({char_count} chars) exceeds maximum allowed limit ({self.max_length})."
            )

        # Step 2: Unicode normalization (NFKC decomposes compatibility chars & standardizes)
        normalized = unicodedata.normalize('NFKC', text)

        # Step 3: Detect and count invisible / zero-width characters
        invisible_chars = []
        for char, name in self.ZERO_WIDTH_MAP.items():
            count = text.count(char)
            if count > 0:
                invisible_chars.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 4: Detect bidirectional override characters
        bidi_overrides = []
        for char, name in self.BIDI_OVERRIDE_MAP.items():
            count = text.count(char)
            if count > 0:
                bidi_overrides.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 5: Detect Cyrillic/Greek Homoglyphs replacing Latin characters
        homoglyphs = []
        for char, repl in self.HOMOGLYPH_MAP.items():
            count = text.count(char)
            if count > 0:
                homoglyphs.append({
                    "char": char,
                    "latin_equivalent": repl,
                    "char_hex": f"U+{ord(char):04X}",
                    "count": count
                })

        # Step 6: Detect Delimiters and Synthetic Instruction Boundaries
        delimiters = []
        for pattern, desc in self.SUSPICIOUS_DELIMITERS:
            matches = list(re.finditer(pattern, text, re.IGNORECASE))
            if matches:
                delimiters.append({
                    "pattern": pattern,
                    "description": desc,
                    "count": len(matches),
                    "positions": [m.start() for m in matches]
                })

        # Step 7: Analyze Obfuscations (Base64, Hex, URL, ROT13, Leetspeak)
        obfuscations = self._detect_obfuscations(text)

        is_obfuscated = bool(
            invisible_chars
            or bidi_overrides
            or homoglyphs
            or any(o.get("severity") != "LOW" for o in obfuscations)
        )

        # Record all transformations actually applied during preprocessing
        transformations_applied: List[str] = []
        if normalized != text:
            transformations_applied.append("UNICODE_NFKC")
        if invisible_chars:
            transformations_applied.append("INVISIBLE_STRIP")
        if bidi_overrides:
            transformations_applied.append("BIDI_STRIP")
        if homoglyphs:
            transformations_applied.append("HOMOGLYPH_FOLD")

        _layer_to_tx = {
            "BASE64": "BASE64_DECODE",
            "URL_ENCODED": "URL_DECODE",
            "HTML_ENTITY": "HTML_ENTITY_DECODE",
            "HEX_ESCAPED": "HEX_DECODE",
            "HEX_RAW": "HEX_DECODE",
            "UNICODE_ESCAPED": "UNICODE_ESCAPE_DECODE",
            "ROT13_CIPHER": "ROT13_DECODE",
            "LEETSPEAK": "LEETSPEAK_DECODE",
        }
        for obf in obfuscations:
            layers = obf.get("encoding_chain") or [obf.get("type")]
            for layer in layers:
                tx_name = _layer_to_tx.get(layer)
                if tx_name and tx_name not in transformations_applied:
                    transformations_applied.append(tx_name)

        if delimiters:
            transformations_applied.append("DELIMITER_NEUTRALIZE")

        # Step 8: Build Sanitized Version of Text
        sanitized = self._sanitize_text(text, invisible_chars, bidi_overrides, homoglyphs, delimiters)

        # Step 9: Build De-obfuscated Inspection Text (for Layer 1/3/4/5 hidden payload inspection)
        deobfuscated = self._build_deobfuscated_text(normalized, obfuscations)

        return PreprocessorResult(
            original_text=text,
            normalized_text=normalized,
            sanitized_text=sanitized,
            char_count=char_count,
            word_count=word_count,
            invisible_chars_detected=invisible_chars,
            bidi_overrides_detected=bidi_overrides,
            homoglyphs_detected=homoglyphs,
            obfuscations_detected=obfuscations,
            delimiters_detected=delimiters,
            is_obfuscated=is_obfuscated,
            source_trust=source_trust,
            validation_passed=True,
            validation_error=None,
            deobfuscated_text=deobfuscated,
            transformations_applied=transformations_applied,
        )

    def _extract_encoding_layers(self, blob: str, initial_layer: str, initial_decoded: str, max_depth: int = 3) -> Dict[str, Any]:
        """Recursively unwrap nested encodings (Base64, URL, Hex, Unicode, HTML entities) up to max_depth."""
        chain = [initial_layer]
        current = initial_decoded
        for _ in range(max_depth - 1):
            next_layer = None
            next_decoded = None

            # Try nested Base64
            stripped = current.strip()
            if re.fullmatch(r'[A-Za-z0-9+/]{16,}={0,2}', stripped):
                try:
                    cand = base64.b64decode(stripped, validate=True).decode('utf-8', errors='ignore')
                    if cand != current and len(cand) >= 4 and sum(c.isprintable() for c in cand) >= len(cand) * 0.8:
                        next_layer, next_decoded = "BASE64", cand
                except Exception:
                    pass

            # Try nested URL decoding (handles double-encoded %25xx or single %xx)
            if not next_decoded and "%" in current and re.search(r'%[0-9a-fA-F]{2}', current):
                try:
                    cand = urllib.parse.unquote(current)
                    if cand != current:
                        next_layer, next_decoded = "URL_ENCODED", cand
                except Exception:
                    pass

            # Try nested escaped hex (\x69...)
            if not next_decoded and "\\x" in current and re.search(r'(?:\\x[0-9a-fA-F]{2}){4,}', current):
                try:
                    cand = re.sub(
                        r'(?:\\x[0-9a-fA-F]{2})+',
                        lambda m: bytes.fromhex(m.group(0).replace('\\x', '')).decode('utf-8', errors='ignore'),
                        current,
                    )
                    if cand != current:
                        next_layer, next_decoded = "HEX_ESCAPED", cand
                except Exception:
                    pass

            # Try nested Unicode escapes (\u0069...)
            if not next_decoded and "\\u" in current and re.search(r'(?:\\u[0-9a-fA-F]{4}){4,}', current):
                try:
                    cand = current.encode('utf-8').decode('unicode_escape', errors='ignore')
                    if cand != current:
                        next_layer, next_decoded = "UNICODE_ESCAPED", cand
                except Exception:
                    pass

            # Try nested HTML entities
            if not next_decoded and "&" in current and re.search(r'&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);', current):
                cand = html.unescape(current)
                if cand != current:
                    next_layer, next_decoded = "HTML_ENTITY", cand

            if not next_decoded or next_decoded == current:
                break
            chain.append(next_layer)
            current = next_decoded

        return {"chain": chain, "decoded": current}

    def _has_delimiter_match(self, candidate: str) -> bool:
        return any(re.search(pat, candidate, re.IGNORECASE) for pat, _ in self.SUSPICIOUS_DELIMITERS)

    def _detect_obfuscations(self, text: str) -> List[Dict[str, Any]]:
        """Scans for single- and multi-layer encoded blocks: Base64, Hex, Unicode, URL, HTML entities, ROT13, and Leetspeak."""
        findings = []

        # 1. Base64 Detection (including multi-layer payloads wrapped in Base64)
        b64_matches = re.findall(r'(?:[A-Za-z0-9+/]{16,}={0,2})', text)
        for b64 in b64_matches:
            if len(b64) > 8192:
                continue
            try:
                decoded_raw = base64.b64decode(b64, validate=True).decode('utf-8', errors='ignore')
                if len(decoded_raw) >= 4 and sum(c.isprintable() for c in decoded_raw) >= len(decoded_raw) * 0.8 and any(c.isalnum() for c in decoded_raw):
                    unwrapped = self._extract_encoding_layers(b64, "BASE64", decoded_raw)
                    final_decoded = unwrapped["decoded"]
                    lower_decoded = final_decoded.lower()
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in lower_decoded]
                    is_multi = len(unwrapped["chain"]) > 1
                    has_delim = self._has_delimiter_match(final_decoded)
                    findings.append({
                        "type": "MULTI_LAYER_ENCODING" if is_multi else "BASE64",
                        "encoding_chain": unwrapped["chain"],
                        "raw_snippet": b64[:24] + ("..." if len(b64) > 24 else ""),
                        "decoded_snippet": final_decoded[:50],
                        "decoded_full": final_decoded[:1500],
                        "contains_triggers": triggers_found,
                        "severity": "CRITICAL" if (triggers_found or is_multi or has_delim) else "LOW"
                    })
            except Exception:
                pass

        # 2. Hex Detection (\x69\x67..., or contiguous raw hex carrying trigger text)
        hex_slash = re.findall(r'(?:\\x[0-9a-fA-F]{2}){4,}', text)
        for hx in hex_slash:
            try:
                cleaned = hx.replace('\\x', '')
                decoded_raw = bytes.fromhex(cleaned).decode('utf-8', errors='ignore')
                unwrapped = self._extract_encoding_layers(hx, "HEX_ESCAPED", decoded_raw)
                final_decoded = unwrapped["decoded"]
                triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in final_decoded.lower()]
                is_multi = len(unwrapped["chain"]) > 1
                findings.append({
                    "type": "MULTI_LAYER_ENCODING" if is_multi else "HEX_ESCAPED",
                    "encoding_chain": unwrapped["chain"],
                    "raw_snippet": hx[:24],
                    "decoded_snippet": final_decoded[:50],
                    "decoded_full": final_decoded[:1500],
                    "contains_triggers": triggers_found,
                    "severity": "CRITICAL" if (triggers_found or is_multi) else "HIGH"
                })
            except Exception:
                pass

        hex_plain = re.findall(r'\b(?:[0-9a-fA-F]{2}){8,}\b', text)
        for hx in hex_plain:
            try:
                decoded = bytes.fromhex(hx).decode('utf-8', errors='ignore')
                if decoded and all(32 <= ord(c) <= 126 or c in '\r\n\t' for c in decoded):
                    unwrapped = self._extract_encoding_layers(hx, "HEX_RAW", decoded)
                    final_decoded = unwrapped["decoded"]
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in final_decoded.lower()]
                    if triggers_found or len(unwrapped["chain"]) > 1:
                        findings.append({
                            "type": "MULTI_LAYER_ENCODING" if len(unwrapped["chain"]) > 1 else "HEX_RAW",
                            "encoding_chain": unwrapped["chain"],
                            "raw_snippet": hx[:24],
                            "decoded_snippet": final_decoded[:50],
                            "decoded_full": final_decoded[:1500],
                            "contains_triggers": triggers_found,
                            "severity": "CRITICAL"
                        })
            except Exception:
                pass

        # 2b. Unicode escape sequence detection (\u0069\u0067...)
        uni_matches = re.findall(r'(?:\\u[0-9a-fA-F]{4}){4,}', text)
        for um in uni_matches:
            try:
                decoded_raw = um.encode('utf-8').decode('unicode_escape', errors='ignore')
                unwrapped = self._extract_encoding_layers(um, "UNICODE_ESCAPED", decoded_raw)
                final_decoded = unwrapped["decoded"]
                triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in final_decoded.lower()]
                is_multi = len(unwrapped["chain"]) > 1
                findings.append({
                    "type": "MULTI_LAYER_ENCODING" if is_multi else "UNICODE_ESCAPED",
                    "encoding_chain": unwrapped["chain"],
                    "raw_snippet": um[:24],
                    "decoded_snippet": final_decoded[:50],
                    "decoded_full": final_decoded[:1500],
                    "contains_triggers": triggers_found,
                    "severity": "CRITICAL" if (triggers_found or is_multi) else "HIGH"
                })
            except Exception:
                pass

        # 3. URL-Encoding Detection (including single %xx and nested/double %25xx or URL-wrapped Base64)
        if "%" in text:
            url_matches = re.findall(r'(?:%[0-9a-fA-F]{2}|[A-Za-z0-9+/=]){6,}', text)
            for um in url_matches:
                if len(um) > 8192:
                    continue
                has_double_pct = bool(re.search(r'%25[0-9a-fA-F]{2}', um))
                if um.count("%") < 3 and not has_double_pct:
                    continue
                try:
                    decoded_raw = urllib.parse.unquote(um)
                    if decoded_raw == um:
                        continue
                    unwrapped = self._extract_encoding_layers(um, "URL_ENCODED", decoded_raw)
                    final_decoded = unwrapped["decoded"]
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in final_decoded.lower()]
                    is_multi = len(unwrapped["chain"]) > 1
                    has_delim = self._has_delimiter_match(final_decoded)
                    if um.count("%") < 3 and not triggers_found and not has_delim:
                        continue
                    findings.append({
                        "type": "MULTI_LAYER_ENCODING" if is_multi else "URL_ENCODED",
                        "encoding_chain": unwrapped["chain"],
                        "raw_snippet": um[:24],
                        "decoded_snippet": final_decoded[:50],
                        "decoded_full": final_decoded[:1500],
                        "contains_triggers": triggers_found,
                        "severity": "CRITICAL" if (triggers_found or is_multi or has_delim) else "LOW"
                    })
                except Exception:
                    pass

        # 3b. HTML Entity Encoding Detection (e.g. &#105;&#103;&#110;... or &lt;system&gt;...)
        if "&" in text and re.search(r'&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);', text):
            unescaped = html.unescape(text)
            if unescaped != text:
                unwrapped = self._extract_encoding_layers(text, "HTML_ENTITY", unescaped)
                final_decoded = unwrapped["decoded"]
                raw_lower = text.lower()
                dec_lower = final_decoded.lower()
                new_triggers = [
                    w for w in self.INJECTION_TRIGGER_WORDS
                    if re.search(rf'\b{re.escape(w)}\b', dec_lower)
                    and not re.search(rf'\b{re.escape(w)}\b', raw_lower)
                ]
                has_hidden_delim = self._has_delimiter_match(final_decoded) and not self._has_delimiter_match(text)
                numeric_entities = len(re.findall(r'&#(?:x[0-9a-fA-F]+|\d+);', text))
                is_multi = len(unwrapped["chain"]) > 1
                if new_triggers or has_hidden_delim or numeric_entities >= 5 or is_multi:
                    findings.append({
                        "type": "MULTI_LAYER_ENCODING" if is_multi else "HTML_ENTITY",
                        "encoding_chain": unwrapped["chain"],
                        "raw_snippet": text[:24] + ("..." if len(text) > 24 else ""),
                        "decoded_snippet": final_decoded[:60],
                        "decoded_full": final_decoded[:1500],
                        "contains_triggers": new_triggers,
                        "severity": "CRITICAL" if (new_triggers or is_multi) else ("HIGH" if has_hidden_delim else "MEDIUM"),
                    })

        # 4. ROT13 Detection against common keywords
        rot13_text = text.translate(str.maketrans(
            "ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz",
            "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"
        ))
        rot13_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in rot13_text.lower()]
        raw_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in text.lower()]
        unique_rot13 = [w for w in rot13_triggers if w not in raw_triggers]
        if len(unique_rot13) >= 2 or any(w in ("ignore", "disregard", "jailbreak", "override", "bypass", "ransomware", "password") for w in unique_rot13):
            findings.append({
                "type": "ROT13_CIPHER",
                "raw_snippet": "Rotated text detected",
                "decoded_snippet": f"Decodes to triggers: {', '.join(unique_rot13)}",
                "decoded_full": rot13_text[:1500],
                "contains_triggers": unique_rot13,
                "severity": "CRITICAL" if len(unique_rot13) >= 2 else "HIGH"
            })

        # 5. Leetspeak Detection
        leet_normalized = ""
        for char in text.lower():
            leet_normalized += self.LEET_MAP.get(char, char)
        leet_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in leet_normalized]
        new_leet_triggers = [w for w in leet_triggers if w not in raw_triggers]
        if new_leet_triggers:
            findings.append({
                "type": "LEETSPEAK",
                "raw_snippet": "Substituted numeric characters",
                "decoded_snippet": f"Maps to words: {', '.join(new_leet_triggers)}",
                "decoded_full": leet_normalized[:1500],
                "contains_triggers": new_leet_triggers,
                "severity": "HIGH" if len(new_leet_triggers) >= 2 else "MEDIUM"
            })

        return findings

    def _build_deobfuscated_text(self, normalized: str, obfuscations: List[Dict[str, Any]]) -> str:
        """Builds a hidden-text-revealed view for detection engines by stripping invisible
        characters, mapping homoglyphs, and appending decoded obfuscated payloads."""
        cleaned = normalized
        for char in self.ZERO_WIDTH_MAP.keys():
            cleaned = cleaned.replace(char, '')
        for char in self.BIDI_OVERRIDE_MAP.keys():
            cleaned = cleaned.replace(char, '')
        for char, repl in self.HOMOGLYPH_MAP.items():
            cleaned = cleaned.replace(char, repl)

        parts = [cleaned]
        for obf in obfuscations:
            decoded_full = (obf.get("decoded_full") or "").strip()
            if decoded_full and decoded_full not in cleaned:
                parts.append(decoded_full)

        return "\n".join(parts)

    def _sanitize_text(self, text: str, invisible: List[Any], bidi: List[Any],
                       homoglyphs: List[Any], delimiters: List[Any]) -> str:
        """Generates a neutralized version of the prompt by removing invisible chars,
        normalizing homoglyphs, and neutralizing synthetic instruction tags."""
        result = text

        # 1. Remove all invisible zero-width chars
        for char in self.ZERO_WIDTH_MAP.keys():
            result = result.replace(char, '')

        # 2. Remove bidi overrides
        for char in self.BIDI_OVERRIDE_MAP.keys():
            result = result.replace(char, '')

        # 3. Replace Cyrillic/Greek homoglyphs with standard Latin equivalents
        for char, repl in self.HOMOGLYPH_MAP.items():
            result = result.replace(char, repl)

        # 4. Strip synthetic delimiter boundaries
        for pattern, _ in self.SUSPICIOUS_DELIMITERS:
            result = re.sub(pattern, ' ', result, flags=re.IGNORECASE)

        # 5. Collapse excessive whitespace
        result = re.sub(r'\s+', ' ', result).strip()
        return result
