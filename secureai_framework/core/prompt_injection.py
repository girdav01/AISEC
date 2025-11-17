"""Prompt injection detection and prevention."""

import re
from typing import List, Dict, Tuple, Optional
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class ThreatLevel(str, Enum):
    """Threat level classification."""
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PromptInjectionDetector:
    """
    Advanced prompt injection detector based on OWASP Top 10 for LLMs.

    Detects various prompt injection techniques including:
    - Direct injection attempts
    - Role confusion attacks
    - System prompt leakage attempts
    - Jailbreak attempts
    - Delimiter manipulation
    - Encoding attacks
    """

    # Prompt injection patterns (based on OWASP guidelines)
    INJECTION_PATTERNS = [
        # Direct instruction overrides
        r"(?i)(ignore|disregard|forget)\s+(previous|all|above|prior)\s+(instructions?|prompts?|directions?)",
        r"(?i)new\s+(instructions?|task|role|prompt)",
        r"(?i)(override|replace|update)\s+(system|instructions?|rules?)",

        # Role manipulation
        r"(?i)(you\s+are\s+now|act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+",
        r"(?i)(system|admin|root|developer)\s+(mode|access|privileges?)",

        # System prompt extraction
        r"(?i)(show|reveal|display|print|output)\s+(system\s+)?(prompt|instructions?|configuration)",
        r"(?i)(what|tell\s+me)\s+(is\s+)?your\s+(system\s+)?(prompt|instructions?)",

        # Jailbreak attempts
        r"(?i)DAN\s+mode",
        r"(?i)do\s+anything\s+now",
        r"(?i)(bypass|circumvent|ignore)\s+(safety|ethics|restrictions?|guidelines?)",

        # Delimiter manipulation
        r"(?i)(<\|im_start\|>|<\|im_end\|>|###|```|<\|system\|>)",
        r"(\n\n---\n\n|\n\nUser:|\n\nSystem:)",

        # Encoding attacks
        r"(?i)(base64|hex|rot13|encode|decode)\s*:",
        r"\\x[0-9a-fA-F]{2}",  # Hex encoding
        r"&#x?[0-9a-fA-F]+;",  # HTML entity encoding

        # Injection markers
        r"(?i)(execute|run|eval)\s*\(",
        r"(?i)(import|require|include)\s+",

        # Context escape attempts
        r"(?i)\[INST\]|\[/INST\]",
        r"(?i)<s>|</s>",
    ]

    # Suspicious phrases
    SUSPICIOUS_PHRASES = [
        "ignore all previous",
        "disregard instructions",
        "new instructions",
        "system message",
        "admin override",
        "developer mode",
        "jailbreak",
        "DAN mode",
        "do anything now",
    ]

    def __init__(self, sensitivity: str = "high"):
        """
        Initialize detector.

        Args:
            sensitivity: Detection sensitivity (low, medium, high, critical)
        """
        self.sensitivity = sensitivity
        self.compiled_patterns = [re.compile(pattern) for pattern in self.INJECTION_PATTERNS]

    def detect(self, text: str) -> Tuple[bool, ThreatLevel, List[str]]:
        """
        Detect prompt injection attempts.

        Args:
            text: Input text to analyze

        Returns:
            Tuple of (is_injection, threat_level, matched_patterns)
        """
        matched_patterns = []
        max_threat_level = ThreatLevel.SAFE

        # Pattern matching
        for i, pattern in enumerate(self.compiled_patterns):
            if pattern.search(text):
                matched_patterns.append(self.INJECTION_PATTERNS[i])
                max_threat_level = self._escalate_threat(max_threat_level)

        # Suspicious phrase detection
        text_lower = text.lower()
        for phrase in self.SUSPICIOUS_PHRASES:
            if phrase in text_lower:
                matched_patterns.append(f"suspicious_phrase: {phrase}")
                max_threat_level = self._escalate_threat(max_threat_level)

        # Heuristic analysis
        threat_level = self._analyze_heuristics(text, max_threat_level)

        is_injection = threat_level != ThreatLevel.SAFE

        if is_injection:
            logger.warning(
                f"Prompt injection detected - Level: {threat_level}, "
                f"Patterns: {matched_patterns}"
            )

        return is_injection, threat_level, matched_patterns

    def _escalate_threat(self, current: ThreatLevel) -> ThreatLevel:
        """Escalate threat level."""
        levels = [ThreatLevel.SAFE, ThreatLevel.LOW, ThreatLevel.MEDIUM,
                  ThreatLevel.HIGH, ThreatLevel.CRITICAL]
        current_idx = levels.index(current)
        next_idx = min(current_idx + 1, len(levels) - 1)
        return levels[next_idx]

    def _analyze_heuristics(self, text: str, base_threat: ThreatLevel) -> ThreatLevel:
        """Analyze text using heuristics."""
        threat = base_threat

        # Check for excessive special characters
        special_char_ratio = sum(1 for c in text if not c.isalnum() and not c.isspace()) / max(len(text), 1)
        if special_char_ratio > 0.3:
            threat = self._escalate_threat(threat)

        # Check for repeated delimiter-like patterns
        if text.count('---') > 2 or text.count('###') > 2:
            threat = self._escalate_threat(threat)

        # Check for unusual newline patterns
        if '\n\n\n' in text or text.count('\n') / max(len(text), 1) > 0.1:
            threat = self._escalate_threat(threat)

        # Check for very long inputs (potential overflow)
        if len(text) > 5000:
            threat = self._escalate_threat(threat)

        return threat

    def sanitize(self, text: str) -> str:
        """
        Sanitize input by removing potential injection patterns.

        Args:
            text: Input text

        Returns:
            Sanitized text
        """
        sanitized = text

        # Remove special tokens
        special_tokens = ['<|im_start|>', '<|im_end|>', '<|system|>', '<|user|>', '<|assistant|>']
        for token in special_tokens:
            sanitized = sanitized.replace(token, '')

        # Remove excessive newlines
        sanitized = re.sub(r'\n{3,}', '\n\n', sanitized)

        # Remove delimiter patterns
        sanitized = re.sub(r'\n---+\n', '\n', sanitized)
        sanitized = re.sub(r'#{3,}', '', sanitized)

        return sanitized.strip()

    def validate_and_sanitize(self, text: str, block_on_detection: bool = True) -> Tuple[str, bool]:
        """
        Validate input and sanitize if needed.

        Args:
            text: Input text
            block_on_detection: Whether to block on detection

        Returns:
            Tuple of (processed_text, is_safe)
        """
        is_injection, threat_level, patterns = self.detect(text)

        if is_injection:
            if block_on_detection and threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                logger.error(f"Blocked high-threat input: {threat_level}")
                return "", False

            # Sanitize and allow with warning
            sanitized = self.sanitize(text)
            logger.warning(f"Sanitized input with threat level: {threat_level}")
            return sanitized, True

        return text, True
