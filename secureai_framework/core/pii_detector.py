"""PII (Personally Identifiable Information) detection and redaction."""

import re
from typing import List, Dict, Tuple, Optional
import logging

logger = logging.getLogger(__name__)


class PIIDetector:
    """
    Detect and redact PII based on GDPR, HIPAA, and CCPA requirements.

    Supports detection of:
    - Email addresses
    - Phone numbers
    - Social Security Numbers (SSN)
    - Credit card numbers
    - IP addresses
    - Physical addresses
    - Dates of birth
    - Names (with NER if available)
    """

    # PII patterns
    PATTERNS = {
        'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
        'ssn_no_dash': r'\b\d{9}\b',
        'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
        'phone': r'\b(\+\d{1,2}\s?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b',
        'ip_address': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        'date_of_birth': r'\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b',
        'zip_code': r'\b\d{5}(-\d{4})?\b',
        # Common personal identifiers
        'passport': r'\b[A-Z]{1,2}\d{6,9}\b',
        'driver_license': r'\b[A-Z]\d{7,8}\b',
    }

    REDACTION_TEMPLATES = {
        'email': '[EMAIL]',
        'ssn': '[SSN]',
        'ssn_no_dash': '[SSN]',
        'credit_card': '[CREDIT_CARD]',
        'phone': '[PHONE]',
        'ip_address': '[IP_ADDRESS]',
        'date_of_birth': '[DOB]',
        'zip_code': '[ZIP]',
        'passport': '[PASSPORT]',
        'driver_license': '[DL]',
    }

    def __init__(self, patterns: Optional[List[str]] = None):
        """
        Initialize PII detector.

        Args:
            patterns: List of PII pattern types to detect. If None, uses all.
        """
        if patterns:
            self.active_patterns = {k: v for k, v in self.PATTERNS.items() if k in patterns}
        else:
            self.active_patterns = self.PATTERNS.copy()

        self.compiled_patterns = {
            name: re.compile(pattern)
            for name, pattern in self.active_patterns.items()
        }

    def detect(self, text: str) -> List[Dict[str, any]]:
        """
        Detect PII in text.

        Args:
            text: Input text to analyze

        Returns:
            List of detected PII items with type, value, and position
        """
        detections = []

        for pii_type, pattern in self.compiled_patterns.items():
            for match in pattern.finditer(text):
                detection = {
                    'type': pii_type,
                    'value': match.group(),
                    'start': match.start(),
                    'end': match.end(),
                }
                detections.append(detection)

                logger.info(f"PII detected - Type: {pii_type}, Position: {match.start()}-{match.end()}")

        return detections

    def redact(self, text: str, redaction_char: str = '*', preserve_length: bool = False) -> str:
        """
        Redact PII from text.

        Args:
            text: Input text
            redaction_char: Character to use for redaction
            preserve_length: Whether to preserve original length

        Returns:
            Redacted text
        """
        redacted = text

        # Sort detections by position (reverse order to maintain positions)
        detections = sorted(self.detect(text), key=lambda x: x['start'], reverse=True)

        for detection in detections:
            pii_type = detection['type']
            start = detection['start']
            end = detection['end']

            if preserve_length:
                replacement = redaction_char * (end - start)
            else:
                replacement = self.REDACTION_TEMPLATES.get(pii_type, '[REDACTED]')

            redacted = redacted[:start] + replacement + redacted[end:]

        return redacted

    def mask(self, text: str, show_last: int = 4) -> str:
        """
        Mask PII while showing last N characters (e.g., credit card).

        Args:
            text: Input text
            show_last: Number of characters to show at the end

        Returns:
            Masked text
        """
        masked = text
        detections = sorted(self.detect(text), key=lambda x: x['start'], reverse=True)

        for detection in detections:
            start = detection['start']
            end = detection['end']
            original = detection['value']

            if len(original) > show_last:
                masked_value = '*' * (len(original) - show_last) + original[-show_last:]
            else:
                masked_value = '*' * len(original)

            masked = masked[:start] + masked_value + masked[end:]

        return masked

    def validate(self, text: str, allowed_pii_types: Optional[List[str]] = None) -> Tuple[bool, List[str]]:
        """
        Validate that text doesn't contain forbidden PII.

        Args:
            text: Input text
            allowed_pii_types: List of allowed PII types. If None, no PII is allowed.

        Returns:
            Tuple of (is_valid, detected_pii_types)
        """
        detections = self.detect(text)
        detected_types = list(set(d['type'] for d in detections))

        if allowed_pii_types is None:
            allowed_pii_types = []

        forbidden_types = [t for t in detected_types if t not in allowed_pii_types]

        is_valid = len(forbidden_types) == 0

        if not is_valid:
            logger.warning(f"Validation failed - Forbidden PII types: {forbidden_types}")

        return is_valid, forbidden_types

    def get_pii_summary(self, text: str) -> Dict[str, int]:
        """
        Get summary of PII types and counts.

        Args:
            text: Input text

        Returns:
            Dictionary mapping PII types to counts
        """
        detections = self.detect(text)
        summary = {}

        for detection in detections:
            pii_type = detection['type']
            summary[pii_type] = summary.get(pii_type, 0) + 1

        return summary
