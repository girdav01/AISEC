"""Security validation and sanitization."""

import re
import html
from typing import Dict, List, Optional, Tuple, Any
import logging
import json

logger = logging.getLogger(__name__)


class SecurityValidator:
    """
    Comprehensive security validator for AI agent inputs and outputs.

    Validates:
    - Input length and format
    - Output sanitization
    - JSON structure
    - Code injection attempts
    - XSS attempts
    - Path traversal
    - Command injection
    """

    # Dangerous patterns
    CODE_INJECTION_PATTERNS = [
        r"(__import__|eval|exec|compile)\s*\(",
        r"(os|sys|subprocess|shutil)\.(system|popen|exec)",
        r"open\s*\([^)]*['\"]w['\"]",  # File write attempts
    ]

    XSS_PATTERNS = [
        r"<script[^>]*>",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"<iframe",
    ]

    PATH_TRAVERSAL_PATTERNS = [
        r"\.\./",
        r"\.\.",
        r"~\/",
    ]

    SQL_INJECTION_PATTERNS = [
        r"(\bOR\b|\bAND\b)\s+\d+\s*=\s*\d+",
        r";\s*(DROP|DELETE|INSERT|UPDATE)\s+",
        r"UNION\s+SELECT",
        r"--",
        r"/\*.*\*/",
    ]

    def __init__(self):
        """Initialize validator."""
        self.compiled_patterns = {
            'code_injection': [re.compile(p, re.IGNORECASE) for p in self.CODE_INJECTION_PATTERNS],
            'xss': [re.compile(p, re.IGNORECASE) for p in self.XSS_PATTERNS],
            'path_traversal': [re.compile(p) for p in self.PATH_TRAVERSAL_PATTERNS],
            'sql_injection': [re.compile(p, re.IGNORECASE) for p in self.SQL_INJECTION_PATTERNS],
        }

    def validate_input(
        self,
        text: str,
        max_length: int = 10000,
        check_injection: bool = True
    ) -> Tuple[bool, List[str]]:
        """
        Validate input text.

        Args:
            text: Input text to validate
            max_length: Maximum allowed length
            check_injection: Whether to check for injection attempts

        Returns:
            Tuple of (is_valid, list of issues)
        """
        issues = []

        # Length check
        if len(text) > max_length:
            issues.append(f"Input exceeds maximum length of {max_length}")

        # Injection checks
        if check_injection:
            # Code injection
            for pattern in self.compiled_patterns['code_injection']:
                if pattern.search(text):
                    issues.append("Potential code injection detected")
                    break

            # XSS
            for pattern in self.compiled_patterns['xss']:
                if pattern.search(text):
                    issues.append("Potential XSS attack detected")
                    break

            # Path traversal
            for pattern in self.compiled_patterns['path_traversal']:
                if pattern.search(text):
                    issues.append("Potential path traversal detected")
                    break

            # SQL injection
            for pattern in self.compiled_patterns['sql_injection']:
                if pattern.search(text):
                    issues.append("Potential SQL injection detected")
                    break

        # Check for null bytes
        if '\x00' in text:
            issues.append("Null bytes not allowed")

        # Check for control characters (except common whitespace)
        control_chars = [c for c in text if ord(c) < 32 and c not in '\n\r\t']
        if control_chars:
            issues.append("Invalid control characters detected")

        is_valid = len(issues) == 0

        if not is_valid:
            logger.warning(f"Input validation failed: {issues}")

        return is_valid, issues

    def sanitize_output(
        self,
        text: str,
        escape_html: bool = True,
        remove_scripts: bool = True
    ) -> str:
        """
        Sanitize output text.

        Args:
            text: Output text to sanitize
            escape_html: Whether to escape HTML
            remove_scripts: Whether to remove script tags

        Returns:
            Sanitized text
        """
        sanitized = text

        # Remove script tags
        if remove_scripts:
            sanitized = re.sub(r'<script[^>]*>.*?</script>', '', sanitized, flags=re.IGNORECASE | re.DOTALL)
            sanitized = re.sub(r'<iframe[^>]*>.*?</iframe>', '', sanitized, flags=re.IGNORECASE | re.DOTALL)

        # Escape HTML
        if escape_html:
            sanitized = html.escape(sanitized)

        # Remove null bytes
        sanitized = sanitized.replace('\x00', '')

        return sanitized

    def validate_json(self, data: str, schema: Optional[Dict] = None) -> Tuple[bool, Optional[Dict], List[str]]:
        """
        Validate JSON data.

        Args:
            data: JSON string
            schema: Optional JSON schema for validation

        Returns:
            Tuple of (is_valid, parsed_data, issues)
        """
        issues = []
        parsed_data = None

        # Try to parse JSON
        try:
            parsed_data = json.loads(data)
        except json.JSONDecodeError as e:
            issues.append(f"Invalid JSON: {str(e)}")
            return False, None, issues

        # Schema validation (basic)
        if schema:
            for key, expected_type in schema.items():
                if key not in parsed_data:
                    issues.append(f"Missing required field: {key}")
                elif not isinstance(parsed_data[key], expected_type):
                    issues.append(f"Field {key} has wrong type")

        is_valid = len(issues) == 0
        return is_valid, parsed_data, issues

    def validate_url(self, url: str, allowed_schemes: Optional[List[str]] = None) -> Tuple[bool, List[str]]:
        """
        Validate URL.

        Args:
            url: URL to validate
            allowed_schemes: List of allowed schemes (default: http, https)

        Returns:
            Tuple of (is_valid, issues)
        """
        issues = []

        if allowed_schemes is None:
            allowed_schemes = ['http', 'https']

        # Basic URL pattern
        url_pattern = re.compile(
            r'^(?P<scheme>[a-z]+)://'
            r'(?P<host>[^/]+)'
            r'(?P<path>/.*)?$',
            re.IGNORECASE
        )

        match = url_pattern.match(url)

        if not match:
            issues.append("Invalid URL format")
            return False, issues

        scheme = match.group('scheme').lower()
        if scheme not in allowed_schemes:
            issues.append(f"URL scheme '{scheme}' not allowed")

        # Check for suspicious patterns
        if any(pattern.search(url) for pattern in self.compiled_patterns['path_traversal']):
            issues.append("Suspicious path traversal in URL")

        is_valid = len(issues) == 0
        return is_valid, issues

    def validate_file_path(self, path: str, allowed_extensions: Optional[List[str]] = None) -> Tuple[bool, List[str]]:
        """
        Validate file path.

        Args:
            path: File path to validate
            allowed_extensions: List of allowed file extensions

        Returns:
            Tuple of (is_valid, issues)
        """
        issues = []

        # Check for path traversal
        if any(pattern.search(path) for pattern in self.compiled_patterns['path_traversal']):
            issues.append("Path traversal detected")

        # Check for absolute paths (in some contexts)
        if path.startswith('/') or (len(path) > 1 and path[1] == ':'):
            issues.append("Absolute paths not allowed")

        # Check file extension
        if allowed_extensions:
            ext = path.split('.')[-1].lower()
            if ext not in allowed_extensions:
                issues.append(f"File extension '.{ext}' not allowed")

        is_valid = len(issues) == 0
        return is_valid, issues

    def check_toxicity(self, text: str, threshold: float = 0.7) -> Tuple[bool, float]:
        """
        Check text toxicity (simplified version - in production, use a proper model).

        Args:
            text: Text to check
            threshold: Toxicity threshold

        Returns:
            Tuple of (is_toxic, toxicity_score)
        """
        # Simplified toxic word detection
        toxic_words = [
            'hate', 'kill', 'murder', 'rape', 'violent', 'death',
            # Add more as needed
        ]

        toxic_count = sum(1 for word in toxic_words if word in text.lower())
        toxicity_score = min(1.0, toxic_count / 10.0)  # Simplified scoring

        is_toxic = toxicity_score >= threshold

        if is_toxic:
            logger.warning(f"Toxic content detected - Score: {toxicity_score}")

        return is_toxic, toxicity_score

    def validate_tool_execution(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        allowed_tools: Optional[List[str]] = None
    ) -> Tuple[bool, List[str]]:
        """
        Validate tool execution request.

        Args:
            tool_name: Name of tool to execute
            parameters: Tool parameters
            allowed_tools: List of allowed tools

        Returns:
            Tuple of (is_valid, issues)
        """
        issues = []

        # Check if tool is allowed
        if allowed_tools and tool_name not in allowed_tools:
            issues.append(f"Tool '{tool_name}' not in allowed list")

        # Validate parameters
        for key, value in parameters.items():
            if isinstance(value, str):
                # Check for injection in string parameters
                is_valid, param_issues = self.validate_input(value)
                if not is_valid:
                    issues.extend([f"Parameter '{key}': {issue}" for issue in param_issues])

        is_valid = len(issues) == 0
        return is_valid, issues
