"""Main SecureAI Agent implementation."""

from typing import Dict, Any, Optional, List, Callable
import logging
from datetime import datetime
import uuid

from secureai_framework.core.config import SecurityConfig, ConfigManager
from secureai_framework.core.prompt_injection import PromptInjectionDetector, ThreatLevel
from secureai_framework.core.pii_detector import PIIDetector
from secureai_framework.core.rate_limiter import RateLimiter
from secureai_framework.core.validator import SecurityValidator
from secureai_framework.core.auth import AuthManager

logger = logging.getLogger(__name__)


class SecurityViolationError(Exception):
    """Raised when a security violation is detected."""
    pass


class SecureAIAgent:
    """
    Secure AI Agent wrapper with comprehensive security controls.

    Implements OWASP Top 10 for LLMs, NIST AI RMF, and ISO 42001 controls.
    """

    def __init__(
        self,
        name: str,
        config: Optional[SecurityConfig] = None,
        agent_callable: Optional[Callable] = None
    ):
        """
        Initialize secure agent.

        Args:
            name: Agent name
            config: Security configuration
            agent_callable: Underlying agent execution function
        """
        self.name = name
        self.agent_id = str(uuid.uuid4())
        self.config = config or ConfigManager().config
        self.agent_callable = agent_callable

        # Initialize security components
        self.prompt_detector = PromptInjectionDetector(
            sensitivity=self.config.prompt_injection.sensitivity
        )
        self.pii_detector = PIIDetector(
            patterns=self.config.pii_detection.patterns
        )
        self.rate_limiter = RateLimiter(
            requests_per_minute=self.config.rate_limiting.requests_per_minute,
            requests_per_hour=self.config.rate_limiting.requests_per_hour,
            burst=self.config.rate_limiting.burst,
            by_user=self.config.rate_limiting.by_user,
            by_ip=self.config.rate_limiting.by_ip
        )
        self.validator = SecurityValidator()
        self.auth_manager = AuthManager(
            access_token_expire_minutes=self.config.authentication.token_expiry
        )

        # Execution history
        self.execution_history: List[Dict[str, Any]] = []

        logger.info(f"Initialized SecureAI Agent: {name} (ID: {self.agent_id})")

    def execute(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]] = None,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        bypass_security: bool = False
    ) -> Dict[str, Any]:
        """
        Execute agent with security controls.

        Args:
            prompt: User prompt/input
            context: Execution context
            user_id: User identifier
            ip_address: Client IP address
            bypass_security: Bypass security checks (use with caution!)

        Returns:
            Execution result with security metadata

        Raises:
            SecurityViolationError: If security violation detected
        """
        execution_id = str(uuid.uuid4())
        start_time = datetime.utcnow()
        context = context or {}

        logger.info(f"Execution started - ID: {execution_id}, User: {user_id}")

        try:
            # Phase 1: Pre-execution security checks
            if not bypass_security:
                self._pre_execution_checks(prompt, user_id, ip_address)

            # Phase 2: Input processing
            processed_prompt = self._process_input(prompt, bypass_security)

            # Phase 3: Agent execution
            result = self._execute_agent(processed_prompt, context)

            # Phase 4: Output processing
            processed_result = self._process_output(result, bypass_security)

            # Phase 5: Log execution
            execution_record = self._create_execution_record(
                execution_id=execution_id,
                prompt=prompt,
                result=processed_result,
                user_id=user_id,
                ip_address=ip_address,
                start_time=start_time,
                success=True
            )

            self.execution_history.append(execution_record)

            return {
                "execution_id": execution_id,
                "agent_id": self.agent_id,
                "agent_name": self.name,
                "result": processed_result,
                "metadata": {
                    "execution_time": (datetime.utcnow() - start_time).total_seconds(),
                    "security_checks_passed": True,
                    "timestamp": datetime.utcnow().isoformat()
                }
            }

        except SecurityViolationError as e:
            logger.error(f"Security violation in execution {execution_id}: {e}")

            execution_record = self._create_execution_record(
                execution_id=execution_id,
                prompt=prompt,
                result=None,
                user_id=user_id,
                ip_address=ip_address,
                start_time=start_time,
                success=False,
                error=str(e)
            )

            self.execution_history.append(execution_record)
            raise

        except Exception as e:
            logger.error(f"Error in execution {execution_id}: {e}")
            raise

    def _pre_execution_checks(
        self,
        prompt: str,
        user_id: Optional[str],
        ip_address: Optional[str]
    ) -> None:
        """Run pre-execution security checks."""

        # Rate limiting
        if self.config.rate_limiting.enabled:
            is_allowed, reason = self.rate_limiter.check_limit(user_id, ip_address)
            if not is_allowed:
                raise SecurityViolationError(f"Rate limit exceeded: {reason}")

        # Input validation
        is_valid, issues = self.validator.validate_input(prompt)
        if not is_valid:
            raise SecurityViolationError(f"Input validation failed: {', '.join(issues)}")

        # Prompt injection detection
        if self.config.prompt_injection.enabled:
            is_injection, threat_level, patterns = self.prompt_detector.detect(prompt)

            if is_injection and self.config.prompt_injection.block_suspicious:
                if threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                    raise SecurityViolationError(
                        f"Prompt injection detected (Level: {threat_level})"
                    )

        # PII detection
        if self.config.pii_detection.enabled:
            pii_summary = self.pii_detector.get_pii_summary(prompt)
            if pii_summary:
                logger.warning(f"PII detected in input: {pii_summary}")

    def _process_input(self, prompt: str, bypass: bool) -> str:
        """Process and sanitize input."""

        if bypass:
            return prompt

        processed = prompt

        # Sanitize prompt injection attempts
        if self.config.prompt_injection.enabled:
            processed = self.prompt_detector.sanitize(processed)

        # Redact PII if configured
        if self.config.pii_detection.enabled and self.config.pii_detection.redact:
            processed = self.pii_detector.redact(processed)

        return processed

    def _execute_agent(self, prompt: str, context: Dict[str, Any]) -> Any:
        """Execute the underlying agent."""

        if self.agent_callable:
            return self.agent_callable(prompt, context)

        # Default implementation if no agent provided
        return {
            "response": f"Echo: {prompt}",
            "status": "success"
        }

    def _process_output(self, result: Any, bypass: bool) -> Any:
        """Process and sanitize output."""

        if bypass:
            return result

        # If result is a string, sanitize it
        if isinstance(result, str):
            if self.config.output_validation.enabled:
                result = self.validator.sanitize_output(result)

                # Check toxicity
                if self.config.output_validation.check_toxicity:
                    is_toxic, score = self.validator.check_toxicity(
                        result,
                        self.config.output_validation.toxicity_threshold
                    )
                    if is_toxic:
                        logger.warning(f"Toxic output detected: {score}")

        # If result is a dict with a response field
        elif isinstance(result, dict) and 'response' in result:
            if self.config.output_validation.enabled:
                result['response'] = self.validator.sanitize_output(result['response'])

        return result

    def _create_execution_record(
        self,
        execution_id: str,
        prompt: str,
        result: Any,
        user_id: Optional[str],
        ip_address: Optional[str],
        start_time: datetime,
        success: bool,
        error: Optional[str] = None
    ) -> Dict[str, Any]:
        """Create execution record for audit log."""

        return {
            "execution_id": execution_id,
            "agent_id": self.agent_id,
            "agent_name": self.name,
            "user_id": user_id,
            "ip_address": ip_address,
            "timestamp": start_time.isoformat(),
            "execution_time": (datetime.utcnow() - start_time).total_seconds(),
            "prompt_length": len(prompt),
            "success": success,
            "error": error,
            "result_type": type(result).__name__ if result else None
        }

    def get_security_status(self) -> Dict[str, Any]:
        """Get current security status and statistics."""

        return {
            "agent_id": self.agent_id,
            "agent_name": self.name,
            "config": {
                "security_level": self.config.security_level,
                "prompt_injection_enabled": self.config.prompt_injection.enabled,
                "pii_detection_enabled": self.config.pii_detection.enabled,
                "rate_limiting_enabled": self.config.rate_limiting.enabled,
            },
            "statistics": {
                "total_executions": len(self.execution_history),
                "successful_executions": sum(1 for e in self.execution_history if e['success']),
                "failed_executions": sum(1 for e in self.execution_history if not e['success']),
            }
        }

    def reset_security_state(self) -> None:
        """Reset security state (rate limits, history, etc.)."""

        self.rate_limiter = RateLimiter(
            requests_per_minute=self.config.rate_limiting.requests_per_minute,
            requests_per_hour=self.config.rate_limiting.requests_per_hour,
            burst=self.config.rate_limiting.burst
        )

        self.execution_history = []
        logger.info(f"Reset security state for agent {self.name}")
