"""Security configuration management."""

from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field, field_validator
from enum import Enum
import yaml
import os


class SecurityLevel(str, Enum):
    """Security sensitivity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AuthMethod(str, Enum):
    """Supported authentication methods."""
    API_KEY = "api_key"
    OAUTH2 = "oauth2"
    JWT = "jwt"
    MUTUAL_TLS = "mutual_tls"


class PromptInjectionConfig(BaseModel):
    """Prompt injection detection configuration."""
    enabled: bool = True
    sensitivity: SecurityLevel = SecurityLevel.HIGH
    block_suspicious: bool = True
    log_attempts: bool = True
    patterns: List[str] = Field(default_factory=list)


class PIIDetectionConfig(BaseModel):
    """PII detection and protection configuration."""
    enabled: bool = True
    redact: bool = True
    log_detections: bool = True
    patterns: List[str] = Field(
        default_factory=lambda: ["email", "ssn", "credit_card", "phone", "ip_address"]
    )


class RateLimitConfig(BaseModel):
    """Rate limiting configuration."""
    enabled: bool = True
    requests_per_minute: int = 60
    requests_per_hour: int = 1000
    burst: int = 10
    by_user: bool = True
    by_ip: bool = True


class AuthenticationConfig(BaseModel):
    """Authentication configuration."""
    method: AuthMethod = AuthMethod.JWT
    token_expiry: int = 3600
    refresh_token_expiry: int = 86400
    require_mfa: bool = False
    password_min_length: int = 12
    session_timeout: int = 1800


class OutputValidationConfig(BaseModel):
    """Output validation configuration."""
    enabled: bool = True
    max_length: int = 10000
    sanitize_html: bool = True
    check_toxicity: bool = True
    toxicity_threshold: float = 0.7


class ToolExecutionConfig(BaseModel):
    """Tool/plugin execution security configuration."""
    enabled: bool = True
    sandbox_enabled: bool = True
    allowed_tools: List[str] = Field(default_factory=list)
    require_approval: bool = True
    timeout_seconds: int = 30


class DataPrivacyConfig(BaseModel):
    """Data privacy and protection configuration."""
    encrypt_at_rest: bool = True
    encrypt_in_transit: bool = True
    data_retention_days: int = 90
    enable_audit_log: bool = True
    gdpr_compliant: bool = True


class TelemetryConfig(BaseModel):
    """Telemetry and observability configuration."""
    enabled: bool = True
    exporter: str = "otlp"
    endpoint: str = "http://localhost:4317"
    sample_rate: float = 1.0
    log_level: str = "INFO"


class ComplianceConfig(BaseModel):
    """Compliance framework configuration."""
    frameworks: List[str] = Field(
        default_factory=lambda: ["iso42001", "nist-ai-rmf", "owasp-top10", "csa"]
    )
    auto_report: bool = True
    report_frequency_days: int = 30


class SecurityConfig(BaseModel):
    """Main security configuration."""

    # Core security
    security_level: SecurityLevel = SecurityLevel.HIGH
    enable_all_protections: bool = True

    # Component configs
    prompt_injection: PromptInjectionConfig = Field(default_factory=PromptInjectionConfig)
    pii_detection: PIIDetectionConfig = Field(default_factory=PIIDetectionConfig)
    rate_limiting: RateLimitConfig = Field(default_factory=RateLimitConfig)
    authentication: AuthenticationConfig = Field(default_factory=AuthenticationConfig)
    output_validation: OutputValidationConfig = Field(default_factory=OutputValidationConfig)
    tool_execution: ToolExecutionConfig = Field(default_factory=ToolExecutionConfig)
    data_privacy: DataPrivacyConfig = Field(default_factory=DataPrivacyConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    compliance: ComplianceConfig = Field(default_factory=ComplianceConfig)

    # Additional settings
    debug_mode: bool = False
    fail_safe: bool = True
    human_in_loop: bool = False

    # Custom settings
    custom_settings: Dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: str) -> "SecurityConfig":
        """Load configuration from YAML file."""
        with open(path, 'r') as f:
            data = yaml.safe_load(f)
        return cls(**data)

    @classmethod
    def from_env(cls) -> "SecurityConfig":
        """Load configuration from environment variables."""
        config_path = os.getenv("SECUREAI_CONFIG_PATH")
        if config_path and os.path.exists(config_path):
            return cls.from_yaml(config_path)
        return cls()

    def to_yaml(self, path: str) -> None:
        """Save configuration to YAML file."""
        with open(path, 'w') as f:
            yaml.dump(self.model_dump(), f, default_flow_style=False)

    @field_validator('security_level')
    @classmethod
    def validate_security_level(cls, v: SecurityLevel) -> SecurityLevel:
        """Validate security level."""
        return v


class ConfigManager:
    """Configuration manager for loading and managing security configs."""

    _instance: Optional["ConfigManager"] = None
    _config: Optional[SecurityConfig] = None

    def __new__(cls) -> "ConfigManager":
        """Singleton pattern."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def load_config(self, config: Optional[SecurityConfig] = None) -> SecurityConfig:
        """Load or set configuration."""
        if config:
            self._config = config
        elif self._config is None:
            self._config = SecurityConfig.from_env()
        return self._config

    @property
    def config(self) -> SecurityConfig:
        """Get current configuration."""
        if self._config is None:
            self._config = SecurityConfig.from_env()
        return self._config

    def update_config(self, **kwargs: Any) -> None:
        """Update configuration parameters."""
        if self._config is None:
            self._config = SecurityConfig.from_env()

        for key, value in kwargs.items():
            if hasattr(self._config, key):
                setattr(self._config, key, value)
