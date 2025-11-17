"""
SecureAI Framework - Comprehensive AI Agent Security Framework

Based on OWASP Top 10 for LLMs, CSA AI Controls Matrix, CoSAI Principles,
NIST AI RMF, and ISO 42001 standards.
"""

__version__ = "1.0.0"
__author__ = "SecureAI Framework Contributors"

from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.validator import SecurityValidator
from secureai_framework.core.auth import AuthManager

__all__ = [
    "SecureAIAgent",
    "SecurityConfig",
    "SecurityValidator",
    "AuthManager",
]
