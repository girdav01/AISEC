"""Agent-to-Agent (A2A) security module."""

from secureai_framework.a2a.secure_channel import SecureA2AChannel
from secureai_framework.a2a.agent_identity import AgentIdentity
from secureai_framework.a2a.trust import TrustManager

__all__ = [
    "SecureA2AChannel",
    "AgentIdentity",
    "TrustManager",
]
