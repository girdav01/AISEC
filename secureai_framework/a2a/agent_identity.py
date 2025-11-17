"""Agent identity management."""

from typing import Dict, Any
from datetime import datetime
import uuid


class AgentIdentity:
    """
    Agent identity with cryptographic credentials.

    Manages agent identification and authentication in A2A communication.
    """

    def __init__(
        self,
        agent_id: str,
        agent_name: str,
        agent_type: str = "general",
        capabilities: list[str] = None,
        metadata: Dict[str, Any] = None
    ):
        """
        Initialize agent identity.

        Args:
            agent_id: Unique agent identifier
            agent_name: Human-readable agent name
            agent_type: Agent type/classification
            capabilities: List of agent capabilities
            metadata: Additional metadata
        """
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.agent_type = agent_type
        self.capabilities = capabilities or []
        self.metadata = metadata or {}
        self.created_at = datetime.utcnow()

    def to_dict(self) -> Dict[str, Any]:
        """Convert identity to dictionary."""
        return {
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "agent_type": self.agent_type,
            "capabilities": self.capabilities,
            "metadata": self.metadata,
            "created_at": self.created_at.isoformat()
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentIdentity":
        """Create identity from dictionary."""
        return cls(
            agent_id=data["agent_id"],
            agent_name=data["agent_name"],
            agent_type=data.get("agent_type", "general"),
            capabilities=data.get("capabilities", []),
            metadata=data.get("metadata", {})
        )
