"""Trust management for A2A communication."""

from typing import Dict, Set, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class TrustManager:
    """
    Manage trust relationships between agents.

    Implements trust establishment, verification, and revocation.
    """

    def __init__(self):
        """Initialize trust manager."""
        self.trusted_agents: Dict[str, Dict] = {}
        self.revoked_agents: Set[str] = set()

    def add_trusted_agent(
        self,
        agent_id: str,
        agent_name: str,
        public_key: Optional[str] = None,
        trust_level: str = "medium"
    ) -> None:
        """
        Add an agent to the trust list.

        Args:
            agent_id: Agent identifier
            agent_name: Agent name
            public_key: Agent's public key
            trust_level: Trust level (low, medium, high)
        """
        self.trusted_agents[agent_id] = {
            "name": agent_name,
            "public_key": public_key,
            "trust_level": trust_level,
            "added_at": datetime.utcnow().isoformat()
        }

        logger.info(f"Added trusted agent: {agent_name} ({agent_id})")

    def is_trusted(self, agent_id: str) -> bool:
        """Check if an agent is trusted."""
        return (
            agent_id in self.trusted_agents and
            agent_id not in self.revoked_agents
        )

    def revoke_trust(self, agent_id: str) -> None:
        """Revoke trust for an agent."""
        self.revoked_agents.add(agent_id)
        logger.warning(f"Revoked trust for agent: {agent_id}")

    def get_trust_level(self, agent_id: str) -> Optional[str]:
        """Get trust level for an agent."""
        if agent_id in self.trusted_agents:
            return self.trusted_agents[agent_id]["trust_level"]
        return None

    def get_public_key(self, agent_id: str) -> Optional[str]:
        """Get public key for an agent."""
        if agent_id in self.trusted_agents:
            return self.trusted_agents[agent_id].get("public_key")
        return None
