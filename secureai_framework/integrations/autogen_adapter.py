"""Secure adapter for AutoGen framework."""

from typing import Optional, Dict, Any, List, Union
import logging

try:
    from autogen import ConversableAgent, GroupChat, GroupChatManager
    AUTOGEN_AVAILABLE = True
except ImportError:
    AUTOGEN_AVAILABLE = False
    ConversableAgent = None
    GroupChat = None
    GroupChatManager = None

from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.core.config import SecurityConfig

logger = logging.getLogger(__name__)


class SecureAutoGenAdapter:
    """
    Secure wrapper for AutoGen agents.

    Adds comprehensive security controls to AutoGen conversable agents.
    """

    def __init__(
        self,
        agent: Optional["ConversableAgent"] = None,
        security_config: Optional[SecurityConfig] = None,
        name: Optional[str] = None
    ):
        """
        Initialize secure AutoGen adapter.

        Args:
            agent: AutoGen ConversableAgent
            security_config: Security configuration
            name: Agent name
        """
        if not AUTOGEN_AVAILABLE:
            raise ImportError("AutoGen not installed. Install with: pip install pyautogen")

        if agent is None:
            raise ValueError("Agent must be provided")

        self.agent = agent
        self.name = name or getattr(agent, 'name', 'autogen-agent')

        # Create secure agent wrapper
        self.secure_agent = SecureAIAgent(
            name=self.name,
            config=security_config,
            agent_callable=self._execute_autogen
        )

        # Store original generate_reply method
        self.original_generate_reply = agent.generate_reply

        # Wrap generate_reply with security
        agent.generate_reply = self._secure_generate_reply

        logger.info(f"Initialized SecureAutoGenAdapter for {self.name}")

    def _execute_autogen(self, prompt: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute AutoGen agent."""

        try:
            # Send message to agent
            messages = context.get("messages", [])
            sender = context.get("sender")

            if not messages:
                messages = [{"content": prompt, "role": "user"}]

            # Generate reply
            reply = self.original_generate_reply(messages=messages, sender=sender)

            return {
                "response": str(reply) if reply else "",
                "status": "success",
                "metadata": {
                    "agent_name": self.name
                }
            }

        except Exception as e:
            logger.error(f"AutoGen execution error: {e}")
            return {
                "response": "",
                "status": "error",
                "error": str(e)
            }

    def _secure_generate_reply(
        self,
        messages: Optional[List[Dict]] = None,
        sender: Optional["ConversableAgent"] = None,
        config: Optional[Any] = None
    ) -> Union[str, Dict, None]:
        """Secure wrapper for generate_reply."""

        # Extract prompt from messages
        if messages:
            last_message = messages[-1]
            prompt = last_message.get("content", "")

            # Get sender info for tracking
            sender_name = getattr(sender, 'name', 'unknown') if sender else 'unknown'

            # Execute with security
            result = self.secure_agent.execute(
                prompt=prompt,
                context={
                    "messages": messages,
                    "sender": sender,
                    "config": config
                },
                user_id=sender_name
            )

            return result["result"].get("response", "")

        # Fallback to original if no messages
        return self.original_generate_reply(messages=messages, sender=sender, config=config)

    def initiate_chat(
        self,
        recipient: "ConversableAgent",
        message: str,
        user_id: Optional[str] = None,
        **kwargs: Any
    ) -> Any:
        """
        Initiate chat with security controls.

        Args:
            recipient: Recipient agent
            message: Initial message
            user_id: User identifier
            **kwargs: Additional arguments

        Returns:
            Chat result
        """
        # Validate message before sending
        result = self.secure_agent.execute(
            prompt=message,
            context={"recipient": recipient, **kwargs},
            user_id=user_id
        )

        # Initiate chat with validated message
        return self.agent.initiate_chat(
            recipient=recipient,
            message=result["result"].get("response", message),
            **kwargs
        )

    def get_security_status(self) -> Dict[str, Any]:
        """Get security status."""
        return self.secure_agent.get_security_status()


class SecureGroupChatManager:
    """Secure wrapper for AutoGen GroupChatManager."""

    def __init__(
        self,
        groupchat: Optional["GroupChat"] = None,
        security_config: Optional[SecurityConfig] = None,
        name: str = "group-chat"
    ):
        """
        Initialize secure GroupChat manager.

        Args:
            groupchat: AutoGen GroupChat
            security_config: Security configuration
            name: Group chat name
        """
        if not AUTOGEN_AVAILABLE:
            raise ImportError("AutoGen not installed. Install with: pip install pyautogen")

        if groupchat is None:
            raise ValueError("GroupChat must be provided")

        self.groupchat = groupchat
        self.name = name
        self.config = security_config or SecurityConfig()

        # Secure each agent in the group
        self.secure_agents: Dict[str, SecureAutoGenAdapter] = {}

        for agent in groupchat.agents:
            agent_name = getattr(agent, 'name', 'unknown')
            self.secure_agents[agent_name] = SecureAutoGenAdapter(
                agent=agent,
                security_config=security_config,
                name=agent_name
            )

        logger.info(f"Initialized SecureGroupChatManager with {len(self.secure_agents)} agents")

    def get_security_status(self) -> Dict[str, Any]:
        """Get security status for all agents."""

        return {
            "group_name": self.name,
            "agent_count": len(self.secure_agents),
            "agents": {
                name: agent.get_security_status()
                for name, agent in self.secure_agents.items()
            }
        }
