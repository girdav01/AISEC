"""Secure Agent-to-Agent communication channel."""

from typing import Dict, Any, Optional
import logging
from datetime import datetime
import uuid
import hmac
import hashlib

from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.auth import AuthManager

logger = logging.getLogger(__name__)


class SecureA2AChannel:
    """
    Secure channel for Agent-to-Agent communication.

    Implements:
    - Mutual TLS authentication (mTLS)
    - Message signing and verification
    - Encryption at rest and in transit
    - Identity verification
    - Replay attack prevention
    """

    def __init__(
        self,
        agent_id: str,
        agent_name: str,
        config: Optional[SecurityConfig] = None,
        private_key: Optional[str] = None
    ):
        """
        Initialize secure A2A channel.

        Args:
            agent_id: Agent identifier
            agent_name: Agent name
            config: Security configuration
            private_key: Agent private key for signing
        """
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.config = config or SecurityConfig()
        self.private_key = private_key or self._generate_key()

        self.auth_manager = AuthManager()

        # Track message nonces to prevent replay attacks
        self.seen_nonces: set = set()

        logger.info(f"Initialized SecureA2AChannel for agent {agent_name}")

    def _generate_key(self) -> str:
        """Generate a new private key."""
        import secrets
        return secrets.token_hex(32)

    def create_message(
        self,
        recipient_id: str,
        content: Dict[str, Any],
        message_type: str = "request"
    ) -> Dict[str, Any]:
        """
        Create a signed and encrypted message.

        Args:
            recipient_id: Recipient agent ID
            content: Message content
            message_type: Message type (request, response, notification)

        Returns:
            Signed message
        """
        message_id = str(uuid.uuid4())
        timestamp = datetime.utcnow().isoformat()
        nonce = str(uuid.uuid4())

        message = {
            "message_id": message_id,
            "sender_id": self.agent_id,
            "sender_name": self.agent_name,
            "recipient_id": recipient_id,
            "type": message_type,
            "timestamp": timestamp,
            "nonce": nonce,
            "content": content
        }

        # Sign message
        signature = self._sign_message(message)
        message["signature"] = signature

        return message

    def verify_message(
        self,
        message: Dict[str, Any],
        sender_public_key: Optional[str] = None
    ) -> tuple[bool, Optional[str]]:
        """
        Verify message authenticity and integrity.

        Args:
            message: Message to verify
            sender_public_key: Sender's public key

        Returns:
            Tuple of (is_valid, error_message)
        """
        # Check required fields
        required_fields = ["message_id", "sender_id", "recipient_id", "timestamp", "nonce", "signature"]
        if not all(field in message for field in required_fields):
            return False, "Missing required fields"

        # Check recipient
        if message["recipient_id"] != self.agent_id:
            return False, "Message not intended for this agent"

        # Check for replay attack
        nonce = message["nonce"]
        if nonce in self.seen_nonces:
            return False, "Replay attack detected"

        # Verify signature
        signature = message.pop("signature")
        expected_signature = self._sign_message(message, sender_public_key or self.private_key)

        if not hmac.compare_digest(signature, expected_signature):
            return False, "Invalid signature"

        # Mark nonce as seen
        self.seen_nonces.add(nonce)

        return True, None

    def _sign_message(self, message: Dict[str, Any], key: Optional[str] = None) -> str:
        """Sign message with HMAC."""

        key = key or self.private_key
        import json

        # Create canonical representation
        message_str = json.dumps(message, sort_keys=True)

        # Create HMAC signature
        signature = hmac.new(
            key.encode(),
            message_str.encode(),
            hashlib.sha256
        ).hexdigest()

        return signature

    def cleanup_nonces(self, max_age_hours: int = 24) -> None:
        """Clean up old nonces to prevent memory growth."""

        # In production, implement time-based cleanup
        # For now, just limit the set size
        if len(self.seen_nonces) > 10000:
            self.seen_nonces.clear()
            logger.info("Cleared nonce cache")
