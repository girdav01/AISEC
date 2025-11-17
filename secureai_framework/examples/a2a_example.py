"""Agent-to-Agent (A2A) communication example."""

from secureai_framework.a2a import SecureA2AChannel, AgentIdentity, TrustManager
import uuid


def main():
    """A2A secure communication example."""

    # 1. Create agent identities
    agent1_id = str(uuid.uuid4())
    agent2_id = str(uuid.uuid4())

    identity1 = AgentIdentity(
        agent_id=agent1_id,
        agent_name="SecurityAgent",
        agent_type="security",
        capabilities=["threat_detection", "incident_response"]
    )

    identity2 = AgentIdentity(
        agent_id=agent2_id,
        agent_name="AnalysisAgent",
        agent_type="analysis",
        capabilities=["data_analysis", "reporting"]
    )

    # 2. Create trust manager
    trust_manager = TrustManager()

    # Establish trust between agents
    trust_manager.add_trusted_agent(
        agent_id=agent2_id,
        agent_name="AnalysisAgent",
        trust_level="high"
    )

    # 3. Create secure channels
    channel1 = SecureA2AChannel(
        agent_id=agent1_id,
        agent_name="SecurityAgent"
    )

    channel2 = SecureA2AChannel(
        agent_id=agent2_id,
        agent_name="AnalysisAgent"
    )

    # 4. Agent 1 sends message to Agent 2
    message = channel1.create_message(
        recipient_id=agent2_id,
        content={
            "type": "security_alert",
            "severity": "high",
            "description": "Potential prompt injection detected",
            "timestamp": "2025-11-17T10:00:00Z"
        },
        message_type="request"
    )

    print("Agent 1 (SecurityAgent) sends message:")
    print(f"  To: {message['recipient_id']}")
    print(f"  Type: {message['type']}")
    print(f"  Content: {message['content']}")
    print(f"  Signature: {message['signature'][:20]}...")

    # 5. Agent 2 receives and verifies message
    is_valid, error = channel2.verify_message(message)

    if is_valid:
        print("\n✓ Message verified successfully")
        print(f"  From: {message['sender_name']}")
        print(f"  Content: {message['content']}")

        # 6. Agent 2 responds
        response = channel2.create_message(
            recipient_id=agent1_id,
            content={
                "status": "acknowledged",
                "action": "analyzing_threat",
                "eta": "5 minutes"
            },
            message_type="response"
        )

        print("\nAgent 2 (AnalysisAgent) responds:")
        print(f"  Status: {response['content']['status']}")

    else:
        print(f"\n✗ Message verification failed: {error}")

    # 7. Check trust
    if trust_manager.is_trusted(agent2_id):
        print(f"\n✓ Agent 2 is trusted (Level: {trust_manager.get_trust_level(agent2_id)})")


if __name__ == "__main__":
    main()
