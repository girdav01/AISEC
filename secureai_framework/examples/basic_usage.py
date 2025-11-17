"""Basic usage example of SecureAI Framework."""

from secureai_framework import SecureAIAgent, SecurityConfig


def main():
    """Basic usage example."""

    # 1. Create security configuration
    config = SecurityConfig(
        security_level="high",
        enable_all_protections=True
    )

    # Configure specific protections
    config.prompt_injection.enabled = True
    config.prompt_injection.sensitivity = "high"
    config.pii_detection.enabled = True
    config.pii_detection.redact = True
    config.rate_limiting.enabled = True
    config.rate_limiting.requests_per_minute = 60

    # 2. Create secure agent
    agent = SecureAIAgent(
        name="my-secure-agent",
        config=config
    )

    # 3. Execute agent with security controls
    try:
        result = agent.execute(
            prompt="What is the capital of France?",
            context={"language": "en"},
            user_id="user123"
        )

        print(f"Result: {result['result']}")
        print(f"Execution ID: {result['execution_id']}")
        print(f"Security checks passed: {result['metadata']['security_checks_passed']}")

    except Exception as e:
        print(f"Error: {e}")

    # 4. Get security status
    status = agent.get_security_status()
    print(f"\nSecurity Status:")
    print(f"  Agent: {status['agent_name']}")
    print(f"  Security Level: {status['config']['security_level']}")
    print(f"  Total Executions: {status['statistics']['total_executions']}")


if __name__ == "__main__":
    main()
