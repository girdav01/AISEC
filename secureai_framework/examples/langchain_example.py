"""LangChain integration example."""

from langchain.agents import AgentExecutor, create_react_agent
from langchain_core.prompts import PromptTemplate
from langchain.tools import Tool

from secureai_framework.integrations import SecureLangChainAdapter
from secureai_framework import SecurityConfig


def main():
    """LangChain integration example."""

    # Note: This is a simplified example
    # In production, you would use actual LLM and tools

    # 1. Create your LangChain agent (simplified)
    tools = [
        Tool(
            name="Calculator",
            func=lambda x: str(eval(x)),
            description="Useful for math calculations"
        )
    ]

    # Create a simple agent executor
    # (In production, use actual LLM like OpenAI)

    # 2. Create security configuration
    config = SecurityConfig(
        security_level="high",
        enable_all_protections=True
    )

    # 3. Wrap with SecureAI
    # For this example, we'll use the runnable approach
    print("SecureLangChain integration ready")
    print("Note: Complete integration requires actual LLM configuration")

    # Example of how it would work:
    # secure_agent = SecureLangChainAdapter(
    #     agent_executor=your_agent_executor,
    #     security_config=config,
    #     name="secure-langchain-agent"
    # )
    #
    # # Use normally - security is automatic
    # response = secure_agent.run(
    #     "Calculate 15 * 23",
    #     user_id="user123"
    # )
    #
    # print(f"Response: {response}")


if __name__ == "__main__":
    main()
