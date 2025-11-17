"""MCP (Model Context Protocol) example."""

import asyncio
from secureai_framework.mcp import SecureMCPServer, SecureMCPClient
from secureai_framework import SecurityConfig


async def main():
    """MCP security example."""

    # 1. Create secure MCP server
    config = SecurityConfig(
        security_level="high",
        enable_all_protections=True
    )

    server = SecureMCPServer(
        name="my-secure-mcp-server",
        config=config,
        host="localhost",
        port=8080
    )

    # 2. Register tools
    def calculator_tool(operation: str, a: float, b: float) -> float:
        """Simple calculator tool."""
        if operation == "add":
            return a + b
        elif operation == "multiply":
            return a * b
        else:
            raise ValueError(f"Unknown operation: {operation}")

    server.register_tool(
        name="calculator",
        handler=calculator_tool,
        description="Perform calculations",
        allowed_users=["user123"],
        requires_approval=False
    )

    # 3. Register resources
    server.register_resource(
        name="config://settings",
        resource={"version": "1.0", "mode": "production"},
        allowed_users=["user123"]
    )

    # 4. Create MCP client
    # Note: In production, use actual auth tokens
    from secureai_framework.core.auth import AuthManager

    auth_manager = AuthManager()
    token = auth_manager.create_access_token(data={"sub": "user123"})

    client = SecureMCPClient(
        server_url="http://localhost:8080",
        auth_token=token,
        config=config
    )

    # 5. Use MCP client
    # result = await client.call_tool(
    #     tool_name="calculator",
    #     arguments={"operation": "add", "a": 5, "b": 3}
    # )
    #
    # print(f"Result: {result}")

    print("MCP server configured with security controls:")
    print(f"  - OAuth 2.1 authentication")
    print(f"  - Tool access control")
    print(f"  - Input validation")
    print(f"  - Rate limiting")
    print(f"  - Audit logging")

    status = server.get_status()
    print(f"\nServer Status: {status}")


if __name__ == "__main__":
    asyncio.run(main())
