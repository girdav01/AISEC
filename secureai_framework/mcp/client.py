"""Secure MCP Client implementation."""

from typing import Dict, Any, Optional
import logging
import httpx

from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.validator import SecurityValidator

logger = logging.getLogger(__name__)


class SecureMCPClient:
    """
    Secure Model Context Protocol Client.

    Implements secure communication with MCP servers.
    """

    def __init__(
        self,
        server_url: str,
        auth_token: str,
        config: Optional[SecurityConfig] = None,
        verify_ssl: bool = True
    ):
        """
        Initialize secure MCP client.

        Args:
            server_url: MCP server URL
            auth_token: Authentication token (OAuth 2.1 / JWT)
            config: Security configuration
            verify_ssl: Verify SSL certificates
        """
        self.server_url = server_url.rstrip('/')
        self.auth_token = auth_token
        self.config = config or SecurityConfig()
        self.verify_ssl = verify_ssl

        self.validator = SecurityValidator()
        self.client = httpx.AsyncClient(verify=verify_ssl)

    async def call_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Call a tool on the MCP server.

        Args:
            tool_name: Tool name
            arguments: Tool arguments

        Returns:
            Tool result
        """
        request = {
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        }

        return await self._send_request(request)

    async def read_resource(self, uri: str) -> Dict[str, Any]:
        """
        Read a resource from the MCP server.

        Args:
            uri: Resource URI

        Returns:
            Resource contents
        """
        request = {
            "method": "resources/read",
            "params": {
                "uri": uri
            }
        }

        return await self._send_request(request)

    async def _send_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Send request to MCP server with security."""

        headers = {
            "Authorization": f"Bearer {self.auth_token}",
            "Content-Type": "application/json"
        }

        try:
            response = await self.client.post(
                f"{self.server_url}/mcp",
                json=request,
                headers=headers,
                timeout=self.config.tool_execution.timeout_seconds
            )

            response.raise_for_status()
            return response.json()

        except Exception as e:
            logger.error(f"MCP request failed: {e}")
            raise

    async def close(self) -> None:
        """Close client connection."""
        await self.client.aclose()
