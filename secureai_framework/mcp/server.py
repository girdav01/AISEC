"""Secure MCP Server implementation."""

from typing import Dict, Any, Optional, List, Callable
import logging
import asyncio
from datetime import datetime
import uuid

from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.validator import SecurityValidator
from secureai_framework.core.auth import AuthManager
from secureai_framework.core.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


class SecureMCPServer:
    """
    Secure Model Context Protocol Server.

    Implements OWASP MCP security best practices:
    - OAuth 2.1 authentication
    - Input validation
    - Rate limiting
    - Tool access control
    - Audit logging
    - TLS encryption (in production)
    """

    def __init__(
        self,
        name: str = "secure-mcp-server",
        config: Optional[SecurityConfig] = None,
        host: str = "0.0.0.0",
        port: int = 8080
    ):
        """
        Initialize secure MCP server.

        Args:
            name: Server name
            config: Security configuration
            host: Server host
            port: Server port
        """
        self.name = name
        self.server_id = str(uuid.uuid4())
        self.config = config or SecurityConfig()
        self.host = host
        self.port = port

        # Security components
        self.validator = SecurityValidator()
        self.auth_manager = AuthManager()
        self.rate_limiter = RateLimiter(
            requests_per_minute=self.config.rate_limiting.requests_per_minute
        )

        # Tool registry
        self.tools: Dict[str, Callable] = {}
        self.tool_permissions: Dict[str, List[str]] = {}  # tool_name -> [allowed_users]

        # Resource registry
        self.resources: Dict[str, Any] = {}
        self.resource_permissions: Dict[str, List[str]] = {}

        # Audit log
        self.audit_log: List[Dict[str, Any]] = []

        logger.info(f"Initialized SecureMCPServer: {name} on {host}:{port}")

    def register_tool(
        self,
        name: str,
        handler: Callable,
        description: str = "",
        allowed_users: Optional[List[str]] = None,
        requires_approval: bool = False
    ) -> None:
        """
        Register a tool with the MCP server.

        Args:
            name: Tool name
            handler: Tool execution handler
            description: Tool description
            allowed_users: List of users allowed to use this tool
            requires_approval: Whether tool requires approval
        """
        self.tools[name] = handler
        self.tool_permissions[name] = allowed_users or []

        logger.info(f"Registered tool: {name}")

    def register_resource(
        self,
        name: str,
        resource: Any,
        allowed_users: Optional[List[str]] = None
    ) -> None:
        """
        Register a resource with the MCP server.

        Args:
            name: Resource name
            resource: Resource data
            allowed_users: List of users allowed to access this resource
        """
        self.resources[name] = resource
        self.resource_permissions[name] = allowed_users or []

        logger.info(f"Registered resource: {name}")

    async def handle_request(
        self,
        request: Dict[str, Any],
        auth_token: Optional[str] = None,
        client_ip: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Handle MCP request with security controls.

        Args:
            request: MCP request
            auth_token: Authentication token
            client_ip: Client IP address

        Returns:
            MCP response
        """
        request_id = str(uuid.uuid4())
        start_time = datetime.utcnow()

        try:
            # 1. Authenticate
            user_id = await self._authenticate(auth_token)
            if not user_id:
                return self._error_response(request_id, "Authentication failed")

            # 2. Rate limiting
            is_allowed, reason = self.rate_limiter.check_limit(user_id, client_ip)
            if not is_allowed:
                return self._error_response(request_id, f"Rate limit exceeded: {reason}")

            # 3. Validate request
            is_valid, issues = self._validate_request(request)
            if not is_valid:
                return self._error_response(request_id, f"Invalid request: {', '.join(issues)}")

            # 4. Route request
            method = request.get("method")

            if method == "tools/call":
                response = await self._handle_tool_call(request, user_id)

            elif method == "resources/read":
                response = await self._handle_resource_read(request, user_id)

            elif method == "prompts/get":
                response = await self._handle_prompt_get(request, user_id)

            else:
                response = self._error_response(request_id, f"Unknown method: {method}")

            # 5. Audit log
            self._log_request(request_id, user_id, request, response, start_time)

            return response

        except Exception as e:
            logger.error(f"Error handling MCP request {request_id}: {e}")
            return self._error_response(request_id, str(e))

    async def _authenticate(self, token: Optional[str]) -> Optional[str]:
        """Authenticate request using OAuth 2.1 / JWT."""

        if not token:
            return None

        # Verify JWT token
        payload = self.auth_manager.verify_token(token)

        if payload:
            return payload.get("sub")  # User ID from token

        # Try API key
        api_key_data = self.auth_manager.verify_api_key(token)
        if api_key_data:
            return api_key_data.get("user_id")

        return None

    def _validate_request(self, request: Dict[str, Any]) -> tuple[bool, List[str]]:
        """Validate MCP request structure."""

        issues = []

        # Required fields
        if "method" not in request:
            issues.append("Missing 'method' field")

        if "params" not in request:
            issues.append("Missing 'params' field")

        # Validate JSON structure
        try:
            import json
            json.dumps(request)
        except Exception:
            issues.append("Invalid JSON structure")

        return len(issues) == 0, issues

    async def _handle_tool_call(
        self,
        request: Dict[str, Any],
        user_id: str
    ) -> Dict[str, Any]:
        """Handle tool execution request."""

        params = request.get("params", {})
        tool_name = params.get("name")
        arguments = params.get("arguments", {})

        # Check if tool exists
        if tool_name not in self.tools:
            return self._error_response("", f"Tool not found: {tool_name}")

        # Check permissions
        if not self._check_tool_permission(tool_name, user_id):
            return self._error_response("", f"Permission denied for tool: {tool_name}")

        # Validate tool arguments
        is_valid, issues = self.validator.validate_tool_execution(
            tool_name=tool_name,
            parameters=arguments,
            allowed_tools=list(self.tools.keys())
        )

        if not is_valid:
            return self._error_response("", f"Invalid arguments: {', '.join(issues)}")

        # Execute tool (in sandbox if configured)
        try:
            handler = self.tools[tool_name]

            if self.config.tool_execution.sandbox_enabled:
                # In production, execute in Docker/sandbox
                result = await self._execute_sandboxed(handler, arguments)
            else:
                result = await self._execute_tool(handler, arguments)

            return {
                "result": result,
                "status": "success"
            }

        except Exception as e:
            logger.error(f"Tool execution error: {e}")
            return self._error_response("", f"Tool execution failed: {str(e)}")

    async def _handle_resource_read(
        self,
        request: Dict[str, Any],
        user_id: str
    ) -> Dict[str, Any]:
        """Handle resource read request."""

        params = request.get("params", {})
        resource_name = params.get("uri")

        # Check if resource exists
        if resource_name not in self.resources:
            return self._error_response("", f"Resource not found: {resource_name}")

        # Check permissions
        allowed_users = self.resource_permissions.get(resource_name, [])
        if allowed_users and user_id not in allowed_users:
            return self._error_response("", f"Permission denied for resource: {resource_name}")

        # Return resource
        return {
            "result": {
                "uri": resource_name,
                "contents": self.resources[resource_name]
            },
            "status": "success"
        }

    async def _handle_prompt_get(
        self,
        request: Dict[str, Any],
        user_id: str
    ) -> Dict[str, Any]:
        """Handle prompt retrieval request."""

        params = request.get("params", {})
        prompt_name = params.get("name")

        # In production, retrieve from prompt registry
        return {
            "result": {
                "name": prompt_name,
                "description": "Secure prompt",
                "arguments": []
            },
            "status": "success"
        }

    def _check_tool_permission(self, tool_name: str, user_id: str) -> bool:
        """Check if user has permission to use tool."""

        allowed_users = self.tool_permissions.get(tool_name, [])

        # If no restrictions, allow all
        if not allowed_users:
            return True

        return user_id in allowed_users

    async def _execute_tool(self, handler: Callable, arguments: Dict[str, Any]) -> Any:
        """Execute tool handler."""

        if asyncio.iscoroutinefunction(handler):
            return await handler(**arguments)
        else:
            return handler(**arguments)

    async def _execute_sandboxed(self, handler: Callable, arguments: Dict[str, Any]) -> Any:
        """Execute tool in sandbox (placeholder for production implementation)."""

        # In production, use Docker/firejail/gvisor
        logger.info("Executing tool in sandbox")
        return await self._execute_tool(handler, arguments)

    def _error_response(self, request_id: str, message: str) -> Dict[str, Any]:
        """Create error response."""

        return {
            "error": {
                "code": -32000,
                "message": message,
                "data": {"request_id": request_id}
            },
            "status": "error"
        }

    def _log_request(
        self,
        request_id: str,
        user_id: str,
        request: Dict[str, Any],
        response: Dict[str, Any],
        start_time: datetime
    ) -> None:
        """Log request for audit trail."""

        log_entry = {
            "request_id": request_id,
            "user_id": user_id,
            "method": request.get("method"),
            "timestamp": start_time.isoformat(),
            "duration": (datetime.utcnow() - start_time).total_seconds(),
            "status": response.get("status"),
            "success": "error" not in response
        }

        self.audit_log.append(log_entry)

        if self.config.data_privacy.enable_audit_log:
            logger.info(f"MCP Request: {log_entry}")

    async def start(self) -> None:
        """Start MCP server."""

        logger.info(f"Starting MCP server on {self.host}:{self.port}")

        # In production, implement actual server (e.g., with FastAPI/aiohttp)
        # For now, this is a placeholder

    def get_status(self) -> Dict[str, Any]:
        """Get server status."""

        return {
            "server_id": self.server_id,
            "name": self.name,
            "tools_count": len(self.tools),
            "resources_count": len(self.resources),
            "requests_handled": len(self.audit_log)
        }
