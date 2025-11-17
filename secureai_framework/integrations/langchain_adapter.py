"""Secure adapter for LangChain framework."""

from typing import Optional, Dict, Any, List
import logging
from langchain.agents import AgentExecutor
from langchain_core.runnables import Runnable

from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.core.config import SecurityConfig

logger = logging.getLogger(__name__)


class SecureLangChainAdapter:
    """
    Secure wrapper for LangChain agents.

    Adds comprehensive security controls to LangChain AgentExecutor or any Runnable.
    """

    def __init__(
        self,
        agent_executor: Optional[AgentExecutor] = None,
        runnable: Optional[Runnable] = None,
        security_config: Optional[SecurityConfig] = None,
        name: str = "langchain-agent"
    ):
        """
        Initialize secure LangChain adapter.

        Args:
            agent_executor: LangChain AgentExecutor
            runnable: LangChain Runnable (alternative to agent_executor)
            security_config: Security configuration
            name: Agent name
        """
        if not agent_executor and not runnable:
            raise ValueError("Either agent_executor or runnable must be provided")

        self.agent_executor = agent_executor
        self.runnable = runnable
        self.name = name

        # Create secure agent wrapper
        self.secure_agent = SecureAIAgent(
            name=name,
            config=security_config,
            agent_callable=self._execute_langchain
        )

        logger.info(f"Initialized SecureLangChainAdapter for {name}")

    def _execute_langchain(self, prompt: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute LangChain agent."""

        try:
            if self.agent_executor:
                # For AgentExecutor
                result = self.agent_executor.invoke({"input": prompt, **context})

            elif self.runnable:
                # For generic Runnable
                result = self.runnable.invoke({"input": prompt, **context})

            else:
                raise ValueError("No executor or runnable configured")

            return {
                "response": result.get("output", str(result)),
                "status": "success",
                "metadata": result
            }

        except Exception as e:
            logger.error(f"LangChain execution error: {e}")
            return {
                "response": "",
                "status": "error",
                "error": str(e)
            }

    def run(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]] = None,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> str:
        """
        Execute agent with security controls (LangChain-compatible interface).

        Args:
            prompt: User input
            context: Additional context
            user_id: User identifier
            ip_address: Client IP

        Returns:
            Agent response
        """
        result = self.secure_agent.execute(
            prompt=prompt,
            context=context or {},
            user_id=user_id,
            ip_address=ip_address
        )

        return result["result"].get("response", "")

    def invoke(
        self,
        input_dict: Dict[str, Any],
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Invoke agent with LangChain's invoke interface.

        Args:
            input_dict: Input dictionary with 'input' key
            user_id: User identifier
            ip_address: Client IP

        Returns:
            Output dictionary
        """
        prompt = input_dict.get("input", "")
        context = {k: v for k, v in input_dict.items() if k != "input"}

        result = self.secure_agent.execute(
            prompt=prompt,
            context=context,
            user_id=user_id,
            ip_address=ip_address
        )

        return {
            "output": result["result"].get("response", ""),
            "metadata": result["metadata"]
        }

    async def ainvoke(
        self,
        input_dict: Dict[str, Any],
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Async invoke (calls sync version - can be enhanced for true async).

        Args:
            input_dict: Input dictionary
            user_id: User identifier
            ip_address: Client IP

        Returns:
            Output dictionary
        """
        # In production, implement true async execution
        return self.invoke(input_dict, user_id, ip_address)

    def get_security_status(self) -> Dict[str, Any]:
        """Get security status."""
        return self.secure_agent.get_security_status()


class SecureLangChainTool:
    """Secure wrapper for LangChain tools."""

    def __init__(
        self,
        tool: Any,
        security_config: Optional[SecurityConfig] = None,
        allowed_parameters: Optional[List[str]] = None
    ):
        """
        Initialize secure tool wrapper.

        Args:
            tool: LangChain tool
            security_config: Security configuration
            allowed_parameters: List of allowed parameter names
        """
        self.tool = tool
        self.config = security_config or SecurityConfig()
        self.allowed_parameters = allowed_parameters

        from secureai_framework.core.validator import SecurityValidator
        self.validator = SecurityValidator()

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Run tool with security validation."""

        # Validate tool execution
        tool_name = getattr(self.tool, 'name', 'unknown')
        parameters = kwargs

        if self.config.tool_execution.enabled:
            is_valid, issues = self.validator.validate_tool_execution(
                tool_name=tool_name,
                parameters=parameters,
                allowed_tools=self.config.tool_execution.allowed_tools
            )

            if not is_valid:
                logger.error(f"Tool execution validation failed: {issues}")
                raise ValueError(f"Tool execution blocked: {', '.join(issues)}")

        # Execute tool
        return self.tool.run(*args, **kwargs)
