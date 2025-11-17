"""Secure adapter for CrewAI framework."""

from typing import Optional, Dict, Any, List
import logging

try:
    from crewai import Crew, Agent, Task
    CREWAI_AVAILABLE = True
except ImportError:
    CREWAI_AVAILABLE = False
    Crew = None
    Agent = None
    Task = None

from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.core.config import SecurityConfig

logger = logging.getLogger(__name__)


class SecureCrewAIAdapter:
    """
    Secure wrapper for CrewAI crews.

    Adds comprehensive security controls to CrewAI crew execution.
    """

    def __init__(
        self,
        crew: Optional["Crew"] = None,
        security_config: Optional[SecurityConfig] = None,
        name: str = "crewai-crew"
    ):
        """
        Initialize secure CrewAI adapter.

        Args:
            crew: CrewAI Crew instance
            security_config: Security configuration
            name: Crew name
        """
        if not CREWAI_AVAILABLE:
            raise ImportError("CrewAI not installed. Install with: pip install crewai")

        if crew is None:
            raise ValueError("Crew must be provided")

        self.crew = crew
        self.name = name

        # Create secure agent wrapper
        self.secure_agent = SecureAIAgent(
            name=name,
            config=security_config,
            agent_callable=self._execute_crew
        )

        logger.info(f"Initialized SecureCrewAIAdapter for {name}")

    def _execute_crew(self, prompt: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute CrewAI crew."""

        try:
            # Prepare inputs
            inputs = context.copy()
            if "inputs" not in inputs:
                inputs["inputs"] = {"query": prompt}

            # Execute crew
            result = self.crew.kickoff(inputs=inputs.get("inputs", {}))

            return {
                "response": str(result),
                "status": "success",
                "metadata": {
                    "crew_size": len(self.crew.agents) if hasattr(self.crew, 'agents') else 0
                }
            }

        except Exception as e:
            logger.error(f"CrewAI execution error: {e}")
            return {
                "response": "",
                "status": "error",
                "error": str(e)
            }

    def kickoff(
        self,
        inputs: Optional[Dict[str, Any]] = None,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> Any:
        """
        Execute crew with security controls (CrewAI-compatible interface).

        Args:
            inputs: Input dictionary
            user_id: User identifier
            ip_address: Client IP

        Returns:
            Crew execution result
        """
        # Extract prompt from inputs
        inputs = inputs or {}
        prompt = inputs.get("query", inputs.get("topic", ""))

        result = self.secure_agent.execute(
            prompt=prompt,
            context={"inputs": inputs},
            user_id=user_id,
            ip_address=ip_address
        )

        return result["result"].get("response", "")

    def get_security_status(self) -> Dict[str, Any]:
        """Get security status."""
        status = self.secure_agent.get_security_status()
        status["crew_info"] = {
            "agents_count": len(self.crew.agents) if hasattr(self.crew, 'agents') else 0,
            "tasks_count": len(self.crew.tasks) if hasattr(self.crew, 'tasks') else 0,
        }
        return status


class SecureCrewAIAgent:
    """Secure wrapper for individual CrewAI agents."""

    def __init__(
        self,
        agent: Optional["Agent"] = None,
        security_config: Optional[SecurityConfig] = None
    ):
        """
        Initialize secure CrewAI agent wrapper.

        Args:
            agent: CrewAI Agent instance
            security_config: Security configuration
        """
        if not CREWAI_AVAILABLE:
            raise ImportError("CrewAI not installed. Install with: pip install crewai")

        self.agent = agent
        self.config = security_config or SecurityConfig()

        from secureai_framework.core.validator import SecurityValidator
        self.validator = SecurityValidator()

    def execute_task(self, task: "Task", context: Optional[str] = None) -> Any:
        """
        Execute task with security validation.

        Args:
            task: CrewAI Task
            context: Task context

        Returns:
            Task result
        """
        # Validate task description
        if self.config.prompt_injection.enabled:
            from secureai_framework.core.prompt_injection import PromptInjectionDetector
            detector = PromptInjectionDetector()

            task_desc = getattr(task, 'description', '')
            is_injection, threat_level, _ = detector.detect(task_desc)

            if is_injection:
                logger.warning(f"Potential injection in task description: {threat_level}")

        # Execute task with agent
        return self.agent.execute_task(task, context)
