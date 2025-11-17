"""FastAPI-based REST API server."""

from typing import Dict, Any, Optional
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import logging

from secureai_framework.core.agent import SecureAIAgent
from secureai_framework.core.config import SecurityConfig
from secureai_framework.core.auth import AuthManager
from secureai_framework.scanner.project_scanner import ProjectScanner
from secureai_framework.compliance.report_generator import ComplianceReportGenerator

logger = logging.getLogger(__name__)


# Request/Response models
class AgentExecuteRequest(BaseModel):
    prompt: str
    context: Optional[Dict[str, Any]] = None
    user_id: Optional[str] = None


class AgentExecuteResponse(BaseModel):
    execution_id: str
    result: Any
    metadata: Dict[str, Any]


class ScanRequest(BaseModel):
    project_path: str


class ComplianceReportRequest(BaseModel):
    framework: str
    output_format: str = "json"


def create_app() -> FastAPI:
    """Create FastAPI application."""

    app = FastAPI(
        title="SecureAI Framework API",
        description="REST API for AI Agent Security Framework",
        version="1.0.0"
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Global instances
    auth_manager = AuthManager()
    agents: Dict[str, SecureAIAgent] = {}

    # Auth dependency
    async def verify_token(authorization: str = Header(None)) -> str:
        """Verify JWT token."""
        if not authorization:
            raise HTTPException(status_code=401, detail="Missing authorization header")

        try:
            scheme, token = authorization.split()
            if scheme.lower() != "bearer":
                raise HTTPException(status_code=401, detail="Invalid authentication scheme")

            payload = auth_manager.verify_token(token)
            if not payload:
                raise HTTPException(status_code=401, detail="Invalid or expired token")

            return payload.get("sub")

        except Exception as e:
            raise HTTPException(status_code=401, detail=str(e))

    # Routes
    @app.get("/")
    async def root():
        """API root endpoint."""
        return {
            "name": "SecureAI Framework API",
            "version": "1.0.0",
            "status": "online"
        }

    @app.post("/auth/token")
    async def create_token(user_id: str):
        """Create authentication token."""
        token = auth_manager.create_access_token(data={"sub": user_id})
        return {
            "access_token": token,
            "token_type": "bearer"
        }

    @app.post("/agents/create")
    async def create_agent(
        name: str,
        config: Optional[Dict[str, Any]] = None,
        user_id: str = Depends(verify_token)
    ):
        """Create a new secure agent."""
        security_config = SecurityConfig(**config) if config else SecurityConfig()
        agent = SecureAIAgent(name=name, config=security_config)
        agents[agent.agent_id] = agent

        return {
            "agent_id": agent.agent_id,
            "name": agent.name,
            "status": "created"
        }

    @app.post("/agents/{agent_id}/execute", response_model=AgentExecuteResponse)
    async def execute_agent(
        agent_id: str,
        request: AgentExecuteRequest,
        user_id: str = Depends(verify_token)
    ):
        """Execute agent with security controls."""
        if agent_id not in agents:
            raise HTTPException(status_code=404, detail="Agent not found")

        agent = agents[agent_id]

        try:
            result = agent.execute(
                prompt=request.prompt,
                context=request.context,
                user_id=request.user_id or user_id
            )
            return result

        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/agents/{agent_id}/status")
    async def get_agent_status(
        agent_id: str,
        user_id: str = Depends(verify_token)
    ):
        """Get agent security status."""
        if agent_id not in agents:
            raise HTTPException(status_code=404, detail="Agent not found")

        return agents[agent_id].get_security_status()

    @app.post("/scan")
    async def scan_project(
        request: ScanRequest,
        user_id: str = Depends(verify_token)
    ):
        """Run security scan on a project."""
        try:
            scanner = ProjectScanner(request.project_path)
            results = scanner.scan()
            return results

        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/compliance/report")
    async def generate_compliance_report(
        request: ComplianceReportRequest,
        system_config: Optional[Dict[str, Any]] = None,
        user_id: str = Depends(verify_token)
    ):
        """Generate compliance report."""
        try:
            config = system_config or SecurityConfig().model_dump()
            generator = ComplianceReportGenerator(config)
            report = generator.generate_report(
                framework=request.framework,
                output_format=request.output_format
            )
            return {"report": report}

        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/health")
    async def health_check():
        """Health check endpoint."""
        return {"status": "healthy"}

    return app


# CLI entry point
def main():
    """Run API server."""
    import uvicorn
    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
