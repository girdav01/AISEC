"""CLI tool for SecureAI Framework."""

import argparse
import sys
import json
from pathlib import Path

from secureai_framework.scanner import ProjectScanner
from secureai_framework.compliance import ComplianceReportGenerator
from secureai_framework import SecurityConfig


def cmd_scan(args):
    """Run security scan."""
    print(f"Scanning project: {args.project_path}")

    scanner = ProjectScanner(args.project_path)
    results = scanner.scan()

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"Results saved to: {args.output}")
    else:
        print(json.dumps(results, indent=2))


def cmd_report(args):
    """Generate compliance report."""
    print(f"Generating {args.framework} compliance report...")

    config = SecurityConfig()
    generator = ComplianceReportGenerator(config.model_dump())

    report = generator.generate_report(args.framework, args.format)

    if args.output:
        with open(args.output, 'w') as f:
            f.write(report)
        print(f"Report saved to: {args.output}")
    else:
        print(report)


def cmd_dashboard(args):
    """Launch Streamlit dashboard."""
    print(f"Launching dashboard on port {args.port}...")

    import subprocess
    subprocess.run([
        "streamlit", "run",
        str(Path(__file__).parent / "dashboard" / "app.py"),
        "--server.port", str(args.port)
    ])


def cmd_api(args):
    """Start REST API server."""
    print(f"Starting API server on {args.host}:{args.port}...")

    from secureai_framework.api import create_app
    import uvicorn

    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port)


def cmd_mcp_server(args):
    """Start MCP server."""
    print(f"Starting MCP server on port {args.port}...")
    print("Note: MCP server implementation requires additional setup")


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="SecureAI Framework - AI Agent Security & Compliance"
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Run security scan')
    scan_parser.add_argument('--project-path', default='./', help='Project path to scan')
    scan_parser.add_argument('--output', '-o', help='Output file path')
    scan_parser.set_defaults(func=cmd_scan)

    # Report command
    report_parser = subparsers.add_parser('report', help='Generate compliance report')
    report_parser.add_argument(
        '--framework',
        choices=['iso42001', 'nist-ai-rmf', 'owasp-top10', 'csa'],
        required=True,
        help='Compliance framework'
    )
    report_parser.add_argument(
        '--format',
        choices=['json', 'html', 'pdf'],
        default='json',
        help='Output format'
    )
    report_parser.add_argument('--output', '-o', help='Output file path')
    report_parser.set_defaults(func=cmd_report)

    # Dashboard command
    dashboard_parser = subparsers.add_parser('dashboard', help='Launch Streamlit dashboard')
    dashboard_parser.add_argument('--port', type=int, default=8501, help='Dashboard port')
    dashboard_parser.set_defaults(func=cmd_dashboard)

    # API command
    api_parser = subparsers.add_parser('api', help='Start REST API server')
    api_parser.add_argument('--host', default='0.0.0.0', help='API host')
    api_parser.add_argument('--port', type=int, default=8000, help='API port')
    api_parser.set_defaults(func=cmd_api)

    # MCP server command
    mcp_parser = subparsers.add_parser('mcp-server', help='Start MCP server')
    mcp_parser.add_argument('--port', type=int, default=8080, help='MCP server port')
    mcp_parser.set_defaults(func=cmd_mcp_server)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    try:
        args.func(args)
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
