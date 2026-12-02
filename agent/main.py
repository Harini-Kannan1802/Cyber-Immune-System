"""
CLI entry point to run a real Device Agent.
Usage:
    python -m agent.main --name Device-A --server http://localhost:8000
"""
import argparse
import asyncio
import logging
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import database.patch  # noqa: F401

from agent.agent_service import DeviceAgentService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)

def main():
    parser = argparse.ArgumentParser(description="Cyber Immune System Device Agent")
    parser.add_argument("--name", type=str, help="Hostname / device name override")
    parser.add_argument("--server", type=str, default="http://localhost:8000", help="Coordinator URL")
    parser.add_argument("--config", type=str, help="Custom agent config file path")
    args = parser.parse_args()

    config_path = Path(args.config) if args.config else None
    agent = DeviceAgentService(
        config_path=config_path,
        server_url=args.server,
        hostname_override=args.name
    )

    try:
        asyncio.run(agent.run())
    except KeyboardInterrupt:
        print("\nStopping Device Agent...")
        agent.stop()

if __name__ == "__main__":
    main()
