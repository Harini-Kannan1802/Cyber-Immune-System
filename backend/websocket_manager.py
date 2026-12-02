"""
WebSocket connection manager for Cyber Immune System.
Manages real-time bi-directional communication with agents.
"""
import json
import logging
from typing import Any, Dict, Optional

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    """Manages active WebSocket connections keyed by agent_id."""

    def __init__(self):
        # agent_id (str) -> WebSocket
        self.active_connections: Dict[str, WebSocket] = {}

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self, agent_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        # Close any stale connection first
        if agent_id in self.active_connections:
            try:
                await self.active_connections[agent_id].close()
            except Exception:
                pass
        self.active_connections[agent_id] = websocket
        logger.info("Agent %s connected via WebSocket (%d total)", agent_id, len(self.active_connections))

    def disconnect(self, agent_id: str) -> None:
        self.active_connections.pop(agent_id, None)
        logger.info("Agent %s disconnected (%d remaining)", agent_id, len(self.active_connections))

    # ------------------------------------------------------------------
    # Sending helpers
    # ------------------------------------------------------------------

    async def _send(self, websocket: WebSocket, message: Any) -> bool:
        try:
            if isinstance(message, (dict, list)):
                await websocket.send_text(json.dumps(message))
            else:
                await websocket.send_text(str(message))
            return True
        except Exception as exc:
            logger.debug("WebSocket send failed: %s", exc)
            return False

    async def send_to_agent(self, agent_id: str, message: Any) -> bool:
        """Send a message to a specific agent. Returns True if delivered."""
        ws = self.active_connections.get(agent_id)
        if ws is None:
            return False
        success = await self._send(ws, message)
        if not success:
            self.disconnect(agent_id)
        return success

    async def broadcast(self, message: Any) -> int:
        """Broadcast a message to all connected agents. Returns delivery count."""
        dead: list[str] = []
        delivered = 0
        for agent_id, ws in list(self.active_connections.items()):
            if await self._send(ws, message):
                delivered += 1
            else:
                dead.append(agent_id)
        for agent_id in dead:
            self.disconnect(agent_id)
        return delivered

    # ------------------------------------------------------------------
    # Domain-specific broadcasts
    # ------------------------------------------------------------------

    async def broadcast_threat_alert(self, attack_id: str, attack_data: dict) -> int:
        """Notify all agents of a new threat/attack."""
        message = {
            "type": "threat_alert",
            "attack_id": attack_id,
            "data": attack_data,
        }
        return await self.broadcast(message)

    async def broadcast_vaccination_update(self, vaccination_id: str, vaccination_data: dict) -> int:
        """Push vaccination pattern to all agents."""
        message = {
            "type": "vaccination_update",
            "vaccination_id": vaccination_id,
            "data": vaccination_data,
        }
        return await self.broadcast(message)

    async def send_vote_request(self, agent_id: str, attack_id: str, attack_data: dict) -> bool:
        """Ask a specific agent to vote on an attack."""
        message = {
            "type": "vote_request",
            "attack_id": attack_id,
            "data": attack_data,
        }
        return await self.send_to_agent(agent_id, message)

    async def broadcast_vote_request(self, attack_id: str, attack_data: dict) -> int:
        """Ask all agents to vote on an attack."""
        message = {
            "type": "vote_request",
            "attack_id": attack_id,
            "data": attack_data,
        }
        return await self.broadcast(message)

    async def notify_agent_status_change(self, agent_id: str, new_status: str) -> int:
        """Notify all agents that a peer changed status."""
        message = {
            "type": "agent_status_change",
            "agent_id": agent_id,
            "status": new_status,
        }
        return await self.broadcast(message)

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def connected_agent_ids(self) -> list[str]:
        return list(self.active_connections.keys())

    @property
    def connection_count(self) -> int:
        return len(self.active_connections)


# Singleton instance used across the application
manager = ConnectionManager()
