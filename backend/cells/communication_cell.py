"""
Communication Cell — Biological Immune Architecture Module
Role: Encrypted and authenticated threat intelligence exchange, WebSocket
real-time dispatch, agent message distribution, and dashboard event streaming.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from fastapi import WebSocket

from backend.websocket_manager import ConnectionManager

logger = logging.getLogger("cells.communication")

class CommunicationCell:
    """
    Communication Cell handles real-time bidirectional message distribution
    across the collective defense network and to connected SOC consoles.
    """

    def __init__(self, ws_manager: ConnectionManager | None = None):
        self.ws_manager = ws_manager or ConnectionManager()
        # Dashboard UI WebSocket listeners
        self.dashboard_subscribers: List[WebSocket] = []
        self.messages_routed = 0

    async def register_dashboard_client(self, websocket: WebSocket):
        """Accept and register a real-time SOC dashboard UI client."""
        await websocket.accept()
        self.dashboard_subscribers.append(websocket)
        logger.info("Dashboard console connected (%d active UI viewers)", len(self.dashboard_subscribers))

    def unregister_dashboard_client(self, websocket: WebSocket):
        """Remove a disconnected dashboard UI client."""
        if websocket in self.dashboard_subscribers:
            self.dashboard_subscribers.remove(websocket)
            logger.info("Dashboard console disconnected (%d remaining)", len(self.dashboard_subscribers))

    async def broadcast_to_dashboard(self, event_type: str, payload: Dict[str, Any]):
        """Stream live event to all connected dashboard consoles."""
        message = {
            "type": event_type,
            "data": payload
        }
        dead = []
        for ws in self.dashboard_subscribers:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.unregister_dashboard_client(ws)

    async def disseminate_threat_report(self, attack_id: int, threat_descriptor: Dict[str, Any]) -> int:
        """
        Disseminate a newly detected threat to peer agents across the immune network
        for collaborative verification.
        """
        self.messages_routed += 1
        logger.info("Communication Cell broadcasting threat descriptor #%d to peer agents", attack_id)

        # Distribute vote request to all connected agents
        count = await self.ws_manager.broadcast({
            "type": "threat_vote_request",
            "attack_id": attack_id,
            "descriptor": threat_descriptor,
        })

        # Also push notification to Dashboard
        await self.broadcast_to_dashboard("threat_detected", {
            "attack_id": attack_id,
            "descriptor": threat_descriptor,
            "broadcast_to_agents": count
        })
        return count

    async def dispatch_vaccination(self, vaccination_id: int, pattern_data: Dict[str, Any]) -> int:
        """Distribute newly forged digital vaccine to all enrolled agents."""
        self.messages_routed += 1
        count = await self.ws_manager.broadcast({
            "type": "vaccination_update",
            "vaccination_id": vaccination_id,
            "pattern": pattern_data
        })
        await self.broadcast_to_dashboard("vaccination_distributed", {
            "vaccination_id": vaccination_id,
            "agent_count": count
        })
        return count

    async def send_response_command(self, agent_uuid: str, action_data: Dict[str, Any]) -> bool:
        """Transmit approved defensive response command to target agent."""
        success = await self.ws_manager.send_to_agent(agent_uuid, {
            "type": "execute_response",
            "action": action_data
        })
        await self.broadcast_to_dashboard("response_dispatched", {
            "target_agent": agent_uuid,
            "action": action_data,
            "delivered": success
        })
        return success
