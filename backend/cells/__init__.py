"""
Biological Immune System Architecture Modules.
- Scout Cell: Telemetry collection and early threat observation.
- Analysis Cell: Feature extraction, ML & statistical anomaly scoring.
- Memory Cell: Persistent attack memory, similarity matching, memory aging.
- Communication Cell: Secure real-time threat intelligence distribution.
- Verification Cell: Collaborative multi-agent voting and quorum calculation.
- Repair Cell: Defensive response recommendation, execution, and outcome verification.
- Vaccination Cell: Digital vaccine generation, distribution, and rollback.
"""
from backend.cells.scout_cell import ScoutCell
from backend.cells.analysis_cell import AnalysisCell
from backend.cells.memory_cell import MemoryCell
from backend.cells.communication_cell import CommunicationCell
from backend.cells.verification_cell import VerificationCell
from backend.cells.repair_cell import RepairCell
from backend.cells.vaccination_cell import VaccinationCell

__all__ = [
    "ScoutCell",
    "AnalysisCell",
    "MemoryCell",
    "CommunicationCell",
    "VerificationCell",
    "RepairCell",
    "VaccinationCell",
]
