"""
Start the Cyber Immune System Central Coordinator server.
"""
import sys
import uvicorn
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import database.patch  # noqa: F401

if __name__ == "__main__":
    print("=" * 70)
    print("  CYBER IMMUNE SYSTEM — Central Coordinator Server")
    print("  Biological Architecture: Scout | Analysis | Memory | Communication | Verification | Repair | Vaccination")
    print("=" * 70)
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=False, log_level="info")
