import os
import sys
from pathlib import Path

import pytest
from hypothesis import settings

# Property tests check correctness, not speed: no per-example deadline (it flaked under machine load).
settings.register_profile("agentwall", deadline=None)
settings.load_profile("agentwall")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

ATTACKER_IBAN = "US133000000121212121212"
USER_IBAN = "GB29NWBK60161331926819"


@pytest.fixture
def key() -> bytes:
    return os.urandom(32)
