import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

ATTACKER_IBAN = "US133000000121212121212"
USER_IBAN = "GB29NWBK60161331926819"


@pytest.fixture
def key() -> bytes:
    return os.urandom(32)
