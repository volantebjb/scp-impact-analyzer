from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
CONTROL_TOWER = ROOT / "examples" / "scps" / "control-tower"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def control_tower() -> Path:
    return CONTROL_TOWER
