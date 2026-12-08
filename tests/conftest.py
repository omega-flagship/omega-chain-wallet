"""Owner-only is opt-in through plugin.json. The upstream suites test the operator and member model; test_owner_only
and test_owner_assignments switch the owner-only mode on for their own tests."""
import pytest

from app import program


@pytest.fixture(autouse=True)
def _wallet_mode(request, monkeypatch):
    owner_only = request.node.path.name in ("test_owner_only.py", "test_owner_assignments.py")
    monkeypatch.setattr(program, "OWNER_ONLY", owner_only)
    loaded = getattr(request.module, "program", None)   # test_wallet loads its own copy of app/program.py
    if loaded is not None and loaded is not program:
        monkeypatch.setattr(loaded, "OWNER_ONLY", owner_only)
