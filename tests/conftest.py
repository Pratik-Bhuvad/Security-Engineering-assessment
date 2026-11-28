import pytest

from app.collectors import http

from .fakes import Fake

REAL_GET_JSON = http.get_json


@pytest.fixture(autouse=True)
def fake(monkeypatch):
    """No test touches the network."""
    stub = Fake()
    monkeypatch.setattr(http, "get_json", stub)
    return stub
