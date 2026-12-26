import pytest


@pytest.fixture(autouse=True)
def nexus_data_dir(tmp_path, monkeypatch):
    """Keep every test away from the real scan history in the home directory."""
    path = tmp_path / "nexus-data"
    monkeypatch.setenv("NEXUS_DATA_DIR", str(path))
    return path


@pytest.fixture(autouse=True)
def target_is_up(monkeypatch):
    """The addresses in the tests are made up; the DAST module asks whether they answer."""
    from modules.dast import DastModule
    monkeypatch.setattr(DastModule, "_answers", lambda self, url: True)
