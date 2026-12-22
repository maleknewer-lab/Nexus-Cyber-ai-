import pytest


@pytest.fixture(autouse=True)
def nexus_data_dir(tmp_path, monkeypatch):
    """Keep every test away from the real scan history in the home directory."""
    path = tmp_path / "nexus-data"
    monkeypatch.setenv("NEXUS_DATA_DIR", str(path))
    return path
