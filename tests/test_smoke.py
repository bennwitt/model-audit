from importlib.metadata import version

import model_audit


def test_version_matches_package_metadata() -> None:
    assert model_audit.__version__ == version("model-audit")
