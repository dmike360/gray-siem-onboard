"""gray-siem-onboard agent package.

The agent produces PR-shaped integrations under output/integrations/<source>/.
It never deploys, never touches production SIEM, never holds durable credentials.
"""
import copy
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import yaml

__version__ = "0.1.0"

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"
TEMPLATES_DIR = REPO_ROOT / "templates"
DATA_DIR = REPO_ROOT / "data"
OUTPUT_DIR = REPO_ROOT / "output" / "integrations"

# In-memory layer over config/, knowledge/ and fixtures/, used by the interactive
# wizard to onboard from a proposal without writing outside output/ (invariant 2).
_OVERLAY: dict[str, dict] = {"config": {}, "knowledge": {}, "fixtures": {}}


@contextmanager
def overlay(config: dict[str, Any] | None = None, knowledge: dict[str, Any] | None = None,
            fixtures: dict[str, str] | None = None) -> Iterator[None]:
    """Temporarily replace whole config documents, knowledge files or fixture files.

    config:    {"sources_registry": {...}, "env_catalog": {...}}  (full documents)
    knowledge: {"<family>": {...}}                                (full knowledge documents)
    fixtures:  {"fixtures/<file>.jsonl": "<jsonl text>"}          (repo-relative paths)
    """
    saved = {k: dict(v) for k, v in _OVERLAY.items()}
    _OVERLAY["config"].update(config or {})
    _OVERLAY["knowledge"].update(knowledge or {})
    _OVERLAY["fixtures"].update({str((REPO_ROOT / p).resolve()): text for p, text in (fixtures or {}).items()})
    try:
        yield
    finally:
        for k in _OVERLAY:
            _OVERLAY[k] = saved[k]


def overlay_knowledge(family: str) -> dict[str, Any] | None:
    doc = _OVERLAY["knowledge"].get(family)
    return copy.deepcopy(doc) if doc is not None else None


def overlay_fixture(path: Path) -> str | None:
    return _OVERLAY["fixtures"].get(str(Path(path).resolve()))


def load_config(name: str, config_dir: Path | None = None) -> dict[str, Any]:
    """Load config/<name>.yaml (gray_schema, severity_mapping, env_catalog, ...)."""
    if config_dir is None and name in _OVERLAY["config"]:
        return copy.deepcopy(_OVERLAY["config"][name])
    path = Path(config_dir or CONFIG_DIR) / f"{name}.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))
