"""The pinned ``stpa-analysis-v1`` JSON Schema and document loading."""

from __future__ import annotations

import gzip
import hashlib
import json
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SCHEMA_FILENAME = "stpa-analysis-v1.schema.json"
SCHEMA_VERSION = "stpa-analysis-v1"
# Recorded in schema/PIN.txt too; a test keeps both in step with the file.
PINNED_SCHEMA_SHA256 = (
    "cbe9430996f916e2eacc3260015d41be342033b21529f3267c00f7d6698c6b9e"
)


class AnalysisSchemaError(ValueError):
    """The document is not a valid ``stpa-analysis-v1`` document."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        shown = "; ".join(errors[:5])
        more = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        super().__init__(f"analysis does not match {SCHEMA_VERSION}: {shown}{more}")


def schema_bytes() -> bytes:
    return (
        resources.files("asago_scenario_generator.analysis_intake")
        .joinpath("schema", SCHEMA_FILENAME)
        .read_bytes()
    )


def schema_sha256() -> str:
    return hashlib.sha256(schema_bytes()).hexdigest()


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(schema_bytes())
    return Draft202012Validator(schema)


def schema_errors(document: Any) -> list[str]:
    """Return every schema violation as ``path: message``, sorted by path."""
    found = []
    for error in _validator().iter_errors(document):
        path = "/".join(str(part) for part in error.absolute_path) or "<root>"
        found.append(f"{path}: {error.message[:200]}")
    return sorted(found)


def validate_analysis(document: Any) -> None:
    """Raise :class:`AnalysisSchemaError` when the document breaks the schema."""
    errors = schema_errors(document)
    if errors:
        raise AnalysisSchemaError(errors)


def load_analysis(path: Path) -> dict[str, Any]:
    """Read an analysis file (``.json`` or ``.json.gz``) without validating it."""
    raw = path.read_bytes()
    if path.suffix == ".gz":
        raw = gzip.decompress(raw)
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise AnalysisSchemaError(
            [f"<root>: expected an object, got {type(document).__name__}"]
        )
    return document
