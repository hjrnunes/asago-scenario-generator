"""Tests for STPA infra YAML output helpers."""

from __future__ import annotations

from pydantic import BaseModel

from asago_scenario_generator.stpa.infra.yaml_io import write_yaml, yaml_text


class _Row(BaseModel):
    row_id: str
    note: str | None = None


class _Table(BaseModel):
    rows: list[_Row]


def _table() -> _Table:
    return _Table(rows=[_Row(row_id="R-1")])


class TestInfraYAML:
    """YAML write helpers."""

    def test_yaml_01_write_yaml_serializes_model(self, tmp_path):
        path = tmp_path / "table.yaml"
        write_yaml(_table(), path)
        assert "R-1" in path.read_text()

    def test_yaml_05_creates_nested_parent_dirs(self, tmp_path):
        path = tmp_path / "nested" / "sub" / "dir" / "output.yaml"
        write_yaml(_table(), path)
        assert path.exists()

    def test_yaml_06_excludes_none_fields_from_yaml(self, tmp_path):
        path = tmp_path / "table.yaml"
        write_yaml(_table(), path)
        assert "note" not in path.read_text()

    def test_yaml_07_yaml_text_keeps_explicit_nulls_on_request(self):
        assert "note: null" in yaml_text(_table(), exclude_none=False)

    def test_yaml_08_yaml_text_is_what_write_yaml_persists(self, tmp_path):
        path = tmp_path / "table.yaml"
        write_yaml(_table(), path)
        assert path.read_text(encoding="utf-8") == yaml_text(_table())
