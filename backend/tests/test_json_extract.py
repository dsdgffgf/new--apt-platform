"""
Test _extract_json — the critical JSON extraction path for Planner and Critic.
"""
import json
import pytest
from agents.graph import _extract_json


class TestExtractJson:
    def test_valid_array(self):
        result = _extract_json('[{"step_id": 1, "tool": "nmap"}]')
        assert isinstance(result, list)
        assert result[0]["tool"] == "nmap"

    def test_valid_object(self):
        result = _extract_json('{"verdict": "success"}')
        assert result == {"verdict": "success"}

    def test_with_whitespace(self):
        result = _extract_json('   \n  [{"a": 1}]   ')
        assert result == [{"a": 1}]

    def test_json_fence(self):
        result = _extract_json('```json\n[{"key": "val"}]\n```')
        assert result == [{"key": "val"}]

    def test_bare_fence(self):
        result = _extract_json('```\n{"foo": "bar"}\n```')
        assert result == {"foo": "bar"}

    def test_fence_with_surrounding_text(self):
        text = "Here is the plan:\n```json\n[1, 2, 3]\n```\nHope this helps."
        assert _extract_json(text) == [1, 2, 3]

    def test_regex_single_object(self):
        """Regex fallback works for a single JSON object in surrounding text."""
        text = 'Output: {"done": true} — end.'
        assert _extract_json(text) == {"done": True}

    def test_nested_objects(self):
        complex_json = [{"step_id": 1, "params": {"target": "10.0.0.1", "ports": "22,80"}}]
        result = _extract_json(json.dumps(complex_json))
        assert result == complex_json

    def test_unicode(self):
        result = _extract_json('["cafe", "用户"]')
        assert len(result) == 2

    # ── Error cases ─────────────────────────────────────────────────────

    def test_empty_string_raises(self):
        with pytest.raises(ValueError):
            _extract_json("")

    def test_plain_text_raises(self):
        with pytest.raises(ValueError, match="Could not extract JSON"):
            _extract_json("just some random text without any json in it")

    def test_broken_json_raises(self):
        with pytest.raises(ValueError):
            _extract_json("[broken, json, no, quotes]")

    def test_unclosed_bracket_falls_through(self):
        """Unclosed bracket → Value Error because regex fallback also fails."""
        with pytest.raises(ValueError):
            _extract_json("[1, 2, 3")

    def test_multiple_bracket_pairs_raises(self):
        """Greedy regex matches '[...] and [...]' as one block → invalid JSON → ValueError."""
        with pytest.raises(ValueError):
            _extract_json("[1] and [2]")
