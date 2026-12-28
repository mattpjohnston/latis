"""Unit tests for verify-latis JSON comparison helpers."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_PATH = Path(__file__).resolve().parent / "verify-latis"


def _load_verify_latis():
    loader = importlib.machinery.SourceFileLoader("verify_latis_script", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


verify_latis = _load_verify_latis()


class JsonComparisonHelpersTest(unittest.TestCase):
    def test_is_number_rejects_booleans(self) -> None:
        self.assertTrue(verify_latis.is_number(0))
        self.assertTrue(verify_latis.is_number(1))
        self.assertTrue(verify_latis.is_number(-3.5))
        self.assertFalse(verify_latis.is_number(True))
        self.assertFalse(verify_latis.is_number(False))
        self.assertFalse(verify_latis.is_number("1"))
        self.assertFalse(verify_latis.is_number(None))

    def test_bool_and_number_not_equal_both_orders(self) -> None:
        pairs = [
            (True, 1),
            (1, True),
            (True, 1.0),
            (1.0, True),
            (False, 0),
            (0, False),
            (False, 0.0),
            (0.0, False),
        ]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                self.assertFalse(verify_latis.json_values_equal(a, b))

    def test_valid_scalar_equality(self) -> None:
        self.assertTrue(verify_latis.json_values_equal(1, 1))
        self.assertTrue(verify_latis.json_values_equal(1, 1.0))
        self.assertTrue(verify_latis.json_values_equal(0, 0.0))
        self.assertTrue(verify_latis.json_values_equal(True, True))
        self.assertTrue(verify_latis.json_values_equal(False, False))
        self.assertFalse(verify_latis.json_values_equal(True, False))
        self.assertFalse(verify_latis.json_values_equal(1, 2))

    def test_check_json_assertions_operators_both_orders(self) -> None:
        data = {
            "t": True,
            "f": False,
            "one": 1,
            "zero": 0,
            "flt": 1.5,
            "nested_bool_list": [True],
            "nested_int_list": [1],
            "nested_bool_dict": {"a": False},
            "nested_int_dict": {"a": 0},
        }
        # Bool vs number must fail =, >=, <= and pass != in both operand orders.
        must_fail = [
            "t=1",
            "one=true",
            "f=0",
            "zero=false",
            "t=1.0",
            "f=0.0",
            "t>=1",
            "one>=true",
            "t<=1",
            "one<=true",
            "f>=0",
            "zero>=false",
            "f<=0",
            "zero<=false",
            "nested_bool_list=[1]",
            "nested_int_list=[true]",
            'nested_bool_dict={"a":0}',
            'nested_int_dict={"a":false}',
        ]
        for expr in must_fail:
            with self.subTest(must_fail=expr):
                self.assertTrue(verify_latis.check_json_assertions(data, [expr]), f"expected failure for {expr}")

        must_pass = [
            "t=true",
            "f=false",
            "t!=false",
            "t!=1",
            "one!=true",
            "f!=0",
            "zero!=false",
            "one=1",
            "one=1.0",
            "zero=0.0",
            "one>=1",
            "one<=1",
            "flt>=1",
            "flt>=1.5",
            "flt<=2",
            "zero<=0",
            "nested_bool_list=[true]",
            "nested_bool_list!=[1]",
            'nested_bool_dict={"a":false}',
            'nested_bool_dict!={"a":0}',
            "nested_int_list=[1]",
            'nested_int_dict={"a":0}',
        ]
        for expr in must_pass:
            with self.subTest(must_pass=expr):
                self.assertEqual(verify_latis.check_json_assertions(data, [expr]), [], f"expected pass for {expr}")

    def test_deeply_nested_structures_no_recursion_error(self) -> None:
        depth = 1500
        list_a: object = True
        list_b: object = True
        list_num: object = 1
        dict_a: object = False
        dict_b: object = False
        dict_num: object = 0
        for _ in range(depth):
            list_a = [list_a]
            list_b = [list_b]
            list_num = [list_num]
            dict_a = {"k": dict_a}
            dict_b = {"k": dict_b}
            dict_num = {"k": dict_num}

        self.assertTrue(verify_latis.json_values_equal(list_a, list_b))
        self.assertFalse(verify_latis.json_values_equal(list_a, list_num))
        self.assertTrue(verify_latis.json_values_equal(dict_a, dict_b))
        self.assertFalse(verify_latis.json_values_equal(dict_a, dict_num))

    def test_validate_state_fixtures_rejects_legacy_state_with_relaunch_diagnostic(self) -> None:
        legacy_state = {
            "schema": "latis.verify_state/1",
            "fixtures": {
                "repo-app": "/tmp/run/scratch/fixtures/repo-app",
                "repo-waiver": "/tmp/run/scratch/fixtures/repo-waiver",
                "repo-edge": "/tmp/run/scratch/fixtures/repo-edge",
                "configs": "/tmp/run/scratch/configs",
                "fleet_manifest": "/tmp/run/scratch/fleet.json",
            },
        }
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            with self.assertRaises(SystemExit) as ctx:
                verify_latis.validate_state_fixtures(legacy_state, Path("/tmp/run"))
        self.assertEqual(ctx.exception.code, 1)
        payload = json.loads(stdout_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["schema"], "latis.verify_state/1")
        self.assertEqual(payload["action"], "cleanup_and_relaunch")
        self.assertIn("repo-live", payload["missing_fixtures"])
        self.assertIn("cleanup and launch again", payload["error"])

        complete_state = {
            "schema": "latis.verify_state/1",
            "fixtures": {key: f"/tmp/run/{key}" for key in verify_latis.REQUIRED_FIXTURE_KEYS},
        }
        verify_latis.validate_state_fixtures(complete_state, Path("/tmp/run"))


if __name__ == "__main__":
    unittest.main()
