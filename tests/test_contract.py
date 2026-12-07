import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from invsec.cli import main


class BootstrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads(files("invsec").joinpath("data", "observation-batch.v1.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema, format_checker=FormatChecker())
        path = Path(__file__).resolve().parents[1] / "examples" / "observation-batch.v1.json"
        cls.batch = json.loads(path.read_text())

    def test_fixture(self):
        self.validator.validate(self.batch)

    def test_undeclared_fields_and_false_pass(self):
        for key, value in (("tenant_id", "untrusted"), ("secret", "synthetic"), ("result", "PASS")):
            with self.subTest(key=key):
                batch = deepcopy(self.batch)
                batch["observations"][0][key] = value
                self.assertFalse(self.validator.is_valid(batch))

    def test_partial_inventory_cannot_carry_confirmed_facts(self):
        batch = deepcopy(self.batch)
        batch["observations"][1]["facts"] = {"inventory_coverage": "complete", "target_state": "unmatched"}
        self.assertFalse(self.validator.is_valid(batch))

    def observation(self, control_id, result, reason, facts=None):
        """Build a synthetic observation for the given control, based on the shared fixture."""
        base = deepcopy(self.batch["observations"][0 if control_id == "cf.tls.mode" else 1])
        base.update(control_id=control_id, result=result, reason=reason)
        base.pop("facts", None)
        if facts is not None:
            base["facts"] = facts
        return {**self.batch, "observations": [base]}

    def test_permission_gap_is_unknown_and_never_a_verdict(self):
        for control_id in ("cf.tls.mode", "dns.azure.origin-reference"):
            with self.subTest(control=control_id, case="denied access is accepted as UNKNOWN"):
                self.validator.validate(self.observation(control_id, "UNKNOWN", "ACCESS_DENIED"))
            with self.subTest(control=control_id, case="denied access cannot carry facts"):
                batch = self.observation(control_id, "UNKNOWN", "ACCESS_DENIED", {"observed_mode": "strict"})
                self.assertFalse(self.validator.is_valid(batch))
            for result in ("PASS", "FAIL"):
                with self.subTest(control=control_id, case=f"denied access cannot be {result}"):
                    self.assertFalse(self.validator.is_valid(self.observation(control_id, result, "ACCESS_DENIED")))

    def test_conformance_claim_must_match_the_evidence(self):
        tls = lambda result, observed: self.observation(  # noqa: E731
            "cf.tls.mode", result, "EVALUATED", {"expected_mode": "strict", "observed_mode": observed})
        dns = lambda result, state: self.observation(  # noqa: E731
            "dns.azure.origin-reference", result, "EVALUATED", {"inventory_coverage": "complete", "target_state": state})
        self.validator.validate(tls("PASS", "strict"))
        self.validator.validate(tls("FAIL", "full"))
        self.validator.validate(dns("PASS", "present"))
        self.validator.validate(dns("FAIL", "unmatched"))
        for observed in ("off", "flexible", "full"):
            with self.subTest(claim="TLS PASS", observed=observed):
                self.assertFalse(self.validator.is_valid(tls("PASS", observed)))
        with self.subTest(claim="TLS FAIL", observed="strict"):
            self.assertFalse(self.validator.is_valid(tls("FAIL", "strict")))
        with self.subTest(claim="DNS PASS", state="unmatched"):
            self.assertFalse(self.validator.is_valid(dns("PASS", "unmatched")))
        with self.subTest(claim="DNS FAIL", state="present"):
            self.assertFalse(self.validator.is_valid(dns("FAIL", "present")))

    def test_version_flag_reports_the_installed_package(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertRegex(out.getvalue(), r"^invsec \d+\.\d+")

    def test_topic_ids_are_stable_between_languages(self):
        for lang in ("pt-BR", "en", "es"):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["topics", "--lang", lang]), 0)
            self.assertEqual([line.split("\t")[0] for line in out.getvalue().splitlines()],
                             ["transport-security", "dns-hygiene"])
