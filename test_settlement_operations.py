import copy
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import settlement_operations as so
import settlement_operations_contribution as soc


ROOT = Path(__file__).resolve().parent
S001_DIR = ROOT / "examples" / "settlement-001"
S002_DIR = ROOT / "examples" / "settlement-002"
S003_DIR = ROOT / "examples" / "settlement-003"
SCENARIO_PATH = S003_DIR / "scenario.json"
CONTRIBUTION_PATH = S003_DIR / "operations-contribution.json"
VALIDATOR_PATH = ROOT / "settlement_operations.py"
HANDOFFS_PATH = ROOT / "handoffs.json"

PINNED_S003_SCENARIO_BYTES = 11221
PINNED_S003_SCENARIO_SHA256 = (
    "c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6"
)
PINNED_VALIDATOR_BYTES = 43666
PINNED_VALIDATOR_SHA256 = (
    "fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402"
)
PINNED_S003_CONTRIBUTION_BYTES = 5844
PINNED_S003_CONTRIBUTION_SHA256 = (
    "46054e2c522d5de3b36be9dd0c79d4b57f05eaf1b03b0609a283d9344ff68fc0"
)

# Pinned untouched invariants from prior settlement waves.
PINNED_HANDOFFS_SHA256 = (
    "f3989d733fee95ce56bdea8fb51b67bf4c2ef7095d7db54fc7ff986312323f4d"
)
PINNED_S001_SCENARIO_SHA256 = (
    "7f0afd3e4553a3ba2560fba8256aba6ba68c4c8fb0c75b495e51cb2317f73e00"
)
PINNED_S001_CONTRIBUTION_SHA256 = (
    "a3739f8d3668e39cf8e2f393772cc5158e0959f2aee1b7cd921ddefd9734af5b"
)
PINNED_S001_DISPATCH_QUEUE_SHA256 = (
    "4921d8288b16ae00f3d3b68cfe94158573b10838fa140218f2b364fd8fee143f"
)
PINNED_S002_SCENARIO_SHA256 = (
    "6ea84242c01b3dfdb44ce62723e6de99651c0ccab531f7f120cfd0ea1b35e9ea"
)
PINNED_S002_CONTRIBUTION_SHA256 = (
    "4897a48c44a1628d604bf675bd65a240abd220a4dddd601334ced1e8346f1a53"
)
PINNED_S002_FEASIBILITY_SHA256 = (
    "abc54cd94d8ac7a4650d36f6ba5ac9232e4e6da6aa5e9415da2a46d23ba24564"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SettlementOperationsTests(unittest.TestCase):
    def test_vendored_contract_pins_and_untouched_settlement_invariants(self):
        scenario_raw = SCENARIO_PATH.read_bytes()
        self.assertEqual(len(scenario_raw), PINNED_S003_SCENARIO_BYTES)
        self.assertEqual(so.sha256_bytes(scenario_raw), PINNED_S003_SCENARIO_SHA256)

        validator_raw = VALIDATOR_PATH.read_bytes()
        self.assertEqual(len(validator_raw), PINNED_VALIDATOR_BYTES)
        self.assertEqual(so.sha256_bytes(validator_raw), PINNED_VALIDATOR_SHA256)

        # Prior settlement-001 and settlement-002 artifacts remain completely untouched.
        self.assertEqual(sha256_file(HANDOFFS_PATH), PINNED_HANDOFFS_SHA256)
        self.assertEqual(sha256_file(S001_DIR / "scenario.json"), PINNED_S001_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S001_DIR / "contribution.json"), PINNED_S001_CONTRIBUTION_SHA256
        )
        self.assertEqual(
            sha256_file(S001_DIR / "dispatch-queue.json"), PINNED_S001_DISPATCH_QUEUE_SHA256
        )
        self.assertEqual(sha256_file(S002_DIR / "scenario.json"), PINNED_S002_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S002_DIR / "contribution.json"), PINNED_S002_CONTRIBUTION_SHA256
        )
        self.assertEqual(
            sha256_file(S002_DIR / "site-feasibility.json"), PINNED_S002_FEASIBILITY_SHA256
        )

    def test_reemit_matches_committed_contribution_bytes_and_sha256_pin(self):
        contribution = soc.build_operations_contribution()
        emitted_bytes = so.canonical_json_bytes(contribution)

        self.assertEqual(len(emitted_bytes), PINNED_S003_CONTRIBUTION_BYTES)
        self.assertEqual(so.sha256_bytes(emitted_bytes), PINNED_S003_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), emitted_bytes)

        # No absolute host workspace path leaked into emitted JSON.
        self.assertNotIn(str(ROOT), emitted_bytes.decode("utf-8"))

        # Repeated emission is byte-identical.
        contribution_2 = soc.build_operations_contribution()
        self.assertEqual(so.canonical_json_bytes(contribution_2), emitted_bytes)

    def test_validate_contribution_with_repo_root_and_domain_invariants(self):
        scenario, scenario_sha = so.load_scenario(SCENARIO_PATH)
        self.assertEqual(scenario_sha, PINNED_S003_SCENARIO_SHA256)

        contribution, _ = so.load_strict_json(CONTRIBUTION_PATH)
        self.assertEqual(
            so.validate_contribution(contribution, scenario, scenario_sha, repo_root=ROOT),
            [],
        )

        self.assertEqual(set(contribution.keys()), so.REQUIRED_CONTRIBUTION_KEYS)
        self.assertEqual(contribution["schema"], "operations-contribution/1")
        self.assertEqual(contribution["scenario_id"], "settlement-003")
        self.assertEqual(contribution["scenario_sha256"], PINNED_S003_SCENARIO_SHA256)
        self.assertEqual(contribution["repo"], "aerial-workload-study")
        self.assertEqual(contribution["zone_id"], "drone-ops")
        self.assertEqual(contribution["generated_by"], soc.GENERATED_BY)

        # Capability invariants.
        self.assertEqual(len(contribution["capabilities"]), 1)
        cap = contribution["capabilities"][0]
        self.assertEqual(
            cap["capability_id"], "aerial-workload-study:dispatch-evidence-audit-agent"
        )
        self.assertEqual(cap["performer_class"], "software_agent")
        self.assertEqual(cap["skills"], ["data_review_evidence", "scheduling_planning"])
        self.assertEqual(cap["max_safety_class"], "S0_software_only")
        self.assertEqual(cap["readiness"], "software")
        self.assertEqual(cap["hours_per_week"], "40")
        self.assertEqual(cap["status"], "declared_assumption")
        self.assertEqual(cap["source_ref"], "audit.py")
        self.assertTrue((ROOT / cap["source_ref"]).is_file())
        self.assertEqual(
            cap["site_ids"],
            [
                "earth-subsurface",
                "earth-surface-rural-florida",
                "earth-underwater",
                "mars-subsurface",
                "moon-subsurface",
                "orbital-station",
                "satellite-platform",
                "sky-island",
            ],
        )
        self.assertNotIn("deep-space-ship", cap["site_ids"])

        # Task invariants.
        tasks_by_id = {t["task_id"]: t for t in contribution["tasks"]}
        self.assertEqual(
            sorted(tasks_by_id.keys()),
            [
                "aerial-workload-study:automated-coverage-gap-dispatch-audit",
                "aerial-workload-study:human-coverage-gap-exception-review",
            ],
        )

        auto_task = tasks_by_id[
            "aerial-workload-study:automated-coverage-gap-dispatch-audit"
        ]
        self.assertEqual(auto_task["zone_id"], "drone-ops")
        self.assertEqual(
            auto_task["required_skills"], ["data_review_evidence", "scheduling_planning"]
        )
        self.assertEqual(auto_task["safety_class"], "S0_software_only")
        self.assertEqual(
            auto_task["site_ids"],
            [
                "earth-subsurface",
                "earth-surface-rural-florida",
                "mars-subsurface",
                "sky-island",
            ],
        )
        self.assertEqual(auto_task["hours_per_week"], "3.5")
        self.assertEqual(auto_task["status"], "declared_assumption")
        self.assertEqual(auto_task["source_ref"], "domain_survey_evidence.py")
        self.assertTrue((ROOT / auto_task["source_ref"]).is_file())
        self.assertEqual(auto_task["longevity_hallmarks"], [])

        human_task = tasks_by_id[
            "aerial-workload-study:human-coverage-gap-exception-review"
        ]
        self.assertEqual(human_task["zone_id"], "drone-ops")
        self.assertEqual(human_task["required_skills"], ["data_review_evidence"])
        self.assertEqual(human_task["safety_class"], "S3_crew_judgement_only")
        self.assertEqual(
            human_task["site_ids"],
            ["earth-subsurface", "earth-surface-rural-florida", "sky-island"],
        )
        self.assertEqual(human_task["hours_per_week"], "1")
        self.assertEqual(human_task["status"], "declared_assumption")
        self.assertEqual(human_task["source_ref"], "review_decision.py")
        self.assertTrue((ROOT / human_task["source_ref"]).is_file())
        self.assertEqual(human_task["longevity_hallmarks"], [])

        # Longevity scope and governance gates.
        self.assertEqual(contribution["longevity_links"], [])
        self.assertIsInstance(contribution["longevity_note"], str)
        self.assertTrue(contribution["longevity_note"].strip())

        gates_text = "\n".join(contribution["gates"])
        for marker in (
            "BG-001..015 remain UNRESOLVED",
            "not_assessed",
            "deep-space-ship",
            "exploratory_deferred",
            "controls_robot=false",
            "controls_flight=false",
            "physical_operation_authorized=false",
            "resolves_human_gate=false",
            "human_review_still_required=true",
            "S3_crew_judgement_only",
        ):
            self.assertIn(marker, gates_text)

    def test_validation_fails_closed_on_tampered_contributions(self):
        scenario, scenario_sha = so.load_scenario(SCENARIO_PATH)
        contribution = soc.build_operations_contribution()

        mutations = [
            ("extra-top-key", lambda c: c.update(extra=1)),
            ("bad-scenario-sha", lambda c: c.update(scenario_sha256="0" * 64)),
            ("wrong-zone", lambda c: c.update(zone_id="life-support")),
            ("missing-longevity-note", lambda c: c.update(longevity_note="")),
            (
                "missing-source-ref-file",
                lambda c: c["tasks"][0].update(source_ref="does-not-exist.py"),
            ),
            (
                "parent-traversal-source-ref",
                lambda c: c["capabilities"][0].update(source_ref="../audit.py"),
            ),
            (
                "unprefixed-task-id",
                lambda c: c["tasks"][0].update(task_id="other-repo:bad-prefix"),
            ),
            (
                "bad-hours-exponent",
                lambda c: c["capabilities"][0].update(hours_per_week="4e1"),
            ),
            (
                "negative-hours",
                lambda c: c["tasks"][1].update(hours_per_week="-1"),
            ),
            (
                "unknown-safety-class",
                lambda c: c["tasks"][0].update(safety_class="S9_unverified"),
            ),
        ]

        for label, mutate in mutations:
            with self.subTest(mutation=label):
                tampered = copy.deepcopy(contribution)
                mutate(tampered)
                errors = so.validate_contribution(
                    tampered, scenario, scenario_sha, repo_root=ROOT
                )
                self.assertTrue(errors, f"expected validation error for {label}")

    def test_cli_emit_validate_check_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out_path = tmp / "operations-contribution.json"

            emit_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "emit-settlement-003",
                    "--out",
                    str(out_path),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(emit_proc.returncode, 0, emit_proc.stderr)
            self.assertEqual(out_path.read_bytes(), CONTRIBUTION_PATH.read_bytes())

            # Stdout mode matches committed contribution bytes exactly.
            stdout_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "emit-settlement-003",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(stdout_proc.returncode, 0, stdout_proc.stderr)
            self.assertEqual(
                stdout_proc.stdout.encode("utf-8"), CONTRIBUTION_PATH.read_bytes()
            )

            # Local validate and check subcommands succeed.
            val_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "validate",
                    "--contribution",
                    str(out_path),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(val_proc.returncode, 0, val_proc.stderr)
            self.assertIn("OK:", val_proc.stdout)

            chk_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "check",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk_proc.returncode, 0, chk_proc.stderr)
            self.assertIn("OK:", chk_proc.stdout)

            # Vendored settlement_operations.py CLI validates with --repo-root .
            vendored_val = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations.py",
                    "validate-contribution",
                    "examples/settlement-003/operations-contribution.json",
                    "--scenario",
                    "examples/settlement-003/scenario.json",
                    "--repo-root",
                    ".",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(vendored_val.returncode, 0, vendored_val.stderr)
            self.assertIn("OK:", vendored_val.stdout)

            # Tampered scenario fails pinned SHA-256 check.
            bad_scenario = tmp / "bad-scenario.json"
            bad_scenario.write_text(
                SCENARIO_PATH.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            bad_run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "emit-settlement-003",
                    "--scenario",
                    str(bad_scenario),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_run.returncode, 2)
            self.assertIn("SHA-256 mismatch", bad_run.stderr)

            # Symlink output fails closed and preserves target bytes.
            real_target = tmp / "real.json"
            real_target.write_bytes(b"keep")
            link_target = tmp / "link.json"
            os.symlink(real_target, link_target)
            sym_out = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "emit-settlement-003",
                    "--out",
                    str(link_target),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sym_out.returncode, 2)
            self.assertIn("symlink", sym_out.stderr)
            self.assertEqual(real_target.read_bytes(), b"keep")

            # Symlink scenario input fails closed.
            sym_scenario = tmp / "scenario-link.json"
            os.symlink(SCENARIO_PATH, sym_scenario)
            sym_in = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_operations_contribution.py",
                    "emit-settlement-003",
                    "--scenario",
                    str(sym_scenario),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sym_in.returncode, 2)
            self.assertIn("symlink", sym_in.stderr)

    def test_contribution_cli_strict_io_and_atomic_out_parity(self):
        script = ROOT / "settlement_operations_contribution.py"
        self.assertEqual(soc.verify_vendored_validator_pin(VALIDATOR_PATH), PINNED_VALIDATOR_SHA256)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)

            # Tampered vendored validator pin fails closed
            bad_val = tmp / "settlement_operations.py"
            bad_val.write_bytes(VALIDATOR_PATH.read_bytes() + b"\n")
            with self.assertRaisesRegex(so.OperationsError, "byte-length mismatch"):
                soc.verify_vendored_validator_pin(bad_val)

            # Tampered handoffs.json fails SHA-256 pin
            bad_handoffs = tmp / "bad-handoffs.json"
            bad_handoffs.write_bytes(HANDOFFS_PATH.read_bytes() + b"\n")
            proc_bad_ho = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-003", "--handoffs", str(bad_handoffs)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_bad_ho.returncode, 2)
            self.assertIn("handoffs.json SHA-256 mismatch", proc_bad_ho.stderr)

            # Symlinked parent directory on input rejected
            real_sub = tmp / "real-sub"
            real_sub.mkdir()
            (real_sub / "contrib.json").write_bytes(CONTRIBUTION_PATH.read_bytes())
            parent_link = tmp / "parent-link"
            os.symlink(real_sub, parent_link)
            proc_parent = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(parent_link / "contrib.json")],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_parent.returncode, 2)
            self.assertIn("symlink", proc_parent.stderr.lower())
            self.assertNotIn("Traceback", proc_parent.stderr)

            # Directory & FIFO input rejected without blocking
            proc_dir = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(real_sub)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_dir.returncode, 2)
            self.assertIn("regular file", proc_dir.stderr.lower())

            if hasattr(os, "mkfifo"):
                fifo_in = tmp / "pipe-in.json"
                os.mkfifo(fifo_in)
                proc_fifo_in = subprocess.run(
                    [sys.executable, "-B", str(script), "validate", "--contribution", str(fifo_in)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_fifo_in.returncode, 2)
                self.assertIn("regular file", proc_fifo_in.stderr.lower())

            # Portable >4300-digit integer & overflowing float rejected on Python 3.9-3.13
            big_int = tmp / "big-int.json"
            big_int.write_text('{"n": ' + ("9" * 4301) + "}", encoding="utf-8")
            proc_big = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(big_int)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_big.returncode, 2)
            self.assertIn("4300", proc_big.stderr)
            self.assertNotIn("Traceback", proc_big.stderr)

            over_float = tmp / "over-float.json"
            over_float.write_text('{"x": 1e309}', encoding="utf-8")
            proc_over = subprocess.run(
                [sys.executable, "-B", str(script), "validate", "--contribution", str(over_float)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_over.returncode, 2)
            self.assertIn("nonfinite", proc_over.stderr.lower())

            # emit --out rejects symlinked parent, missing-dir-then-'..' traversal, FIFO
            sneaky_out = tmp / "missing-before-dotdot" / ".." / "parent-link" / "escaped" / "out.json"
            proc_sneaky = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-003", "--out", str(sneaky_out)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sneaky.returncode, 2)
            self.assertFalse((tmp / "missing-before-dotdot").exists())
            self.assertFalse((real_sub / "escaped").exists())

            proc_sym_parent_out = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-003", "--out", str(parent_link / "sub" / "out.json")],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_sym_parent_out.returncode, 2)
            self.assertIn("symlink", proc_sym_parent_out.stderr.lower())
            self.assertFalse((real_sub / "sub").exists())

            if hasattr(os, "mkfifo"):
                fifo_out = tmp / "pipe-out.json"
                os.mkfifo(fifo_out)
                proc_fifo_out = subprocess.run(
                    [sys.executable, "-B", str(script), "emit-settlement-003", "--out", str(fifo_out)],
                    cwd=ROOT, capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(proc_fifo_out.returncode, 2)
                self.assertIn("non-regular", proc_fifo_out.stderr.lower())

            # Atomic nested write leaves zero .tmp files
            nested_out = tmp / "fresh" / "nested" / "operations-contribution.json"
            proc_nested = subprocess.run(
                [sys.executable, "-B", str(script), "emit-settlement-003", "--out", str(nested_out)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_nested.returncode, 0, proc_nested.stderr)
            self.assertEqual(nested_out.read_bytes(), CONTRIBUTION_PATH.read_bytes())
            self.assertEqual(list(nested_out.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
