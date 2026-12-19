import copy
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import cli_hygiene
import sensitivity_sweep as sw


ROOT = Path(__file__).parent
HANDOFFS_PATH = ROOT / "handoffs.json"
S007_AUDIT_PATH = (
    ROOT / "examples" / "settlement-007" / "multiday-recovery-and-16orbit-leo-audit.json"
)


class SensitivitySweepTests(unittest.TestCase):
    def test_default_report_is_deterministic_canonical_and_fail_closed(self):
        report_a = sw.build_sensitivity_report()
        report_b = sw.build_sensitivity_report()
        self.assertEqual(report_a, report_b)
        encoded = json.dumps(report_a, indent=2, sort_keys=True, allow_nan=False)
        self.assertEqual(report_a["schema"], sw.SWEEP_SCHEMA)
        self.assertEqual(report_a["handoffs_sha256"], sw.PINNED_HANDOFFS_SHA256)
        self.assertIs(report_a["synthetic"], True)
        self.assertIs(report_a["controls_robot"], False)
        self.assertIs(report_a["controls_flight"], False)
        self.assertIs(report_a["physical_operation_authorized"], False)
        self.assertIs(report_a["construction_authorized"], False)
        self.assertIs(report_a["site_approved"], False)
        self.assertIs(report_a["resolves_human_gate"], False)
        self.assertIs(report_a["human_review_still_required"], True)
        self.assertIs(report_a["physical_flight_ready"], False)
        self.assertIs(report_a["software_auto_clears_unconfirmed_or_overdue"], False)
        self.assertEqual(report_a["bg_gates_status"], "BG-001..015 UNRESOLVED")
        self.assertNotIn("/" + "workspace/", encoded)

    def test_exact_parity_with_committed_settlement_007_baseline(self):
        report = sw.build_sensitivity_report()
        s007 = json.loads(S007_AUDIT_PATH.read_text(encoding="utf-8"))

        # 3-day carryover sweep at 10 min/item must match settlement-007 exactly.
        row_10 = next(
            r for r in report["s007_three_day_carryover_sweep"] if r["review_minutes_per_item"] == 10
        )
        rec_s007 = s007["multiday_3day_storm_recovery_audit"]
        self.assertEqual(
            row_10["peak_crew_review_minutes_per_day"],
            rec_s007["peak_crew_review_minutes_per_day"],
        )
        self.assertEqual(
            row_10["total_crew_review_minutes_used_72h"],
            rec_s007["total_crew_review_minutes_72h"],
        )
        self.assertEqual(
            row_10["day2_carryover_out_count"],
            rec_s007["day_by_day_recovery"][1]["carryover_out_count"],
        )
        self.assertEqual(
            row_10["day3_carryover_out_count"],
            rec_s007["day_by_day_recovery"][2]["carryover_out_count"],
        )
        self.assertIs(row_10["drains_by_horizon_end"], True)

        # 16-orbit / 0.40 eclipse cell must match settlement-007 LEO audit exactly.
        leo_base = [
            r for r in report["leo_eclipse_matrix"] if r["matches_settlement_007_baseline"]
        ]
        self.assertEqual(len(leo_base), 1)
        cell = leo_base[0]
        leo_s007 = s007["leo_16orbit_schedule_audit"]
        self.assertEqual(cell["orbits_per_day"], leo_s007["leo_orbits_per_day"])
        self.assertEqual(cell["orbit_period_minutes"], leo_s007["leo_orbit_period_minutes"])
        self.assertEqual(cell["sunlit_minutes_per_orbit"], leo_s007["leo_sunlit_minutes_per_orbit"])
        self.assertEqual(cell["eclipse_minutes_per_orbit"], leo_s007["leo_eclipse_minutes_per_orbit"])
        self.assertEqual(cell["fixed_schedule_collision_count"], leo_s007["leo_eclipse_collision_count"])
        self.assertEqual(cell["fixed_schedule_collision_minutes"], 0.0)
        self.assertIs(cell["reschedulable_zero_collision"], True)

    def test_monotonicity_and_boundary_regimes(self):
        report = sw.build_sensitivity_report()
        # Monotonic backlog peak and persistent exceptions vs outage duration at 10 min/item
        by_outage = [
            r for r in report["continuous_outage_matrix"] if r["review_minutes_per_item"] == 10
        ]
        peaks = [r["backlog_peak_items"] for r in by_outage]
        persistent = [r["persistent_s3_items"] for r in by_outage]
        margins = [r["recovery_margin_minutes"] for r in by_outage]
        self.assertEqual(peaks, [4, 10, 16, 22])
        self.assertEqual(persistent, [3, 6, 9, 12])
        self.assertEqual(margins, [30, 0, -30, -60])
        self.assertTrue(all(r["software_auto_clears_persistent_items"] is False for r in by_outage))

        # Monotonic review demand vs review_minutes_per_item at 72h outage
        at_72h = [
            r for r in report["continuous_outage_matrix"] if r["storm_outage_hours"] == 72
        ]
        self.assertEqual([r["required_review_minutes"] for r in at_72h], [45, 90, 135, 180])
        self.assertEqual([r["drains_within_24h"] for r in at_72h], [True, False, False, False])

        # Non-24h-multiple outage durations work cleanly without violating audit.MAX_MINUTE
        odd_report = sw.build_sensitivity_report(
            outage_hours_values=(25, 36, 96),
            review_minutes_values=(10,),
        )
        self.assertEqual(len(odd_report["continuous_outage_matrix"]), 3)
        self.assertTrue(
            all(
                r["software_auto_clears_persistent_items"] is False
                for r in odd_report["continuous_outage_matrix"]
            )
        )

        # High-cadence / deep-eclipse LEO regime flags non-reschedulable sunlit shortfall
        extreme_leo = sw.sweep_leo_eclipse_sensitivity(
            orbits_per_day_values=(24,),
            eclipse_fraction_values=(0.75,),
        )
        self.assertEqual(len(extreme_leo), 1)
        self.assertEqual(extreme_leo[0]["orbit_period_minutes"], 60.0)
        self.assertEqual(extreme_leo[0]["sunlit_minutes_per_orbit"], 15.0)
        self.assertIs(extreme_leo[0]["reschedulable_zero_collision"], False)
        self.assertEqual(extreme_leo[0]["sunlit_margin_minutes_per_orbit"], -10.0)

        # 16 orbits at 0.50 eclipse collides with all 16 fixed routine downlinks [44, 49)
        leo_16_50 = next(
            r
            for r in report["leo_eclipse_matrix"]
            if r["orbits_per_day"] == 16 and r["eclipse_fraction"] == 0.5
        )
        self.assertEqual(leo_16_50["downlink_eclipse_collision_count"], 16)
        self.assertEqual(leo_16_50["fixed_schedule_collision_minutes"], 64.0)

    def test_invalid_parameters_fail_closed(self):
        handoffs_obj = json.loads(HANDOFFS_PATH.read_text(encoding="utf-8"))
        for bad_outage in ([], [23], [97], [24, 24], [True]):
            with self.subTest(bad_outage=bad_outage):
                with self.assertRaises(ValueError):
                    sw.sweep_continuous_storm_outages(handoffs_obj, outage_hours_values=bad_outage)

        for bad_frac in ([], [0.0], [1.0], [-0.1], [math.nan], [math.inf], [0.4, 0.4], [True]):
            with self.subTest(bad_frac=bad_frac):
                with self.assertRaises(ValueError):
                    sw.sweep_leo_eclipse_sensitivity(eclipse_fraction_values=bad_frac)

        with self.assertRaisesRegex(ValueError, "missing required scenario"):
            sw.sweep_continuous_storm_outages(
                {
                    "schema": "synthetic-aerial-handoffs/1",
                    "scenarios": [
                        {
                            "id": "other-scenario",
                            "jobs": [{"id": "j1", "ready_minute": 0, "due_minute": 10}],
                            "handoffs": [],
                        }
                    ],
                }
            )

        with self.assertRaisesRegex(ValueError, "at least one scenario"):
            sw.sweep_continuous_storm_outages({"schema": "synthetic-aerial-handoffs/1", "scenarios": []})

    def test_custom_dependencies_and_delayed_receipts_are_preserved(self):
        # 1. depends_on edges must be preserved so dependency violations stay queued
        deps_doc = json.loads((ROOT / "handoffs-with-dependencies.json").read_text(encoding="utf-8"))
        deps_rows = sw.sweep_continuous_storm_outages(
            deps_doc, outage_hours_values=(24,), review_minutes_values=(10,)
        )
        self.assertEqual(deps_rows[0]["persistent_s3_items"], 3)
        self.assertIs(deps_rows[0]["software_auto_clears_persistent_items"], False)

        deps_carry = sw.sweep_s007_three_day_carryover(deps_doc, review_minutes_values=(10,))
        self.assertEqual(deps_carry[0]["total_persistent_s3_items_72h"], 9)

        # 2. Late completions (> storm_end + 60) and delayed evidence_minute settle before persistent check
        late_doc = copy.deepcopy(json.loads(HANDOFFS_PATH.read_text(encoding="utf-8")))
        late_doc["scenarios"][0]["jobs"][1]["due_minute"] = 140
        late_doc["scenarios"][0]["handoffs"][1]["completed_minute"] = 150
        late_doc["scenarios"][0]["handoffs"][1]["evidence_minute"] = 180
        late_rows = sw.sweep_continuous_storm_outages(
            late_doc, outage_hours_values=(24,), review_minutes_values=(10,)
        )
        self.assertEqual(late_rows[0]["persistent_s3_items"], 3)
        self.assertIs(late_rows[0]["software_auto_clears_persistent_items"], False)

        # 3. Deferred events exceeding audit.MAX_MINUTE fail closed
        overflow_doc = copy.deepcopy(json.loads(HANDOFFS_PATH.read_text(encoding="utf-8")))
        overflow_doc["scenarios"][0]["jobs"][1]["due_minute"] = 5000
        overflow_doc["scenarios"][0]["handoffs"][1]["completed_minute"] = 5000
        with self.assertRaisesRegex(ValueError, "MAX_MINUTE"):
            sw.sweep_continuous_storm_outages(
                overflow_doc, outage_hours_values=(96,), review_minutes_values=(10,)
            )

    def test_cli_write_and_safe_io_leave_settlement_007_untouched(self):
        s007_before = hashlib.sha256(S007_AUDIT_PATH.read_bytes()).hexdigest()
        handoffs_before = hashlib.sha256(HANDOFFS_PATH.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out_path = tmp / "sweep.json"
            run = subprocess.run(
                [sys.executable, "-B", "sensitivity_sweep.py", "--out", str(out_path)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(out_path.read_text(encoding="utf-8"), run.stdout)
            parsed = json.loads(run.stdout)
            self.assertEqual(parsed["schema"], sw.SWEEP_SCHEMA)

            # Refuses existing destination
            again = subprocess.run(
                [sys.executable, "-B", "sensitivity_sweep.py", "--out", str(out_path)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(again.returncode, 2)
            self.assertIn("already exists", again.stderr)

            # Refuses symlink destination
            link = tmp / "link.json"
            os.symlink(out_path, link)
            sym = subprocess.run(
                [sys.executable, "-B", "sensitivity_sweep.py", "--out", str(link)],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym.returncode, 2)
            self.assertIn("regular non-symlink file", sym.stderr)

            # Refuses invalid CLI parameter cleanly with exit code 2
            bad_cli = subprocess.run(
                [sys.executable, "-B", "sensitivity_sweep.py", "--outage-hours", "12"],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(bad_cli.returncode, 2)
            self.assertNotIn("Traceback", bad_cli.stderr)

            # Refuses symlinked parent directory on --out without writing to target
            out_real = tmp / "out-real"
            out_real.mkdir()
            out_parent_link = tmp / "out-parent-link"
            os.symlink(out_real, out_parent_link)
            sym_out_parent = subprocess.run(
                [
                    sys.executable, "-B", "sensitivity_sweep.py",
                    "--out", str(out_parent_link / "sweep.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_out_parent.returncode, 2)
            self.assertIn("symlinked parent", sym_out_parent.stderr)
            self.assertFalse((out_real / "sweep.json").exists())

            # Refuses missing parent directory on --out
            missing_parent = subprocess.run(
                [
                    sys.executable, "-B", "sensitivity_sweep.py",
                    "--out", str(tmp / "no-such-dir" / "sweep.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(missing_parent.returncode, 2)
            self.assertIn("parent directory does not exist", missing_parent.stderr)

            # Refuses symlinked parent directory on --handoffs input
            in_real = tmp / "in-real"
            in_real.mkdir()
            (in_real / "handoffs.json").write_bytes(HANDOFFS_PATH.read_bytes())
            in_parent_link = tmp / "in-parent-link"
            os.symlink(in_real, in_parent_link)
            sym_in_parent = subprocess.run(
                [
                    sys.executable, "-B", "sensitivity_sweep.py",
                    "--handoffs", str(in_parent_link / "handoffs.json"),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(sym_in_parent.returncode, 2)
            self.assertIn("regular file", sym_in_parent.stderr)

            # Refuses >4300-digit integer in --handoffs input across Python 3.9-3.13
            big_int_handoffs = tmp / "big-int-handoffs.json"
            big_int_handoffs.write_text('{"n": ' + ("8" * 4301) + "}", encoding="utf-8")
            big_int_run = subprocess.run(
                [
                    sys.executable, "-B", "sensitivity_sweep.py",
                    "--handoffs", str(big_int_handoffs),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(big_int_run.returncode, 2)
            self.assertIn("4300", big_int_run.stderr)

            # Refuses symlink loop on --handoffs cleanly (exit 2, no Traceback)
            loop_a = tmp / "loop-a.json"
            loop_b = tmp / "loop-b.json"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            loop_run = subprocess.run(
                [
                    sys.executable, "-B", "sensitivity_sweep.py",
                    "--handoffs", str(loop_a),
                ],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
            self.assertEqual(loop_run.returncode, 2)
            self.assertNotIn("Traceback", loop_run.stderr)
            self.assertIn("regular file", loop_run.stderr)

        self.assertEqual(hashlib.sha256(S007_AUDIT_PATH.read_bytes()).hexdigest(), s007_before)
        self.assertEqual(hashlib.sha256(HANDOFFS_PATH.read_bytes()).hexdigest(), handoffs_before)

    def test_cli_preflight_out_redaction_and_stdout_byte_limit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            existing = tmp / "existing.json"
            existing.write_text("{}", encoding="utf-8")
            sym_target = tmp / "sym-out.json"
            os.symlink(tmp / "real-out.json", sym_target)
            real_dir = tmp / "real-dir"
            real_dir.mkdir()
            sym_parent = tmp / "sym-parent"
            os.symlink(real_dir, sym_parent)

            for bad_out in (existing, sym_target, sym_parent / "sweep.json"):
                with self.subTest(bad_out=bad_out.name):
                    err_buf = []
                    with mock.patch(
                        "sensitivity_sweep.build_sensitivity_report",
                        side_effect=AssertionError("should preflight --out before computing"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        with self.assertRaises(SystemExit) as ctx:
                            sw.main(["--out", str(bad_out)])
                    self.assertEqual(ctx.exception.code, 2)
                    stderr_text = "".join(err_buf)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)

            # Host paths in CLI errors and argparse errors are redacted.
            for argv in (
                ["--handoffs", "/" + "home/alice/missing.json"],
                ["--outage-hours", "/" + "home/alice/not-an-int"],
            ):
                with self.subTest(argv=argv):
                    err_buf = []
                    with mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        with self.assertRaises(SystemExit) as ctx:
                            sw.main(argv)
                    self.assertEqual(ctx.exception.code, 2)
                    stderr_text = "".join(err_buf)
                    self.assertNotIn("alice", stderr_text)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text), stderr_text)

            # Stdout enforces MAX_SWEEP_OUTPUT_BYTES even when --out is omitted.
            out_buf = []
            err_buf = []
            with mock.patch.object(sw, "MAX_SWEEP_OUTPUT_BYTES", 64), mock.patch(
                "sys.stdout.write", side_effect=out_buf.append
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                with self.assertRaises(SystemExit) as ctx:
                    sw.main([])
            self.assertEqual(ctx.exception.code, 2)
            self.assertEqual("".join(out_buf), "")
            self.assertIn("output limit", "".join(err_buf))


if __name__ == "__main__":
    unittest.main()
