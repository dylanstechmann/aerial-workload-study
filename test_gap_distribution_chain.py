import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import batch_domain_rollup
from domain_survey_evidence import (
    COVERAGE_SCHEMA,
    OCE_HUMANOID_PACKAGES,
    REPORT_SCHEMA,
    TARGET_AGRICULTURE_YARD,
    TARGET_HUMANOID_WORKSPACE,
    TARGET_OCE_HUMANOID,
    attach_domain_provenance,
    build_handoff_queue_document,
    validate_files,
)
import review_decision
from review_decision import DECISION_SCHEMA, REVIEWER, build_review_decision
from survey_evidence import MANIFEST_SCHEMA


ROOT = Path(__file__).parent
EXAMPLES = ROOT / "examples"
HUMANOID_SRC = ROOT.parent / "humanoid-robotics" / "src"
HUMANOID_PKG = HUMANOID_SRC / "humanoid_robotics"

BASELINE_MANIFEST_PATH = EXAMPLES / "survey-evidence.json"
DOMAIN_ADAPTER_PATH = ROOT / "domain_survey_evidence.py"

BASELINE_MANIFEST_SHA256 = (
    "e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973"
)
DOMAIN_ADAPTER_SHA256 = (
    "5d866fb01f977e7d74f68f0c2342aebbe8e1366bdce44af534473a32381c42e6"
)

CLUSTER_EVIDENCE_PATH = EXAMPLES / "gap-cluster-survey-evidence.json"
CLUSTER_COVERAGE_PATH = EXAMPLES / "gap-cluster-survey-coverage.json"
SPREAD_EVIDENCE_PATH = EXAMPLES / "gap-spread-survey-evidence.json"
SPREAD_COVERAGE_PATH = EXAMPLES / "gap-spread-survey-coverage.json"
OCE_HUMANOID_PATH = EXAMPLES / "oce-humanoid-work-packages.json"

CLUSTER_EVIDENCE_SHA256 = (
    "8e1a7d93c2b33570716592b3aa51d5b6cccce7fc74b455b79cebf658b1e4e0d9"
)
CLUSTER_COVERAGE_SHA256 = (
    "ae0b659645cc84030d68ba22775e138fb060412c4b024171b0a2c0a7c6fba6bb"
)
SPREAD_EVIDENCE_SHA256 = (
    "cd92b0bed37caa34e2c9cd0034b44c1769cd50543ff6b0cc993d1f7dad9a9761"
)
SPREAD_COVERAGE_SHA256 = (
    "b7634960e11e7c29a4115c3234378e21ca481f3a2551734032075a3b322494d2"
)
OCE_HUMANOID_SHA256 = (
    "b4b8119c8b09d721f995f27025eee2ca2bbf50a1204f0baa592670a067976c9c"
)

CLUSTER_GPX_SHA256 = (
    "e48584eeb2f36e14e537f976922e56b5b9d517f22753cad34f0b258360ec5fda"
)
SPREAD_GPX_SHA256 = (
    "35d8008ddc0ea45fa601b1d3c5af14c731a5176fdb7f2bc9034cf6e8b595630a"
)

GAP_CASES = (
    {
        "name": "cluster",
        "job_id": "gap-cluster-01",
        "fixture_id": "bunker-corridor-gap-cluster-survey",
        "duration_s": 11.0,
        "evidence_path": CLUSTER_EVIDENCE_PATH,
        "coverage_path": CLUSTER_COVERAGE_PATH,
        "evidence_sha256": CLUSTER_EVIDENCE_SHA256,
        "coverage_sha256": CLUSTER_COVERAGE_SHA256,
        "gpx_sha256": CLUSTER_GPX_SHA256,
    },
    {
        "name": "spread",
        "job_id": "gap-spread-01",
        "fixture_id": "bunker-corridor-gap-spread-survey",
        "duration_s": 12.0,
        "evidence_path": SPREAD_EVIDENCE_PATH,
        "coverage_path": SPREAD_COVERAGE_PATH,
        "evidence_sha256": SPREAD_EVIDENCE_SHA256,
        "coverage_sha256": SPREAD_COVERAGE_SHA256,
        "gpx_sha256": SPREAD_GPX_SHA256,
    },
)


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_bytes(obj):
    return (
        json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")


def canonical_sha256(obj):
    raw = canonical_bytes(obj)
    return raw, hashlib.sha256(raw).hexdigest()


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run_custody_audit_cli(decision_path):
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        f"{HUMANOID_SRC}{os.pathsep}{existing}" if existing else str(HUMANOID_SRC)
    )
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "humanoid_robotics",
            "audit-custody",
            str(decision_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class GapDistributionChainTests(unittest.TestCase):
    def _build_case_chain(self, case):
        report = validate_files(
            case["evidence_path"],
            OCE_HUMANOID_PATH,
            target_mode=TARGET_OCE_HUMANOID,
            expected_manifest_sha256=case["evidence_sha256"],
            expected_target_sha256=OCE_HUMANOID_SHA256,
            coverage_path=case["coverage_path"],
            expected_coverage_sha256=case["coverage_sha256"],
        )
        queue_doc = build_handoff_queue_document(
            report,
            job_id=case["job_id"],
            due_minute=10,
            evidence_minute=25,
        )
        queue_bytes, queue_sha256 = canonical_sha256(queue_doc)
        audited = audit.audit_document(queue_doc, as_of=25)
        decision = build_review_decision(
            queue_doc,
            queue_sha256=queue_sha256,
            job_id=case["job_id"],
            decision="acknowledged_in_simulation",
            as_of=25,
        )
        return report, queue_doc, queue_bytes, queue_sha256, audited, decision

    def test_pinned_baseline_and_example_digests(self):
        self.assertEqual(sha256_file(BASELINE_MANIFEST_PATH), BASELINE_MANIFEST_SHA256)
        self.assertEqual(sha256_file(DOMAIN_ADAPTER_PATH), DOMAIN_ADAPTER_SHA256)
        self.assertEqual(sha256_file(CLUSTER_EVIDENCE_PATH), CLUSTER_EVIDENCE_SHA256)
        self.assertEqual(sha256_file(CLUSTER_COVERAGE_PATH), CLUSTER_COVERAGE_SHA256)
        self.assertEqual(sha256_file(SPREAD_EVIDENCE_PATH), SPREAD_EVIDENCE_SHA256)
        self.assertEqual(sha256_file(SPREAD_COVERAGE_PATH), SPREAD_COVERAGE_SHA256)
        self.assertEqual(sha256_file(OCE_HUMANOID_PATH), OCE_HUMANOID_SHA256)

    def test_shared_aggregate_signature_with_distinct_timing_and_digests(self):
        reports = {}
        for case in GAP_CASES:
            report = validate_files(
                case["evidence_path"],
                OCE_HUMANOID_PATH,
                target_mode=TARGET_OCE_HUMANOID,
                expected_manifest_sha256=case["evidence_sha256"],
                expected_target_sha256=OCE_HUMANOID_SHA256,
                coverage_path=case["coverage_path"],
                expected_coverage_sha256=case["coverage_sha256"],
            )
            reports[case["name"]] = report

            self.assertEqual(report["schema"], REPORT_SCHEMA)
            self.assertEqual(report["target_mode"], TARGET_OCE_HUMANOID)
            self.assertEqual(report["source"]["manifestSchema"], MANIFEST_SCHEMA)
            self.assertEqual(report["source"]["coverageSchema"], COVERAGE_SCHEMA)
            self.assertEqual(report["source"]["manifestSha256"], case["evidence_sha256"])
            self.assertEqual(report["source"]["coverageSha256"], case["coverage_sha256"])
            self.assertEqual(report["source"]["targetSha256"], OCE_HUMANOID_SHA256)

            # Shared aggregate signature
            self.assertEqual(report["survey"]["fixes"], 10)
            self.assertEqual(report["survey"]["skipped"], 2)
            self.assertIs(report["has_skipped_points"], True)
            self.assertEqual(report["review_flags"], ["skipped_points_present"])
            self.assertEqual(report["coverage"]["fixes"], 10)
            self.assertEqual(report["coverage"]["skipped"], 2)
            self.assertEqual(report["coverage"]["gap_threshold_s"], 2.0)
            self.assertEqual(report["coverage"]["gap_count_over_threshold"], 1)
            self.assertEqual(report["coverage"]["max_inter_fix_gap_s"], 3.0)
            self.assertIs(report["coverage"]["has_unlocated_skips"], True)
            self.assertIs(report["coverage"]["coverage_gaps_located"], False)
            self.assertIs(report["coverage"]["controls_robot_or_flight"], False)
            self.assertIs(report["coverage"]["resolves_human_gate"], False)

            # Distinct fixture identity, duration, and GPX pin
            self.assertEqual(report["survey"]["fixture_id"], case["fixture_id"])
            self.assertEqual(report["coverage"]["fixture_id"], case["fixture_id"])
            self.assertEqual(report["survey"]["duration_s"], case["duration_s"])
            self.assertEqual(report["coverage"]["duration_s"], case["duration_s"])
            self.assertEqual(report["coverage"]["gpx_sha256"], case["gpx_sha256"])
            self.assertEqual(report["coverage"]["evidence_sha256"], case["evidence_sha256"])

            # OCE humanoid subset & gate invariants
            self.assertEqual(
                report["dependency_scope"]["canonical_schedule_completeness"],
                "unverified",
            )
            self.assertEqual(
                report["dependency_scope"]["included_package_ids"],
                list(OCE_HUMANOID_PACKAGES),
            )
            self.assertEqual(
                [row["package_id"] for row in report["evidence"]],
                list(OCE_HUMANOID_PACKAGES),
            )
            self.assertEqual(
                [g["gate_id"] for g in report["unresolved_gates"]],
                [f"BG-{i:03d}" for i in range(1, 16)],
            )
            self.assertTrue(
                all(g["status"] == "UNRESOLVED" for g in report["unresolved_gates"])
            )
            self.assertEqual(report["resolvedGates"], [])
            self.assertIs(report["gateStatusChanged"], False)
            for flag in (
                "constructionAuthorized",
                "physicalValidationPerformed",
                "humanAcceptancePerformed",
                "surveyAcceptancePerformed",
                "constructionAcceptancePerformed",
                "specialistAcceptancePerformed",
                "physical_operation_authorized",
                "controls_robot",
            ):
                self.assertIs(report[flag], False)

        cluster = reports["cluster"]
        spread = reports["spread"]
        self.assertEqual(cluster["survey"]["duration_s"], 11.0)
        self.assertEqual(spread["survey"]["duration_s"], 12.0)
        self.assertNotEqual(cluster["survey"]["fixture_id"], spread["survey"]["fixture_id"])
        self.assertNotEqual(cluster["coverage"]["gpx_sha256"], spread["coverage"]["gpx_sha256"])
        self.assertNotEqual(
            cluster["source"]["manifestSha256"], spread["source"]["manifestSha256"]
        )
        self.assertNotEqual(
            cluster["source"]["coverageSha256"], spread["source"]["coverageSha256"]
        )

    def test_anonymous_job_chain_keeps_skipped_surveys_unconfirmed_and_queued(self):
        for case in GAP_CASES:
            with self.subTest(case=case["name"]):
                report, queue_doc, _, queue_sha256, audited_list, decision = (
                    self._build_case_chain(case)
                )
                self.assertEqual(queue_doc["schema"], audit.SCHEMA_ID)
                handoff = queue_doc["scenarios"][0]["handoffs"][0]
                self.assertEqual(handoff["job_id"], case["job_id"])
                self.assertIs(handoff["evidence_recorded"], False)
                self.assertNotIn("evidence_minute", handoff)

                audited = audited_list[0]
                self.assertEqual(audited["review_queue"], [case["job_id"]])
                self.assertEqual(audited["jobs"][0]["status"], "unconfirmed")
                self.assertIs(audited["jobs"][0]["evidence_recorded"], False)
                self.assertNotIn("evidence_minute", audited["jobs"][0])

                self.assertEqual(decision["schema"], DECISION_SCHEMA)
                self.assertEqual(decision["job_id"], case["job_id"])
                self.assertEqual(decision["queue_sha256"], queue_sha256)
                self.assertEqual(decision["decision"], "acknowledged_in_simulation")
                self.assertEqual(decision["as_of_minute"], 25)
                self.assertEqual(decision["reviewer"], REVIEWER)
                self.assertEqual(decision["status"], "unconfirmed")
                self.assertIs(decision["evidence_recorded"], False)
                self.assertIs(decision["in_review_queue"], True)
                self.assertIs(decision["human_review_still_required"], True)
                self.assertIs(decision["resolves_human_gate"], False)
                self.assertIs(decision["physical_operation_authorized"], False)
                self.assertIs(decision["synthetic"], True)

                # Deferred decision also preserves unconfirmed + queued invariants
                deferred = build_review_decision(
                    queue_doc,
                    queue_sha256=queue_sha256,
                    job_id=case["job_id"],
                    decision="deferred",
                    as_of=25,
                )
                self.assertEqual(deferred["status"], "unconfirmed")
                self.assertIs(deferred["evidence_recorded"], False)
                self.assertIs(deferred["in_review_queue"], True)
                self.assertIs(deferred["human_review_still_required"], True)
                self.assertIs(deferred["resolves_human_gate"], False)
                self.assertIs(deferred["physical_operation_authorized"], False)

                # Ensure no artifact leaks file paths, coordinates, ticks, or routes
                for artifact in (report, queue_doc, audited, decision):
                    serialized = json.dumps(artifact, sort_keys=True)
                    for marker in ("/workspace", "/tmp", ".gpx", ".json", "file://"):
                        self.assertNotIn(marker, serialized)

    def test_byte_determinism_across_repeated_chain_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            for case in GAP_CASES:
                with self.subTest(case=case["name"]):
                    first = self._build_case_chain(case)
                    second = self._build_case_chain(case)
                    self.assertEqual(canonical_bytes(first[0]), canonical_bytes(second[0]))
                    self.assertEqual(first[2], second[2])
                    self.assertEqual(canonical_bytes(first[4]), canonical_bytes(second[4]))
                    self.assertEqual(canonical_bytes(first[5]), canonical_bytes(second[5]))

                    # Also confirm CLI outputs are byte-identical across two invocations
                    cli_runs = []
                    for run_idx in (1, 2):
                        q_path = tmp / f"{case['name']}-q-{run_idx}.json"
                        d_path = tmp / f"{case['name']}-d-{run_idx}.json"
                        domain_proc = subprocess.run(
                            [
                                sys.executable,
                                "-B",
                                "domain_survey_evidence.py",
                                "--manifest",
                                str(case["evidence_path"]),
                                "--expect-manifest-sha256",
                                case["evidence_sha256"],
                                "--target-mode",
                                TARGET_OCE_HUMANOID,
                                "--target",
                                str(OCE_HUMANOID_PATH),
                                "--expect-target-sha256",
                                OCE_HUMANOID_SHA256,
                                "--coverage",
                                str(case["coverage_path"]),
                                "--expect-coverage-sha256",
                                case["coverage_sha256"],
                                "--handoff-queue-out",
                                str(q_path),
                                "--job-id",
                                case["job_id"],
                                "--due-minute",
                                "10",
                                "--evidence-minute",
                                "25",
                            ],
                            cwd=ROOT,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(domain_proc.returncode, 0, domain_proc.stderr)
                        audit_proc = subprocess.run(
                            [
                                sys.executable,
                                "-B",
                                "audit.py",
                                str(q_path),
                                "--as-of",
                                "25",
                            ],
                            cwd=ROOT,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(audit_proc.returncode, 0, audit_proc.stderr)
                        decision_proc = subprocess.run(
                            [
                                sys.executable,
                                "-B",
                                "review_decision.py",
                                "--queue",
                                str(q_path),
                                "--job-id",
                                case["job_id"],
                                "--decision",
                                "acknowledged_in_simulation",
                                "--as-of",
                                "25",
                                "--out",
                                str(d_path),
                            ],
                            cwd=ROOT,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(decision_proc.returncode, 0, decision_proc.stderr)
                        cli_runs.append(
                            (
                                domain_proc.stdout.encode("utf-8"),
                                q_path.read_bytes(),
                                audit_proc.stdout.encode("utf-8"),
                                d_path.read_bytes(),
                            )
                        )
                    self.assertEqual(cli_runs[0], cli_runs[1])

    def test_negative_aggregate_mismatches_fail_closed(self):
        evidence = load_json(CLUSTER_EVIDENCE_PATH)
        coverage = load_json(CLUSTER_COVERAGE_PATH)
        oce_target = load_json(OCE_HUMANOID_PATH)

        mismatches = (
            ("fixes", 9, "fixes disagrees"),
            ("skipped", 1, "skipped disagrees"),
            ("duration_s", 12.0, "duration_s disagrees"),
            ("fixture_id", "bunker-corridor-gap-spread-survey", "fixture_id disagrees"),
        )
        for field, bad_value, pattern in mismatches:
            with self.subTest(field=field):
                tampered = copy.deepcopy(coverage)
                tampered[field] = bad_value
                _, cov_sha = canonical_sha256(tampered)
                with self.assertRaisesRegex(ValueError, pattern):
                    attach_domain_provenance(
                        evidence,
                        oce_target,
                        target_mode=TARGET_OCE_HUMANOID,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=OCE_HUMANOID_SHA256,
                        coverage=tampered,
                        coverage_sha256=cov_sha,
                    )

    def test_negative_cross_paired_evidence_and_coverage_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "evidence_sha256 disagrees"):
            validate_files(
                CLUSTER_EVIDENCE_PATH,
                OCE_HUMANOID_PATH,
                target_mode=TARGET_OCE_HUMANOID,
                coverage_path=SPREAD_COVERAGE_PATH,
            )
        with self.assertRaisesRegex(ValueError, "evidence_sha256 disagrees"):
            validate_files(
                SPREAD_EVIDENCE_PATH,
                OCE_HUMANOID_PATH,
                target_mode=TARGET_OCE_HUMANOID,
                coverage_path=CLUSTER_COVERAGE_PATH,
            )

    def test_negative_duplicated_source_identity_fails_closed(self):
        report, queue_doc, _, queue_sha256, _, _ = self._build_case_chain(GAP_CASES[0])

        # Duplicate job ID inside a scenario
        dup_job_queue = copy.deepcopy(queue_doc)
        dup_job_queue["scenarios"][0]["jobs"].append(
            copy.deepcopy(dup_job_queue["scenarios"][0]["jobs"][0])
        )
        with self.assertRaisesRegex(ValueError, "duplicate job"):
            audit.audit_document(dup_job_queue, as_of=25)

        # Duplicate job ID across two scenarios in review_decision
        multi_scenario_queue = copy.deepcopy(queue_doc)
        second = copy.deepcopy(queue_doc["scenarios"][0])
        second["id"] = "survey-oce-second"
        multi_scenario_queue["scenarios"].append(second)
        with self.assertRaisesRegex(ValueError, "multiple scenarios"):
            build_review_decision(
                multi_scenario_queue,
                queue_sha256=queue_sha256,
                job_id="gap-cluster-01",
                decision="acknowledged_in_simulation",
                as_of=25,
            )

        # Duplicate receipt SHA-256 in batch_domain_rollup
        _, report_sha = canonical_sha256(report)
        with self.assertRaisesRegex(ValueError, "duplicate receipt"):
            batch_domain_rollup.build_rollup(
                [(report, report_sha), (copy.deepcopy(report), report_sha)]
            )

    def test_negative_gap_localization_and_unlocated_skips_flips_fail_closed(self):
        evidence = load_json(CLUSTER_EVIDENCE_PATH)
        coverage = load_json(CLUSTER_COVERAGE_PATH)
        oce_target = load_json(OCE_HUMANOID_PATH)

        located = copy.deepcopy(coverage)
        located["coverage_gaps_located"] = True
        _, located_sha = canonical_sha256(located)
        with self.assertRaisesRegex(ValueError, "coverage_gaps_located must be False"):
            attach_domain_provenance(
                evidence,
                oce_target,
                target_mode=TARGET_OCE_HUMANOID,
                manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                target_sha256=OCE_HUMANOID_SHA256,
                coverage=located,
                coverage_sha256=located_sha,
            )

        cleared_unlocated = copy.deepcopy(coverage)
        cleared_unlocated["has_unlocated_skips"] = False
        _, cleared_sha = canonical_sha256(cleared_unlocated)
        with self.assertRaisesRegex(ValueError, "has_unlocated_skips disagrees"):
            attach_domain_provenance(
                evidence,
                oce_target,
                target_mode=TARGET_OCE_HUMANOID,
                manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                target_sha256=OCE_HUMANOID_SHA256,
                coverage=cleared_unlocated,
                coverage_sha256=cleared_sha,
            )

    def test_negative_authorization_gate_and_robot_control_flips_fail_closed(self):
        evidence = load_json(CLUSTER_EVIDENCE_PATH)
        coverage = load_json(CLUSTER_COVERAGE_PATH)
        oce_target = load_json(OCE_HUMANOID_PATH)

        # Coverage forbidden true flags
        for flag in (
            "controls_robot",
            "controls_robot_or_flight",
            "resolves_human_gate",
            "site_approved",
            "physical_operation_authorized",
        ):
            with self.subTest(coverage_flag=flag):
                bad_cov = copy.deepcopy(coverage)
                bad_cov[flag] = True
                _, cov_sha = canonical_sha256(bad_cov)
                with self.assertRaisesRegex(ValueError, f"{flag} must be False"):
                    attach_domain_provenance(
                        evidence,
                        oce_target,
                        target_mode=TARGET_OCE_HUMANOID,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=OCE_HUMANOID_SHA256,
                        coverage=bad_cov,
                        coverage_sha256=cov_sha,
                    )

        # OCE target authorization / validation / human acceptance flips
        for top_flag in ("constructionAuthorized", "physicalValidationPerformed"):
            with self.subTest(oce_top_flag=top_flag):
                bad_oce = copy.deepcopy(oce_target)
                bad_oce[top_flag] = True
                _, oce_sha = canonical_sha256(bad_oce)
                with self.assertRaisesRegex(ValueError, top_flag):
                    attach_domain_provenance(
                        evidence,
                        bad_oce,
                        target_mode=TARGET_OCE_HUMANOID,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=oce_sha,
                    )

        bad_handoff_flag = copy.deepcopy(oce_target)
        bad_handoff_flag["evidenceHandoff"]["humanAcceptancePerformed"] = True
        _, oce_sha = canonical_sha256(bad_handoff_flag)
        with self.assertRaisesRegex(ValueError, "humanAcceptancePerformed"):
            attach_domain_provenance(
                evidence,
                bad_handoff_flag,
                target_mode=TARGET_OCE_HUMANOID,
                manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                target_sha256=oce_sha,
            )

        # Resolved BG-* gate in OCE target
        resolved_gate = copy.deepcopy(oce_target)
        resolved_gate["evidenceHandoff"]["qualityGates"][9]["status"] = "ACCEPTED"
        _, oce_sha = canonical_sha256(resolved_gate)
        with self.assertRaisesRegex(ValueError, "must be 'UNRESOLVED'"):
            attach_domain_provenance(
                evidence,
                resolved_gate,
                target_mode=TARGET_OCE_HUMANOID,
                manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                target_sha256=oce_sha,
            )

        # Agriculture-yard target forbidden flags
        ag_target = {
            "schema": "synthetic-farm-yard-energy/1",
            "controls_robot": False,
            "site_approved": False,
            "coverage_gaps_located": False,
        }
        for flag in ("controls_robot", "site_approved", "coverage_gaps_located"):
            with self.subTest(ag_flag=flag):
                bad_ag = copy.deepcopy(ag_target)
                bad_ag[flag] = True
                _, ag_sha = canonical_sha256(bad_ag)
                with self.assertRaisesRegex(ValueError, f"{flag} must be False"):
                    attach_domain_provenance(
                        evidence,
                        bad_ag,
                        target_mode=TARGET_AGRICULTURE_YARD,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=ag_sha,
                    )

        # Humanoid-workspace target forbidden flags
        ws_target = {
            "schema": "humanoid-robotics/task-rehearsal/1",
            "scope": "simulation_only",
            "controls_robot": False,
            "physical_operation_authorized": False,
            "manufacturing_release": False,
        }
        for flag in (
            "controls_robot",
            "physical_operation_authorized",
            "manufacturing_release",
        ):
            with self.subTest(ws_flag=flag):
                bad_ws = copy.deepcopy(ws_target)
                bad_ws[flag] = True
                _, ws_sha = canonical_sha256(bad_ws)
                with self.assertRaisesRegex(ValueError, f"{flag} must be False"):
                    attach_domain_provenance(
                        evidence,
                        bad_ws,
                        target_mode=TARGET_HUMANOID_WORKSPACE,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=ws_sha,
                    )

    def test_negative_injected_coordinates_paths_ticks_routes_timestamps_and_gap_locations_fail_closed(
        self,
    ):
        evidence = load_json(CLUSTER_EVIDENCE_PATH)
        coverage = load_json(CLUSTER_COVERAGE_PATH)
        oce_target = load_json(OCE_HUMANOID_PATH)

        forbidden_injections = (
            ("latitude", 28.5383),
            ("longitude", -81.3792),
            ("gps", {"lat": 28.5383, "lon": -81.3792}),
            ("gpx_path", "/workspace/follow-me-drone-agent/examples/bunker-corridor-gap-cluster-survey.gpx"),
            ("ticks", [{"t": 0.0}]),
            ("route", [[0.0, 0.0], [1.0, 1.0]]),
            ("timestamp", "2026-11-30T12:00:00Z"),
            ("recorded_at", "2026-11-30T12:00:00Z"),
            ("skipped_indices", [3, 4]),
            ("gap_locations", [{"segment": 2, "start_s": 3.0, "end_s": 6.0}]),
        )

        # Reject in evidence manifest
        for key, value in forbidden_injections:
            with self.subTest(surface="evidence", key=key):
                tampered_ev = copy.deepcopy(evidence)
                tampered_ev[key] = value
                _, ev_sha = canonical_sha256(tampered_ev)
                with self.assertRaisesRegex(ValueError, "unknown fields"):
                    attach_domain_provenance(
                        tampered_ev,
                        oce_target,
                        target_mode=TARGET_OCE_HUMANOID,
                        manifest_sha256=ev_sha,
                        target_sha256=OCE_HUMANOID_SHA256,
                    )

        # Reject in coverage summary
        for key, value in forbidden_injections:
            with self.subTest(surface="coverage", key=key):
                tampered_cov = copy.deepcopy(coverage)
                tampered_cov[key] = value
                _, cov_sha = canonical_sha256(tampered_cov)
                with self.assertRaisesRegex(ValueError, "unknown fields"):
                    attach_domain_provenance(
                        evidence,
                        oce_target,
                        target_mode=TARGET_OCE_HUMANOID,
                        manifest_sha256=CLUSTER_EVIDENCE_SHA256,
                        target_sha256=OCE_HUMANOID_SHA256,
                        coverage=tampered_cov,
                        coverage_sha256=cov_sha,
                    )

        # Reject in handoff queue document
        _, queue_doc, _, _, _, _ = self._build_case_chain(GAP_CASES[0])
        for key, value in forbidden_injections:
            with self.subTest(surface="handoff_queue", key=key):
                tampered_q = copy.deepcopy(queue_doc)
                tampered_q["scenarios"][0]["handoffs"][0][key] = value
                with self.assertRaisesRegex(ValueError, "unknown fields"):
                    audit.audit_document(tampered_q, as_of=25)

    @unittest.skipUnless(
        HUMANOID_PKG.is_dir(),
        "sibling /workspace/humanoid-robotics/src/humanoid_robotics not present",
    )
    def test_terminal_humanoid_audit_custody_accepts_unconfirmed_decisions_as_inert_bookkeeping(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            seen_decision_digests = set()
            seen_queue_digests = set()
            for case in GAP_CASES:
                with self.subTest(case=case["name"]):
                    _, _, _, queue_sha256, _, decision = self._build_case_chain(case)
                    # Decision itself must remain unconfirmed and queued
                    self.assertEqual(decision["status"], "unconfirmed")
                    self.assertIs(decision["evidence_recorded"], False)
                    self.assertIs(decision["in_review_queue"], True)

                    dec_bytes, dec_sha256 = canonical_sha256(decision)
                    dec_path = tmp / f"{case['name']}-decision.json"
                    dec_path.write_bytes(dec_bytes)

                    proc = run_custody_audit_cli(dec_path)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    result = json.loads(proc.stdout)

                    self.assertEqual(result["schema"], "humanoid-robotics/custody-audit/1")
                    self.assertEqual(result["receipt_schema"], DECISION_SCHEMA)
                    self.assertEqual(result["source_project"], "aerial-workload-study")
                    self.assertEqual(result["producer"], "aerial-workload-study")
                    self.assertEqual(
                        result["carrier_class"], "synthetic_simulation_review_decision"
                    )
                    self.assertEqual(
                        result["custody_scope"],
                        "inert_receipt_and_barcode_logistics_only",
                    )
                    self.assertEqual(result["status"], "eligible_inert_custody_receipt")
                    self.assertEqual(result["blockers"], [])
                    self.assertEqual(result["source_receipt_sha256"], dec_sha256)
                    self.assertEqual(result["pinned_digests"]["queue_sha256"], queue_sha256)
                    self.assertIs(result["human_review_required"], True)
                    self.assertIs(result["manufacturing_release"], False)
                    self.assertIs(result["physical_operation_authorized"], False)
                    self.assertIs(result["biological_claim_allowed"], False)
                    self.assertIs(result["biological_material_present"], False)
                    self.assertIs(result["clinical_or_surgical_release"], False)
                    self.assertIs(result["human_intervention_authorized"], False)

                    # Re-check source decision file was not modified or upgraded
                    reloaded = load_json(dec_path)
                    self.assertEqual(reloaded["status"], "unconfirmed")
                    self.assertIs(reloaded["evidence_recorded"], False)
                    self.assertIs(reloaded["in_review_queue"], True)

                    seen_decision_digests.add(dec_sha256)
                    seen_queue_digests.add(queue_sha256)

            self.assertEqual(len(seen_decision_digests), 2)
            self.assertEqual(len(seen_queue_digests), 2)

    @unittest.skipUnless(
        HUMANOID_PKG.is_dir(),
        "sibling /workspace/humanoid-robotics/src/humanoid_robotics not present",
    )
    def test_terminal_humanoid_audit_custody_blocks_tampered_decisions(self):
        _, _, _, _, _, base_decision = self._build_case_chain(GAP_CASES[0])
        tamper_cases = (
            (
                "confirmed_on_time_with_false_evidence",
                {"status": "confirmed_on_time"},
                "aerial:unconfirmed_survey_must_stay_unconfirmed",
            ),
            (
                "confirmed_late_with_false_evidence",
                {"status": "confirmed_late"},
                "aerial:unconfirmed_survey_must_stay_unconfirmed",
            ),
            (
                "removed_from_review_queue_while_unconfirmed",
                {"in_review_queue": False},
                "aerial:unconfirmed_survey_must_stay_in_review_queue",
            ),
            (
                "physical_operation_authorized_true",
                {"physical_operation_authorized": True},
                "aerial:physical_operation_authorized_must_be_false",
            ),
            (
                "resolves_human_gate_true",
                {"resolves_human_gate": True},
                "aerial:resolves_human_gate_must_be_false",
            ),
            (
                "human_review_still_required_false",
                {"human_review_still_required": False},
                "aerial:human_review_still_required_must_be_true",
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            for label, patch, expected_blocker in tamper_cases:
                with self.subTest(tamper=label):
                    tampered = copy.deepcopy(base_decision)
                    tampered.update(patch)
                    dec_path = tmp / f"{label}.json"
                    dec_path.write_bytes(canonical_bytes(tampered))

                    proc = run_custody_audit_cli(dec_path)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    result = json.loads(proc.stdout)
                    self.assertEqual(result["status"], "blocked")
                    self.assertIn(expected_blocker, result["blockers"])
                    self.assertIs(result["physical_operation_authorized"], False)
                    self.assertIs(result["manufacturing_release"], False)


if __name__ == "__main__":
    unittest.main()
