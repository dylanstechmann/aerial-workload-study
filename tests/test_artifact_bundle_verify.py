from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

import artifact_bundle_verify as abv
import audit
import cli_hygiene
import queue_lifecycle
import review_decision
import review_triage
import staffing_envelope


ROOT = Path(__file__).resolve().parent.parent


def _assert_float_free(testcase: unittest.TestCase, obj: Any, path: str = "") -> None:
    """Iteratively verify a JSON-like structure contains zero float values."""
    stack: list[tuple[str, Any]] = [(path, obj)]
    while stack:
        cur_path, cur = stack.pop()
        if isinstance(cur, float):
            testcase.fail(f"unexpected float {cur!r} at {cur_path or '/'}")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append((f"{cur_path}/{k}", v))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((f"{cur_path}/{idx}", item))


def _write_json(path: Path, obj: Any) -> Path:
    path.write_bytes(cli_hygiene.canonical_json_bytes(obj))
    return path


def _build_local_inspector_receipt(
    doc: dict[str, Any],
    *,
    raw: bytes,
    source_name: str,
    scenario_index: int = 0,
    compare_from: int = 46,
    as_of: int = 55,
) -> dict[str, Any]:
    """Build an exact Explorer v4/v5 Section 10 local-inspector-receipt/1 object."""
    sc = doc["scenarios"][scenario_index]
    sc_steady = queue_lifecycle.compute_scenario_steady_state_minute(sc)
    sc_life = queue_lifecycle.analyze_scenario(
        sc,
        horizon=sc_steady,
        _include_transitions=False,
        _include_transitive_dag=False,
    )
    cur = audit.audit(sc, as_of=as_of)
    ear = audit.audit(sc, as_of=compare_from)
    return {
        "schema": "synthetic-aerial-local-inspector-receipt/1",
        "source_name": source_name,
        "input_bytes": len(raw),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "scenario": sc["id"],
        "as_of_minute": as_of,
        "compare_from_minute": compare_from,
        "steady_state_minute": sc_steady,
        "max_queue_depth": sc_life["summary"]["peak_review_queue_depth"],
        "total_queue_job_minutes": sc_life["summary"]["total_queue_job_minutes"],
        "review_queue": list(cur["review_queue"]),
        "review_queue_changes": audit.review_queue_changes(
            ear["review_queue"], cur["review_queue"]
        ),
        "dependency_issues": list(cur.get("dependency_issues", [])),
        "synthetic": True,
        "controls_flight": False,
        "controls_robot": False,
        "physical_operation_authorized": False,
        "resolves_human_gate": False,
        "human_review_still_required": True,
        "software_auto_clears_unconfirmed_or_overdue": False,
        "bg_gates_status": "BG-001..015 UNRESOLVED",
        "authorizes": [],
    }


def _generate_seven_schema_bundle(
    dest_dir: Path,
) -> dict[str, Any]:
    """Generate all 7 supported analytical artifacts for handoffs-with-dependencies.json."""
    cand_path = ROOT / "handoffs-with-dependencies.json"
    base_path = ROOT / "handoffs.json"
    cand_doc, cand_raw, cand_sha = queue_lifecycle.read_handoffs_file(cand_path)
    base_doc, base_raw, base_sha = queue_lifecycle.read_handoffs_file(base_path)

    strict_audit_rep = queue_lifecycle.run_strict_audit_file(
        cand_path, as_of=55, compare_from=46, expected_sha256=cand_sha
    )
    lifecycle_rep = queue_lifecycle.analyze_document(
        cand_doc,
        input_name="handoffs-with-dependencies.json",
        input_sha256=cand_sha,
        input_bytes=len(cand_raw),
        horizon=None,
        include_latency_sweep=True,
    )
    decision_rep = review_decision.build_review_decision(
        cand_doc,
        queue_sha256=cand_sha,
        job_id="bw-016-restoration-photos",
        decision="acknowledged_in_simulation",
        as_of=55,
    )
    triage_rep = review_triage.simulate_review_triage(
        cand_doc,
        shifts=[("shift-01", 55, 75)],
        review_minutes_per_item=10,
        policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
        include_policy_comparison=True,
        input_name="handoffs-with-dependencies.json",
        input_sha256=cand_sha,
        input_bytes=len(cand_raw),
    )
    compare_rep = review_triage.compare_handoff_documents(
        base_doc,
        cand_doc,
        baseline_name="handoffs.json",
        candidate_name="handoffs-with-dependencies.json",
        baseline_sha256=base_sha,
        candidate_sha256=cand_sha,
        baseline_bytes=len(base_raw),
        candidate_bytes=len(cand_raw),
    )
    envelope_rep = staffing_envelope.sweep_document(
        cand_doc,
        shift_starts=[55],
        shift_durations=[20, 30],
        review_minutes=[10],
        receipt_deltas=[0],
        sla_max_wait=20,
        policies=review_triage.POLICIES,
        input_name="handoffs-with-dependencies.json",
        input_sha256=cand_sha,
        input_bytes=len(cand_raw),
    )
    inspector_rep = _build_local_inspector_receipt(
        cand_doc,
        raw=cand_raw,
        source_name="handoffs-with-dependencies.json",
        scenario_index=0,
        compare_from=46,
        as_of=55,
    )

    artifacts = {
        "strict_audit": _write_json(dest_dir / "01-strict-audit.json", strict_audit_rep),
        "queue_lifecycle": _write_json(dest_dir / "02-queue-lifecycle.json", lifecycle_rep),
        "review_decision": _write_json(dest_dir / "03-review-decision.json", decision_rep),
        "review_triage": _write_json(dest_dir / "04-review-triage.json", triage_rep),
        "lifecycle_comparison": _write_json(dest_dir / "05-lifecycle-comparison.json", compare_rep),
        "staffing_envelope": _write_json(dest_dir / "06-staffing-envelope.json", envelope_rep),
        "local_inspector": _write_json(dest_dir / "07-local-inspector.json", inspector_rep),
    }
    reports = {
        "strict_audit": strict_audit_rep,
        "queue_lifecycle": lifecycle_rep,
        "review_decision": decision_rep,
        "review_triage": triage_rep,
        "lifecycle_comparison": compare_rep,
        "staffing_envelope": envelope_rep,
        "local_inspector": inspector_rep,
    }
    return {
        "artifacts": artifacts,
        "paths": list(artifacts.values()),
        "reports": reports,
        "handoffs_path": cand_path,
        "handoffs_sha": cand_sha,
        "baseline_path": base_path,
        "candidate_path": cand_path,
    }


def _copy_repo_for_isolation(dest: Path) -> Path:
    target = dest / "repo"

    def ignore_dirs(_src: str, names: list[str]) -> list[str]:
        return [n for n in names if n in (".git", "__pycache__")]

    shutil.copytree(ROOT, target, symlinks=False, ignore=ignore_dirs)
    return target


class ArtifactBundleVerifyCoreTests(unittest.TestCase):
    def test_seven_schema_bundle_passes_with_and_without_replay_and_is_float_free(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_dir = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp_dir)

            # 1. Structural/lineage verification without replay or optional checks.
            rep_basic = abv.verify_bundle(
                artifact_paths=bundle["paths"],
                expect_handoffs_sha256=bundle["handoffs_sha"],
                repo_root=ROOT,
            )
            self.assertIs(rep_basic["valid"], True, rep_basic["errors"])
            self.assertIs(rep_basic["unsafe_io"], False)
            self.assertEqual(rep_basic["schema"], abv.SCHEMA_VERIFY)
            self.assertEqual(rep_basic["error_count"], 0)
            self.assertEqual(rep_basic["errors"], [])
            self.assertEqual(rep_basic["authorizes"], [])
            self.assertEqual(rep_basic["bg_gates_status"], "BG-001..015 UNRESOLVED")
            for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                self.assertIs(rep_basic[flag], expected, flag)
            self.assertEqual(tuple(rep_basic["checks"].keys()), abv.VERIFY_CHECK_KEYS)
            self.assertEqual(rep_basic["checks"]["generator_provenance"], abv.CHECK_NOT_EVALUATED)
            self.assertEqual(rep_basic["checks"]["deterministic_replay"], abv.CHECK_NOT_EVALUATED)
            self.assertEqual(rep_basic["checks"]["explorer_html"], abv.CHECK_NOT_EVALUATED)
            for req_key in abv.VERIFY_CHECK_KEYS[:7]:
                self.assertEqual(rep_basic["checks"][req_key], abv.CHECK_PASS, req_key)
            _assert_float_free(self, rep_basic)

            # 2. Full verification with replay, generator SHA-256, Explorer HTML, and determinism.
            rep_full_1 = abv.verify_bundle(
                artifact_paths=bundle["paths"],
                handoffs_path=bundle["handoffs_path"],
                baseline_path=bundle["baseline_path"],
                candidate_path=bundle["candidate_path"],
                expect_handoffs_sha256=bundle["handoffs_sha"],
                replay=True,
                check_generator_sha256=True,
                explorer_html_path=ROOT / "docs" / "index.html",
                check_explorer_determinism=True,
                repo_root=ROOT,
            )
            rep_full_2 = abv.verify_bundle(
                artifact_paths=bundle["paths"],
                handoffs_path=bundle["handoffs_path"],
                baseline_path=bundle["baseline_path"],
                candidate_path=bundle["candidate_path"],
                expect_handoffs_sha256=bundle["handoffs_sha"],
                replay=True,
                check_generator_sha256=True,
                explorer_html_path=ROOT / "docs" / "index.html",
                check_explorer_determinism=True,
                repo_root=ROOT,
            )
            self.assertIs(rep_full_1["valid"], True, rep_full_1["errors"])
            self.assertEqual(
                rep_full_1["checks"],
                {k: abv.CHECK_PASS for k in abv.VERIFY_CHECK_KEYS},
            )
            self.assertEqual(rep_full_1["summary"]["artifact_count"], 7)
            self.assertEqual(rep_full_1["summary"]["verified_artifact_count"], 7)
            self.assertEqual(rep_full_1["summary"]["replayed_artifact_count"], 7)
            self.assertEqual(
                cli_hygiene.canonical_json_bytes(rep_full_1),
                cli_hygiene.canonical_json_bytes(rep_full_2),
            )
            _assert_float_free(self, rep_full_1)
            serialized = cli_hygiene.canonical_json_bytes(rep_full_1).decode("utf-8")
            self.assertIsNone(cli_hygiene.find_host_path_leak(serialized))

            # 3. CLI verify with --json and exclusive --out.
            out_path = tmp_dir / "verify-out.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "artifact_bundle_verify.py"),
                    "verify",
                    *[str(p) for p in bundle["paths"]],
                    "--handoffs",
                    str(bundle["handoffs_path"]),
                    "--baseline",
                    str(bundle["baseline_path"]),
                    "--candidate",
                    str(bundle["candidate_path"]),
                    "--replay",
                    "--check-generator-sha256",
                    "--explorer-html",
                    str(ROOT / "docs" / "index.html"),
                    "--check-explorer-determinism",
                    "--out",
                    str(out_path),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.encode("utf-8"), out_path.read_bytes())
            parsed_cli = json.loads(proc.stdout)
            self.assertIs(parsed_cli["valid"], True)
            _assert_float_free(self, parsed_cli)

    def test_queue_lifecycle_horizon_disambiguation_default_vs_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            delayed_path = ROOT / "handoffs-with-delayed-evidence.json"
            doc, raw, sha = queue_lifecycle.read_handoffs_file(delayed_path)

            # Default horizon=None produces horizon_minute=42, sweep_horizon_minute=102 (> 42).
            rep_default = queue_lifecycle.analyze_document(
                doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=sha,
                input_bytes=len(raw),
                horizon=None,
                include_latency_sweep=True,
            )
            self.assertEqual(rep_default["horizon_minute"], 42)
            self.assertEqual(rep_default["receipt_latency_sweep"]["sweep_horizon_minute"], 102)

            # Explicit horizon=42 produces horizon_minute=42, sweep_horizon_minute=42.
            rep_explicit_ss = queue_lifecycle.analyze_document(
                doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=sha,
                input_bytes=len(raw),
                horizon=42,
                include_latency_sweep=True,
            )
            self.assertEqual(rep_explicit_ss["horizon_minute"], 42)
            self.assertEqual(rep_explicit_ss["receipt_latency_sweep"]["sweep_horizon_minute"], 42)

            # Explicit truncated horizon=35 and no-sweep variant.
            rep_trunc = queue_lifecycle.analyze_document(
                doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=sha,
                input_bytes=len(raw),
                horizon=35,
                include_latency_sweep=True,
            )
            rep_nosweep = queue_lifecycle.analyze_document(
                doc,
                input_name="handoffs-with-delayed-evidence.json",
                input_sha256=sha,
                input_bytes=len(raw),
                horizon=None,
                include_latency_sweep=False,
            )

            for name, obj in (
                ("default", rep_default),
                ("explicit_ss", rep_explicit_ss),
                ("trunc", rep_trunc),
                ("nosweep", rep_nosweep),
            ):
                with self.subTest(variant=name):
                    p = _write_json(tmp / f"{name}.json", obj)
                    res = abv.verify_bundle(
                        artifact_paths=[p],
                        handoffs_path=delayed_path,
                        replay=True,
                        repo_root=ROOT,
                    )
                    self.assertIs(res["valid"], True, res["errors"])
                    self.assertEqual(res["checks"]["deterministic_replay"], abv.CHECK_PASS)

            # Tampering sweep_horizon_minute on default report must fail replay.
            bad = copy.deepcopy(rep_default)
            bad["receipt_latency_sweep"]["sweep_horizon_minute"] = 100
            bad["receipt_latency_sweep"]["sweep_observed_snapshot_minutes"] = 101
            p_bad = _write_json(tmp / "tampered-sweep-h.json", bad)
            res_bad = abv.verify_bundle(
                artifact_paths=[p_bad],
                handoffs_path=delayed_path,
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_bad["valid"], False)
            self.assertEqual(res_bad["checks"]["deterministic_replay"], abv.CHECK_FAIL)


class ArtifactBundleAdversarialTests(unittest.TestCase):
    def test_tampered_metrics_type_spoofing_and_conservation_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            # 1. Tampered untriaged_persistent_count in review-triage/1 (caught without replay AND with replay).
            t_bad = copy.deepcopy(reports["review_triage"])
            t_bad["summary"]["untriaged_persistent_count"] += 1
            p_t_bad = _write_json(tmp / "triage-tamper.json", t_bad)
            res_no_replay = abv.verify_bundle(artifact_paths=[p_t_bad], repo_root=ROOT)
            self.assertIs(res_no_replay["valid"], False)
            self.assertEqual(res_no_replay["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # 2. Tampered sla_satisfied in staffing-envelope/1 (caught without replay AND with replay).
            e_bad = copy.deepcopy(reports["staffing_envelope"])
            e_bad["document"]["cells"][0]["sla_satisfied"] = not e_bad["document"]["cells"][0][
                "sla_satisfied"
            ]
            p_e_bad = _write_json(tmp / "env-sla-tamper.json", e_bad)
            res_sla = abv.verify_bundle(artifact_paths=[p_e_bad], repo_root=ROOT)
            self.assertIs(res_sla["valid"], False)
            self.assertEqual(res_sla["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # 3. Silent consistent tamper on review_queue in local-inspector-receipt/1 caught by --replay.
            i_bad = copy.deepcopy(reports["local_inspector"])
            i_bad["total_queue_job_minutes"] = i_bad["total_queue_job_minutes"] + 1
            p_i_bad = _write_json(tmp / "insp-tamper.json", i_bad)
            res_i = abv.verify_bundle(
                artifact_paths=[p_i_bad],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_i["valid"], False)
            self.assertEqual(res_i["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 4. Tampered review_queue in strict-audit/1 caught by conservation + replay.
            sa_bad = copy.deepcopy(reports["strict_audit"])
            sa_bad["audits"][0]["review_queue"] = []
            p_sa_bad = _write_json(tmp / "sa-tamper.json", sa_bad)
            res_sa = abv.verify_bundle(
                artifact_paths=[p_sa_bad],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_sa["valid"], False)
            self.assertEqual(res_sa["checks"]["internal_conservation"], abv.CHECK_FAIL)
            self.assertEqual(res_sa["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 5. Tampered evidence_recorded in review-decision/1 caught by conservation + replay.
            rd_bad = copy.deepcopy(reports["review_decision"])
            rd_bad["evidence_recorded"] = not bool(rd_bad["evidence_recorded"])
            p_rd_bad = _write_json(tmp / "rd-tamper.json", rd_bad)
            res_rd = abv.verify_bundle(
                artifact_paths=[p_rd_bad],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_rd["valid"], False)
            self.assertEqual(res_rd["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 6. int / float / bool type spoofing caught even when numerically equal.
            ql_float = copy.deepcopy(reports["queue_lifecycle"])
            ql_float["document_summary"]["total_queue_job_minutes"] = float(
                ql_float["document_summary"]["total_queue_job_minutes"]
            )
            p_ql_float = _write_json(tmp / "ql-float-spoof.json", ql_float)
            res_float = abv.verify_bundle(
                artifact_paths=[p_ql_float],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_float["valid"], False)
            self.assertEqual(res_float["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            rd_bool = copy.deepcopy(reports["review_decision"])
            rd_bool["as_of_minute"] = True
            p_rd_bool = _write_json(tmp / "rd-bool-spoof.json", rd_bool)
            res_bool = abv.verify_bundle(artifact_paths=[p_rd_bool], repo_root=ROOT)
            self.assertIs(res_bool["valid"], False)
            self.assertEqual(res_bool["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 7. Broken lifecycle-comparison/1 delta caught without replay.
            cmp_bad = copy.deepcopy(reports["lifecycle_comparison"])
            cmp_bad["document_deltas"]["deltas"]["total_queue_job_minutes"] += 1
            p_cmp_bad = _write_json(tmp / "cmp-tamper.json", cmp_bad)
            res_cmp = abv.verify_bundle(artifact_paths=[p_cmp_bad], repo_root=ROOT)
            self.assertIs(res_cmp["valid"], False)
            self.assertEqual(res_cmp["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # 8. Conservation-preserving silent tamper on review-decision/1 caught by --replay.
            rd_silent = copy.deepcopy(reports["review_decision"])
            rd_silent["status"] = "confirmed_on_time"
            rd_silent["evidence_recorded"] = True
            rd_silent["in_review_queue"] = False
            p_rd_silent = _write_json(tmp / "rd-silent.json", rd_silent)
            res_rd_silent_no_replay = abv.verify_bundle(
                artifact_paths=[p_rd_silent], repo_root=ROOT
            )
            self.assertIs(res_rd_silent_no_replay["valid"], True)
            res_rd_silent_replay = abv.verify_bundle(
                artifact_paths=[p_rd_silent],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_rd_silent_replay["valid"], False)
            self.assertEqual(res_rd_silent_replay["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 9. local-inspector-receipt/1 with optional construction_authorized=False & site_approved=False passes.
            ins_9flag = copy.deepcopy(reports["local_inspector"])
            ins_9flag["construction_authorized"] = False
            ins_9flag["site_approved"] = False
            p_ins_9flag = _write_json(tmp / "insp-9flag.json", ins_9flag)
            res_ins9 = abv.verify_bundle(
                artifact_paths=[p_ins_9flag],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_ins9["valid"], True, res_ins9["errors"])

            # 10. Explicit --baseline / --candidate lineage mismatch and input.bytes mismatch without --replay.
            res_bad_base = abv.verify_bundle(
                artifact_paths=[bundle["artifacts"]["lifecycle_comparison"]],
                baseline_path=bundle["handoffs_path"],
                repo_root=ROOT,
            )
            self.assertIs(res_bad_base["valid"], False)
            self.assertEqual(res_bad_base["checks"]["lineage_consistency"], abv.CHECK_FAIL)

            ql_bad_bytes = copy.deepcopy(reports["queue_lifecycle"])
            ql_bad_bytes["input"]["bytes"] += 1
            p_ql_bb = _write_json(tmp / "ql-bad-bytes.json", ql_bad_bytes)
            res_bb = abv.verify_bundle(
                artifact_paths=[p_ql_bb],
                handoffs_path=bundle["handoffs_path"],
                repo_root=ROOT,
            )
            self.assertIs(res_bb["valid"], False)
            self.assertEqual(res_bb["checks"]["lineage_consistency"], abv.CHECK_FAIL)

    def test_lineage_mismatch_privacy_host_leak_flags_and_generator_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            # 1. Mixed-source bundle lineage mismatch caught WITHOUT --replay.
            other_path = ROOT / "handoffs.json"
            other_doc, other_raw, other_sha = queue_lifecycle.read_handoffs_file(other_path)
            other_ql = queue_lifecycle.analyze_document(
                other_doc,
                input_name="handoffs.json",
                input_sha256=other_sha,
                input_bytes=len(other_raw),
                include_latency_sweep=False,
            )
            p_other = _write_json(tmp / "other-ql.json", other_ql)
            res_mix = abv.verify_bundle(
                artifact_paths=[bundle["artifacts"]["queue_lifecycle"], p_other],
                repo_root=ROOT,
            )
            self.assertIs(res_mix["valid"], False)
            self.assertEqual(res_mix["checks"]["lineage_consistency"], abv.CHECK_FAIL)

            # 2. Unlinked lifecycle-comparison/1 in bundle caught WITHOUT --replay.
            delayed_path = ROOT / "handoffs-with-delayed-evidence.json"
            d_doc, d_raw, d_sha = queue_lifecycle.read_handoffs_file(delayed_path)
            unlinked_cmp = review_triage.compare_handoff_documents(
                other_doc,
                d_doc,
                baseline_name="handoffs.json",
                candidate_name="handoffs-with-delayed-evidence.json",
                baseline_sha256=other_sha,
                candidate_sha256=d_sha,
                baseline_bytes=len(other_raw),
                candidate_bytes=len(d_raw),
            )
            p_unlinked = _write_json(tmp / "unlinked-cmp.json", unlinked_cmp)
            res_unlinked = abv.verify_bundle(
                artifact_paths=[bundle["artifacts"]["queue_lifecycle"], p_unlinked],
                repo_root=ROOT,
            )
            self.assertIs(res_unlinked["valid"], False)
            self.assertEqual(res_unlinked["checks"]["lineage_consistency"], abv.CHECK_FAIL)

            # 3. Host-path leak in artifact fails hygiene_and_privacy.
            leak_rep = copy.deepcopy(reports["queue_lifecycle"])
            leak_rep["notes"] = ["see /" + "home/alice/secret.json"]
            p_leak = _write_json(tmp / "leak.json", leak_rep)
            res_leak = abv.verify_bundle(artifact_paths=[p_leak], repo_root=ROOT)
            self.assertIs(res_leak["valid"], False)
            self.assertEqual(res_leak["checks"]["hygiene_and_privacy"], abv.CHECK_FAIL)
            # And our own report must never echo the leaked username!
            serialized_leak = cli_hygiene.canonical_json_bytes(res_leak).decode("utf-8")
            self.assertIsNone(cli_hygiene.find_host_path_leak(serialized_leak))
            self.assertNotIn("alice", serialized_leak)

            # 4. Forbidden privacy keys (lat / gpx_path) fail hygiene_and_privacy.
            for bad_key in ("lat", "LAT", "gpx_path"):
                with self.subTest(privacy_key=bad_key):
                    priv_rep = copy.deepcopy(reports["queue_lifecycle"])
                    priv_rep["notes"] = [{bad_key: "x"}]
                    p_priv = _write_json(tmp / f"priv-{bad_key}.json", priv_rep)
                    res_priv = abv.verify_bundle(artifact_paths=[p_priv], repo_root=ROOT)
                    self.assertIs(res_priv["valid"], False)
                    self.assertEqual(res_priv["checks"]["hygiene_and_privacy"], abv.CHECK_FAIL)

            # 5. Flipped fail-closed flags & local-inspector-receipt/1 optional/unknown flags.
            flag_cases = [
                ("controls_flight", "queue_lifecycle", {"controls_flight": True}),
                ("bg_gates", "queue_lifecycle", {"bg_gates_status": "BG-001..015 RESOLVED"}),
                ("authorizes", "queue_lifecycle", {"authorizes": ["flight"]}),
                (
                    "inspector_construction",
                    "local_inspector",
                    {"construction_authorized": True},
                ),
                (
                    "inspector_unknown_flag",
                    "local_inspector",
                    {"flight_authorized": True},
                ),
                (
                    "decision_gate",
                    "review_decision",
                    {"resolves_human_gate": True},
                ),
            ]
            for label, key, patch in flag_cases:
                with self.subTest(case=label):
                    mut = copy.deepcopy(reports[key])
                    mut.update(patch)
                    p_mut = _write_json(tmp / f"flag-{label}.json", mut)
                    res_mut = abv.verify_bundle(artifact_paths=[p_mut], repo_root=ROOT)
                    self.assertIs(res_mut["valid"], False)
                    self.assertEqual(res_mut["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 6. Generator SHA-256 mismatch & ../ path traversal in generator.name.
            gen_mismatch = copy.deepcopy(reports["queue_lifecycle"])
            gen_mismatch["generator"]["sha256"] = "0" * 64
            p_gm = _write_json(tmp / "gen-mismatch.json", gen_mismatch)
            res_gm = abv.verify_bundle(
                artifact_paths=[p_gm], check_generator_sha256=True, repo_root=ROOT
            )
            self.assertIs(res_gm["valid"], False)
            self.assertEqual(res_gm["checks"]["generator_provenance"], abv.CHECK_FAIL)

            gen_trav = copy.deepcopy(reports["queue_lifecycle"])
            gen_trav["generator"]["name"] = "../audit.py"
            p_gt = _write_json(tmp / "gen-trav.json", gen_trav)
            res_gt = abv.verify_bundle(
                artifact_paths=[p_gt], check_generator_sha256=True, repo_root=ROOT
            )
            self.assertIs(res_gt["valid"], False)
            self.assertEqual(res_gt["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)
            self.assertEqual(res_gt["checks"]["generator_provenance"], abv.CHECK_FAIL)

            # 7. Missing handoff inputs under --replay fail closed.
            res_missing_h = abv.verify_bundle(
                artifact_paths=[bundle["artifacts"]["queue_lifecycle"]],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_missing_h["valid"], False)
            self.assertEqual(res_missing_h["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            res_missing_cmp = abv.verify_bundle(
                artifact_paths=[bundle["artifacts"]["lifecycle_comparison"]],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_missing_cmp["valid"], False)
            self.assertEqual(res_missing_cmp["checks"]["deterministic_replay"], abv.CHECK_FAIL)

    def test_dos_caps_rejected_before_replay_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            # 1. > MAX_ARTIFACTS and 0 artifacts raise UsageError.
            with self.assertRaises(abv.UsageError):
                abv.verify_bundle(artifact_paths=[], repo_root=ROOT)
            with self.assertRaises(abv.UsageError):
                abv.verify_bundle(
                    artifact_paths=[bundle["artifacts"]["queue_lifecycle"]]
                    * (abv.MAX_ARTIFACTS + 1),
                    repo_root=ROOT,
                )

            # 2. Crafted staffing-envelope/1 exceeding 512 grid cells must NOT call sweep_document.
            dos_env = copy.deepcopy(reports["staffing_envelope"])
            dos_env["parameters"]["shift_starts"] = list(range(0, 200, 1))
            dos_env["parameters"]["shift_durations"] = [10, 20, 30]
            dos_env["parameters"]["grid_cell_count"] = 200 * 3 * 4
            p_dos_env = _write_json(tmp / "dos-env.json", dos_env)
            with mock.patch(
                "staffing_envelope.sweep_document",
                side_effect=AssertionError("sweep_document must not run on >512 grid cells"),
            ):
                res_dos = abv.verify_bundle(
                    artifact_paths=[p_dos_env],
                    handoffs_path=bundle["handoffs_path"],
                    replay=True,
                    repo_root=ROOT,
                )
            self.assertIs(res_dos["valid"], False)
            self.assertEqual(res_dos["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)
            self.assertEqual(res_dos["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 2b. Crafted staffing-envelope/1 <=512 grid cells but >4096 scenario cells against loaded doc.
            many_sc_doc = {
                "schema": audit.SCHEMA_ID,
                "scenarios": [
                    {
                        "id": f"sc-{i:02d}",
                        "jobs": [{"id": "j-1", "ready_minute": 0, "due_minute": 10}],
                        "handoffs": [],
                    }
                    for i in range(10)
                ],
            }
            p_many_sc = _write_json(tmp / "many-sc.json", many_sc_doc)
            many_raw = p_many_sc.read_bytes()
            many_sha = hashlib.sha256(many_raw).hexdigest()
            dos_sc_env = copy.deepcopy(reports["staffing_envelope"])
            dos_sc_env["input"] = {
                "bytes": len(many_raw),
                "name": "many-sc.json",
                "sha256": many_sha,
            }
            # 128 starts * 1 dur * 1 rate * 1 delta * 4 policies = 512 grid cells (<=512),
            # x 10 scenarios = 5120 > 4096!
            dos_sc_env["parameters"]["shift_starts"] = list(range(0, 128))
            dos_sc_env["parameters"]["shift_durations"] = [10]
            dos_sc_env["parameters"]["review_minutes"] = [10]
            dos_sc_env["parameters"]["receipt_deltas"] = [0]
            dos_sc_env["parameters"]["horizon_minute"] = 200
            dos_sc_env["parameters"]["grid_cell_count"] = 512
            p_dos_sc = _write_json(tmp / "dos-sc-env.json", dos_sc_env)
            with mock.patch(
                "staffing_envelope.sweep_document",
                side_effect=AssertionError("sweep_document must not run on >4096 scenario cells"),
            ):
                res_dos_sc = abv.verify_bundle(
                    artifact_paths=[p_dos_sc],
                    handoffs_path=p_many_sc,
                    replay=True,
                    repo_root=ROOT,
                )
            self.assertIs(res_dos_sc["valid"], False)
            self.assertEqual(res_dos_sc["checks"]["deterministic_replay"], abv.CHECK_FAIL)

            # 3. Crafted review-triage/1 with overlapping shifts must NOT call simulate_review_triage.
            dos_tri = copy.deepcopy(reports["review_triage"])
            dos_tri["parameters"]["shifts"] = [
                {
                    "duration_minutes": 20,
                    "end_minute": 70,
                    "label": "s1",
                    "shift_index": 0,
                    "start_minute": 50,
                },
                {
                    "duration_minutes": 20,
                    "end_minute": 80,
                    "label": "s2",
                    "shift_index": 1,
                    "start_minute": 60,
                },
            ]
            p_dos_tri = _write_json(tmp / "dos-triage.json", dos_tri)
            with mock.patch(
                "review_triage.simulate_review_triage",
                side_effect=AssertionError("simulate_review_triage must not run on overlapping shifts"),
            ):
                res_tri = abv.verify_bundle(
                    artifact_paths=[p_dos_tri],
                    handoffs_path=bundle["handoffs_path"],
                    replay=True,
                    repo_root=ROOT,
                )
            self.assertIs(res_tri["valid"], False)
            self.assertEqual(res_tri["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)
            self.assertEqual(res_tri["checks"]["deterministic_replay"], abv.CHECK_FAIL)

    def test_unsafe_io_symlinks_fifo_dup_key_and_over_4300_digits_exit_2(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            valid_art = bundle["artifacts"]["review_decision"]

            # 1. Symlinked artifact.
            sym_art = tmp / "sym-art.json"
            os.symlink(valid_art, sym_art)
            res_sym = abv.verify_bundle(artifact_paths=[sym_art], repo_root=ROOT)
            self.assertIs(res_sym["valid"], False)
            self.assertIs(res_sym["unsafe_io"], True)
            self.assertEqual(res_sym["checks"]["strict_regular_file"], abv.CHECK_FAIL)

            # 2. Symlinked parent directory.
            real_sub = tmp / "real-sub"
            real_sub.mkdir()
            shutil.copy2(valid_art, real_sub / "art.json")
            sym_dir = tmp / "sym-dir"
            os.symlink(real_sub, sym_dir)
            res_sp = abv.verify_bundle(artifact_paths=[sym_dir / "art.json"], repo_root=ROOT)
            self.assertIs(res_sp["valid"], False)
            self.assertIs(res_sp["unsafe_io"], True)
            self.assertEqual(res_sp["checks"]["no_symlink_parent"], abv.CHECK_FAIL)

            # 3. FIFO non-regular artifact.
            if hasattr(os, "mkfifo"):
                fifo = tmp / "art.fifo"
                os.mkfifo(fifo)
                res_fifo = abv.verify_bundle(artifact_paths=[fifo], repo_root=ROOT)
                self.assertIs(res_fifo["valid"], False)
                self.assertIs(res_fifo["unsafe_io"], True)
                self.assertEqual(res_fifo["checks"]["strict_regular_file"], abv.CHECK_FAIL)

            # 4. Duplicate key JSON artifact -> unsafe_io=True and CLI exit 2.
            dup_art = tmp / "dup.json"
            dup_art.write_text('{"schema": "a", "schema": "b"}\n', encoding="utf-8")
            res_dup = abv.verify_bundle(artifact_paths=[dup_art], repo_root=ROOT)
            self.assertIs(res_dup["valid"], False)
            self.assertIs(res_dup["unsafe_io"], True)
            self.assertEqual(res_dup["checks"]["strict_json"], abv.CHECK_FAIL)
            dup_out: list[str] = []
            with mock.patch("sys.stdout.write", side_effect=dup_out.append):
                rc_dup = abv.main(["verify", str(dup_art), "--json"])
            self.assertEqual(rc_dup, 2)
            dup_parsed = json.loads("".join(dup_out))
            self.assertIs(dup_parsed["unsafe_io"], True)
            self.assertEqual(dup_parsed["checks"]["strict_json"], abv.CHECK_FAIL)

            # 5. >4300-digit integer in artifact AND in --handoffs -> unsafe_io=True and exit 2.
            huge_art = tmp / "huge-int.json"
            huge_art.write_text('{"n": ' + ("9" * 4305) + "}\n", encoding="utf-8")
            res_huge = abv.verify_bundle(artifact_paths=[huge_art], repo_root=ROOT)
            self.assertIs(res_huge["valid"], False)
            self.assertIs(res_huge["unsafe_io"], True)
            self.assertEqual(res_huge["checks"]["strict_json"], abv.CHECK_FAIL)

            res_huge_h = abv.verify_bundle(
                artifact_paths=[valid_art],
                handoffs_path=huge_art,
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_huge_h["valid"], False)
            self.assertIs(res_huge_h["unsafe_io"], True)
            self.assertEqual(res_huge_h["checks"]["strict_json"], abv.CHECK_FAIL)

            # 6. Non-finite JSON (NaN) -> unsafe_io=True and CLI exit 2.
            nan_art = tmp / "nan.json"
            nan_art.write_text('{"x": NaN}\n', encoding="utf-8")
            res_nan = abv.verify_bundle(artifact_paths=[nan_art], repo_root=ROOT)
            self.assertIs(res_nan["valid"], False)
            self.assertIs(res_nan["unsafe_io"], True)
            self.assertEqual(res_nan["checks"]["strict_json"], abv.CHECK_FAIL)
            nan_out: list[str] = []
            with mock.patch("sys.stdout.write", side_effect=nan_out.append):
                rc_nan = abv.main(["verify", str(nan_art), "--json"])
            self.assertEqual(rc_nan, 2)

    def test_explorer_html_checks_and_cli_hygiene_preflight_and_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            valid_art = bundle["artifacts"]["review_decision"]

            # 1. Tampered Explorer HTML fails explorer_html check.
            bad_html = tmp / "bad-explorer.html"
            bad_html.write_text(
                "<!DOCTYPE html><html><head></head><body>"
                "<script src='https://evil.example/a.js'></script></body></html>",
                encoding="utf-8",
            )
            res_html = abv.verify_bundle(
                artifact_paths=[valid_art],
                explorer_html_path=bad_html,
                repo_root=ROOT,
            )
            self.assertIs(res_html["valid"], False)
            self.assertEqual(res_html["checks"]["explorer_html"], abv.CHECK_FAIL)

            # 2. Unanchored --repo-root fails closed under --check-explorer-determinism.
            res_unanchored = abv.verify_bundle(
                artifact_paths=[valid_art],
                explorer_html_path=ROOT / "docs" / "index.html",
                check_explorer_determinism=True,
                repo_root=tmp,
            )
            self.assertIs(res_unanchored["valid"], False)
            self.assertEqual(res_unanchored["checks"]["explorer_html"], abv.CHECK_FAIL)

            # 3. Preflight bad --out BEFORE evaluating (existing file for verify, symlink for check).
            existing_out = tmp / "existing.json"
            existing_out.write_text("{}\n", encoding="utf-8")
            err_buf: list[str] = []
            with mock.patch(
                "artifact_bundle_verify.verify_bundle",
                side_effect=AssertionError("must not evaluate verify_bundle on existing --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                rc_ex = abv.main(["verify", str(valid_art), "--out", str(existing_out)])
            self.assertEqual(rc_ex, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

            sym_out = tmp / "sym-out.json"
            os.symlink(tmp / "target.json", sym_out)
            err_buf2: list[str] = []
            with mock.patch(
                "artifact_bundle_verify.evaluate_check",
                side_effect=AssertionError("must not evaluate_check on symlink --out"),
            ), mock.patch("sys.stderr.write", side_effect=err_buf2.append):
                rc_sym = abv.main(["check", "--out", str(sym_out)])
            self.assertEqual(rc_sym, 2)
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf2))

            # 4. Stdout --json byte limit returns exit 2 with empty stdout.
            out_buf: list[str] = []
            err_buf3: list[str] = []
            with mock.patch("sys.stdout.write", side_effect=out_buf.append), mock.patch(
                "sys.stderr.write", side_effect=err_buf3.append
            ):
                rc_cap = abv.main(
                    ["verify", str(valid_art), "--max-output-bytes", "32", "--json"]
                )
            self.assertEqual(rc_cap, 2)
            self.assertEqual("".join(out_buf), "")
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf3))

            # 5. --repo-root symlinked parent rejected with exit 2 and redacted stderr.
            real_parent = tmp / "real-parent"
            real_parent.mkdir()
            child_repo = real_parent / "repo"
            child_repo.mkdir()
            sym_parent = tmp / "sym-parent"
            os.symlink(real_parent, sym_parent)
            err_buf4: list[str] = []
            with mock.patch("sys.stderr.write", side_effect=err_buf4.append):
                rc_sp = abv.main(["check", "--repo-root", str(sym_parent / "repo")])
            self.assertEqual(rc_sp, 2)
            stderr_text = "".join(err_buf4)
            self.assertIn("USAGE_ERROR", stderr_text)
            self.assertIsNone(cli_hygiene.find_host_path_leak(stderr_text))

            # 6. check --json stdout byte cap returns exit 2 with empty stdout.
            fake_chk = {"valid": True, "unsafe_io": False, "summary": {}, "checks": {}, "errors": []}
            chk_out: list[str] = []
            chk_err: list[str] = []
            with mock.patch("artifact_bundle_verify.evaluate_check", return_value=fake_chk), mock.patch(
                "artifact_bundle_verify.MAX_CHECK_OUTPUT_BYTES", 10
            ), mock.patch("sys.stdout.write", side_effect=chk_out.append), mock.patch(
                "sys.stderr.write", side_effect=chk_err.append
            ):
                rc_chk_cap = abv.main(["check", "--json"])
            self.assertEqual(rc_chk_cap, 2)
            self.assertEqual("".join(chk_out), "")
            self.assertIn("REPORT_WRITE_FAILED", "".join(chk_err))

            # 7. check --out allows atomic overwrite of an existing regular file.
            chk_file = tmp / "check-out.json"
            chk_file.write_text('{"old": true}\n', encoding="utf-8")
            chk_out2: list[str] = []
            with mock.patch("artifact_bundle_verify.evaluate_check", return_value=fake_chk), mock.patch(
                "sys.stdout.write", side_effect=chk_out2.append
            ):
                rc_chk_ow = abv.main(["check", "--out", str(chk_file), "--json"])
            self.assertEqual(rc_chk_ow, 0)
            self.assertEqual(json.loads(chk_file.read_text(encoding="utf-8")), fake_chk)


class ArtifactBundleSelfCheckTests(unittest.TestCase):
    def test_evaluate_check_passes_deterministically_on_live_repo(self):
        rep1 = abv.evaluate_check(ROOT)
        rep2 = abv.evaluate_check(ROOT)
        self.assertIs(rep1["valid"], True, rep1["errors"])
        self.assertIs(rep1["unsafe_io"], False)
        self.assertEqual(rep1["schema"], abv.SCHEMA_CHECK)
        self.assertEqual(rep1["checks"], {k: abv.CHECK_PASS for k in abv.SELF_CHECK_KEYS})
        self.assertEqual(rep1["authorizes"], [])
        self.assertEqual(rep1["bg_gates_status"], "BG-001..015 UNRESOLVED")
        for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertIs(rep1[flag], expected, flag)
        self.assertEqual(
            cli_hygiene.canonical_json_bytes(rep1),
            cli_hygiene.canonical_json_bytes(rep2),
        )
        _assert_float_free(self, rep1)
        serialized = cli_hygiene.canonical_json_bytes(rep1).decode("utf-8")
        self.assertIsNone(cli_hygiene.find_host_path_leak(serialized))

    def test_evaluate_check_fails_closed_on_isolated_repo_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            iso = _copy_repo_for_isolation(Path(directory).resolve())
            # Tamper pinned handoffs.json inside isolated copy.
            (iso / "handoffs.json").write_text("{}\n", encoding="utf-8")
            rep = abv.evaluate_check(iso)
            self.assertIs(rep["valid"], False)
            self.assertEqual(rep["checks"]["pinned_inputs"], abv.CHECK_FAIL)
            _assert_float_free(self, rep)
            serialized = cli_hygiene.canonical_json_bytes(rep).decode("utf-8")
            self.assertNotIn(str(iso), serialized)
            self.assertIsNone(cli_hygiene.find_host_path_leak(serialized))


class ArtifactBundleHardeningRegressionTests(unittest.TestCase):
    def test_c1_omitted_nullable_required_keys_fail_closed_without_keyerror(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            cases = [
                ("queue_lifecycle", "receipt_latency_sweep", None),
                ("review_triage", "policy_comparison", None),
                ("staffing_envelope", "sla_max_wait", "parameters"),
            ]
            for rep_key, field, container in cases:
                with self.subTest(rep_key=rep_key, field=field):
                    mut = copy.deepcopy(reports[rep_key])
                    if container is None:
                        del mut[field]
                    else:
                        del mut[container][field]
                    p = _write_json(tmp / f"omit-{rep_key}-{field}.json", mut)
                    for do_replay in (False, True):
                        res = abv.verify_bundle(
                            artifact_paths=[p],
                            handoffs_path=bundle["handoffs_path"],
                            replay=do_replay,
                            repo_root=ROOT,
                        )
                        self.assertIs(res["valid"], False)
                        self.assertEqual(res["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

    def test_c2_huge_int_10_pow_400_in_numeric_fields_rejected_without_overflow(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]
            huge = 10**400

            # 1. queue-lifecycle net_queue_minutes_per_shifted_handoff_minute
            ql = copy.deepcopy(reports["queue_lifecycle"])
            ql["receipt_latency_sweep"]["rows"][1][
                "net_queue_minutes_per_shifted_handoff_minute"
            ] = huge
            p_ql = _write_json(tmp / "huge-net.json", ql)
            res_ql = abv.verify_bundle(artifact_paths=[p_ql], repo_root=ROOT)
            self.assertIs(res_ql["valid"], False)

            # 2. review-triage mean_wait_minutes, shift_utilization_pct, shift_reports.utilization_pct
            for field_case in ("mean_wait", "shift_util", "sr_util"):
                with self.subTest(field_case=field_case):
                    rt = copy.deepcopy(reports["review_triage"])
                    if field_case == "mean_wait":
                        rt["summary"]["mean_wait_minutes"] = huge
                    elif field_case == "shift_util":
                        rt["summary"]["shift_utilization_pct"] = huge
                    else:
                        rt["shift_reports"][0]["utilization_pct"] = huge
                    p_rt = _write_json(tmp / f"huge-{field_case}.json", rt)
                    res_rt = abv.verify_bundle(artifact_paths=[p_rt], repo_root=ROOT)
                    self.assertIs(res_rt["valid"], False)

            # 3. staffing-envelope shift_utilization_ratio
            env = copy.deepcopy(reports["staffing_envelope"])
            env["document"]["cells"][0]["shift_utilization_ratio"] = huge
            p_env = _write_json(tmp / "huge-ratio.json", env)
            res_env = abv.verify_bundle(artifact_paths=[p_env], repo_root=ROOT)
            self.assertIs(res_env["valid"], False)
            self.assertEqual(res_env["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

    def test_c3_unhashable_list_or_dict_in_enum_fields_rejected_without_typeerror(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            for bad_val in ([], {}):
                # dependency_issues[*].reason
                ins = copy.deepcopy(reports["local_inspector"])
                ins["dependency_issues"] = [
                    {
                        "job_id": "bw-016-restoration-photos",
                        "prerequisite_id": "bw-009-stockpile-photos",
                        "reason": bad_val,
                    }
                ]
                res_ins = abv.verify_bundle(
                    artifact_paths=[_write_json(tmp / f"unhash-reason-{type(bad_val).__name__}.json", ins)],
                    repo_root=ROOT,
                )
                self.assertIs(res_ins["valid"], False)
                self.assertEqual(res_ins["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

                # strict-audit jobs[*].status
                sa = copy.deepcopy(reports["strict_audit"])
                sa["audits"][0]["jobs"][0]["status"] = bad_val
                res_sa = abv.verify_bundle(
                    artifact_paths=[_write_json(tmp / f"unhash-sa-{type(bad_val).__name__}.json", sa)],
                    repo_root=ROOT,
                )
                self.assertIs(res_sa["valid"], False)
                self.assertEqual(res_sa["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

                # review-decision status
                rd = copy.deepcopy(reports["review_decision"])
                rd["status"] = bad_val
                res_rd = abv.verify_bundle(
                    artifact_paths=[_write_json(tmp / f"unhash-rd-{type(bad_val).__name__}.json", rd)],
                    repo_root=ROOT,
                )
                self.assertIs(res_rd["valid"], False)
                self.assertEqual(res_rd["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

                # review-triage job_outcomes[*].outcome
                rt = copy.deepcopy(reports["review_triage"])
                rt["job_outcomes"][0]["outcome"] = bad_val
                res_rt = abv.verify_bundle(
                    artifact_paths=[_write_json(tmp / f"unhash-rt-{type(bad_val).__name__}.json", rt)],
                    repo_root=ROOT,
                )
                self.assertIs(res_rt["valid"], False)
                self.assertEqual(res_rt["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

    def test_i1_non_replay_bool_float_type_spoofing_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            # 1. queue-lifecycle scenario horizon_minute = 55.0
            ql_h = copy.deepcopy(reports["queue_lifecycle"])
            ql_h["scenarios"][0]["horizon_minute"] = float(ql_h["scenarios"][0]["horizon_minute"])
            res_h = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "spoof-sc-h.json", ql_h)], repo_root=ROOT
            )
            self.assertIs(res_h["valid"], False)
            self.assertEqual(res_h["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 2. queue-lifecycle sweep row delta_minutes = False (== 0 in Python)
            ql_d = copy.deepcopy(reports["queue_lifecycle"])
            ql_d["receipt_latency_sweep"]["rows"][0]["delta_minutes"] = False
            res_d = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "spoof-delta.json", ql_d)], repo_root=ROOT
            )
            self.assertIs(res_d["valid"], False)
            self.assertEqual(res_d["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 3. review-triage policy_comparison integer field = True / False / float
            rt_pc = copy.deepcopy(reports["review_triage"])
            pol = rt_pc["parameters"]["policy"]
            rt_pc["policy_comparison"][pol]["triaged_transient_churn_count"] = False
            res_pc = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "spoof-pc.json", rt_pc)], repo_root=ROOT
            )
            self.assertIs(res_pc["valid"], False)
            self.assertEqual(res_pc["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 4. staffing-envelope parameters.max_grid_cells = 512.0 & max_scenario_cells = 4096.0
            for field in ("max_grid_cells", "max_scenario_cells"):
                with self.subTest(field=field):
                    env = copy.deepcopy(reports["staffing_envelope"])
                    env["parameters"][field] = float(env["parameters"][field])
                    res_e = abv.verify_bundle(
                        artifact_paths=[_write_json(tmp / f"spoof-{field}.json", env)],
                        repo_root=ROOT,
                    )
                    self.assertIs(res_e["valid"], False)
                    self.assertEqual(res_e["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

    def test_i2_hygiene_and_replay_tristate_when_artifacts_fail_io(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            valid_art = bundle["artifacts"]["review_decision"]

            # 1. [symlink_artifact] with valid --handoffs -> hygiene_and_privacy NOT pass, replay NOT fail.
            sym = tmp / "sym.json"
            os.symlink(valid_art, sym)
            res_sym = abv.verify_bundle(
                artifact_paths=[sym],
                handoffs_path=bundle["handoffs_path"],
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_sym["valid"], False)
            self.assertIs(res_sym["unsafe_io"], True)
            self.assertEqual(res_sym["checks"]["hygiene_and_privacy"], abv.CHECK_NOT_EVALUATED)
            self.assertEqual(res_sym["checks"]["deterministic_replay"], abv.CHECK_NOT_EVALUATED)

            # 2. [valid_artifact, missing_artifact] -> hygiene_and_privacy NOT pass (subset scanned).
            res_sub = abv.verify_bundle(
                artifact_paths=[valid_art, tmp / "does-not-exist.json"],
                repo_root=ROOT,
            )
            self.assertIs(res_sub["valid"], False)
            self.assertIs(res_sub["unsafe_io"], True)
            self.assertEqual(res_sub["checks"]["hygiene_and_privacy"], abv.CHECK_NOT_EVALUATED)

    def test_i3_review_decision_unknown_keys_and_strict_audit_consistency_non_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]

            # 1. Injected fail-closed/unknown fields on review-decision/1 rejected without replay.
            for patch in (
                {"controls_flight": True},
                {"authorizes": ["flight"]},
                {"bg_gates_status": "BG-001..015 RESOLVED"},
            ):
                rd = copy.deepcopy(reports["review_decision"])
                rd.update(patch)
                res_rd = abv.verify_bundle(
                    artifact_paths=[_write_json(tmp / f"rd-extra-{list(patch)[0]}.json", rd)],
                    repo_root=ROOT,
                )
                self.assertIs(res_rd["valid"], False)
                self.assertEqual(res_rd["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # 2. Duplicate job_id in strict-audit/1 rejected without replay.
            sa_dup = copy.deepcopy(reports["strict_audit"])
            sa_dup["audits"][0]["jobs"].append(copy.deepcopy(sa_dup["audits"][0]["jobs"][0]))
            sa_dup["audits"][0]["job_count"] += 1
            st0 = sa_dup["audits"][0]["jobs"][0]["status"]
            sa_dup["audits"][0]["summary"][st0] += 1
            res_dup = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "sa-dup-job.json", sa_dup)], repo_root=ROOT
            )
            self.assertIs(res_dup["valid"], False)
            self.assertEqual(res_dup["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # 3. Inconsistent status vs evidence_recorded/completed_minute in strict-audit/1 rejected without replay.
            mutated_unconfirmed = False
            sa_inc = copy.deepcopy(reports["strict_audit"])
            for aud in sa_inc["audits"]:
                for j in aud["jobs"]:
                    if j["status"] == "unconfirmed":
                        j["evidence_recorded"] = True
                        mutated_unconfirmed = True
                        break
                if mutated_unconfirmed:
                    break
            self.assertTrue(mutated_unconfirmed, "expected an unconfirmed job to mutate")
            res_inc = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "sa-inconsistent.json", sa_inc)], repo_root=ROOT
            )
            self.assertIs(res_inc["valid"], False)
            self.assertEqual(res_inc["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # Also check confirmed_on_time with evidence_recorded=False.
            mutated_conf = False
            sa_conf = copy.deepcopy(reports["strict_audit"])
            for aud in sa_conf["audits"]:
                for j in aud["jobs"]:
                    if j["status"] == "confirmed_on_time":
                        j["evidence_recorded"] = False
                        mutated_conf = True
                        break
                if mutated_conf:
                    break
            self.assertTrue(mutated_conf, "expected a confirmed_on_time job to mutate")
            res_conf = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "sa-conf-inc.json", sa_conf)], repo_root=ROOT
            )
            self.assertIs(res_conf["valid"], False)
            self.assertEqual(res_conf["checks"]["internal_conservation"], abv.CHECK_FAIL)

    def test_m1_m2_m3_url_schemes_envelope_cell_duplicate_scenario_and_seven_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            bundle = _generate_seven_schema_bundle(tmp)
            reports = bundle["reports"]
            valid_art = bundle["artifacts"]["review_decision"]

            # M1: ftp:// and wss:// URLs in Explorer HTML rejected.
            base_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
            for scheme_url in ("ftp://evil.example/data", "wss://evil.example/stream"):
                with self.subTest(url=scheme_url):
                    bad_html = tmp / f"bad-{scheme_url.split(':')[0]}.html"
                    bad_html.write_text(base_html + f"<!-- {scheme_url} -->", encoding="utf-8")
                    res = abv.verify_bundle(
                        artifact_paths=[valid_art], explorer_html_path=bad_html, repo_root=ROOT
                    )
                    self.assertIs(res["valid"], False)
                    self.assertEqual(res["checks"]["explorer_html"], abv.CHECK_FAIL)

            # M2a: duplicate scenario IDs in queue-lifecycle/1 rejected without replay.
            ql_dup_sc = copy.deepcopy(reports["queue_lifecycle"])
            ql_dup_sc["scenarios"].append(copy.deepcopy(ql_dup_sc["scenarios"][0]))
            res_ql_dup = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "ql-dup-sc.json", ql_dup_sc)], repo_root=ROOT
            )
            self.assertIs(res_ql_dup["valid"], False)
            self.assertEqual(res_ql_dup["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # M2b: staffing-envelope cell invalid policy, triage-minute mismatch, and wait/carryover mismatch.
            env_pol = copy.deepcopy(reports["staffing_envelope"])
            env_pol["document"]["cells"][0]["policy"] = "bogus_policy"
            res_ep = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "env-bad-pol.json", env_pol)], repo_root=ROOT
            )
            self.assertIs(res_ep["valid"], False)
            self.assertEqual(res_ep["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            env_tm = copy.deepcopy(reports["staffing_envelope"])
            env_tm["document"]["cells"][0]["total_triage_minutes"] = 1
            res_etm = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "env-bad-tm.json", env_tm)], repo_root=ROOT
            )
            self.assertIs(res_etm["valid"], False)
            self.assertEqual(res_etm["checks"]["internal_conservation"], abv.CHECK_FAIL)

            env_mw = copy.deepcopy(reports["staffing_envelope"])
            # Flip max_triage_wait_minutes on a cell with untriaged_persistent_count > 0 or == 0.
            cell0 = env_mw["document"]["cells"][0]
            if cell0["untriaged_persistent_count"] > 0:
                cell0["max_triage_wait_minutes"] = 5
            else:
                cell0["max_triage_wait_minutes"] = None
                cell0["sla_satisfied"] = False
            res_emw = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "env-bad-mw.json", env_mw)], repo_root=ROOT
            )
            self.assertIs(res_emw["valid"], False)
            self.assertEqual(res_emw["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # M2c: local-inspector-receipt/1 with compare_from_minute > as_of_minute must not pass replay_ready.
            ins_rev = copy.deepcopy(reports["local_inspector"])
            ins_rev["compare_from_minute"] = 55
            ins_rev["as_of_minute"] = 46
            p_ins_rev = _write_json(tmp / "ins-rev.json", ins_rev)
            with mock.patch(
                "queue_lifecycle.analyze_scenario",
                side_effect=AssertionError("must not replay when compare_from > as_of"),
            ):
                res_ir = abv.verify_bundle(
                    artifact_paths=[p_ins_rev],
                    handoffs_path=bundle["handoffs_path"],
                    replay=True,
                    repo_root=ROOT,
                )
            self.assertIs(res_ir["valid"], False)
            self.assertEqual(res_ir["checks"]["internal_conservation"], abv.CHECK_FAIL)

            # M3: PINNED_CHECK_FILES includes all 7 pins (including strict_inputs.py).
            pin_names = [row[0] for row in abv.PINNED_CHECK_FILES]
            self.assertEqual(len(pin_names), 7)
            self.assertIn("strict_inputs.py", pin_names)

    def test_r2_nullable_max_delay_and_missing_review_decision_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()

            # I-R2-1: Valid handoffs=[] document produces summary.max_delay_minutes = None.
            empty_handoffs_doc = {
                "schema": audit.SCHEMA_ID,
                "scenarios": [
                    {
                        "id": "no-handoffs-sc",
                        "jobs": [{"id": "j-1", "ready_minute": 5, "due_minute": 20}],
                        "handoffs": [],
                    }
                ],
            }
            p_doc = _write_json(tmp / "no-handoffs.json", empty_handoffs_doc)
            raw_doc = p_doc.read_bytes()
            sha_doc = hashlib.sha256(raw_doc).hexdigest()
            ql_empty = queue_lifecycle.analyze_document(
                empty_handoffs_doc,
                input_name="no-handoffs.json",
                input_sha256=sha_doc,
                input_bytes=len(raw_doc),
                include_latency_sweep=True,
            )
            self.assertIsNone(ql_empty["scenarios"][0]["summary"]["max_delay_minutes"])

            p_ql_ok = _write_json(tmp / "ql-empty-ok.json", ql_empty)
            res_ok = abv.verify_bundle(
                artifact_paths=[p_ql_ok],
                handoffs_path=p_doc,
                replay=True,
                repo_root=ROOT,
            )
            self.assertIs(res_ok["valid"], True, res_ok["errors"])
            self.assertEqual(res_ok["checks"]["deterministic_replay"], abv.CHECK_PASS)

            # Deleting max_delay_minutes or spoofing bool/float/out-of-range fails closed.
            ql_del = copy.deepcopy(ql_empty)
            del ql_del["scenarios"][0]["summary"]["max_delay_minutes"]
            res_del = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "ql-del-md.json", ql_del)], repo_root=ROOT
            )
            self.assertIs(res_del["valid"], False)
            self.assertEqual(res_del["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            for bad_label, bad_val in (("bool", False), ("float", 0.0), ("oob", 10081)):
                with self.subTest(bad_max_delay=bad_label):
                    ql_bad = copy.deepcopy(ql_empty)
                    ql_bad["scenarios"][0]["summary"]["max_delay_minutes"] = bad_val
                    res_bad = abv.verify_bundle(
                        artifact_paths=[_write_json(tmp / f"ql-bad-md-{bad_label}.json", ql_bad)],
                        repo_root=ROOT,
                    )
                    self.assertIs(res_bad["valid"], False)
                    self.assertEqual(res_bad["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

            # M-R2-1: Deleting nullable evidence_recorded on overdue/pending review-decision/1 fails closed without replay.
            rd_overdue = review_decision.build_review_decision(
                empty_handoffs_doc,
                queue_sha256=sha_doc,
                job_id="j-1",
                decision="deferred",
                as_of=25,
            )
            self.assertEqual(rd_overdue["status"], "overdue")
            self.assertIsNone(rd_overdue["evidence_recorded"])
            del rd_overdue["evidence_recorded"]
            res_rd_miss = abv.verify_bundle(
                artifact_paths=[_write_json(tmp / "rd-miss-ev.json", rd_overdue)],
                repo_root=ROOT,
            )
            self.assertIs(res_rd_miss["valid"], False)
            self.assertEqual(res_rd_miss["checks"]["schema_and_fail_closed"], abv.CHECK_FAIL)

    def test_validate_analytical_artifact_public_dispatcher_across_all_7_schemas(self):
        expected_keys = {
            "schema",
            "schema_errs",
            "cons_errs",
            "lineage",
            "generator",
            "replay_ready",
        }
        # 1. Fail-closed on non-dict top-level inputs
        for bad_obj in (None, [], "text", 42, True):
            res = abv.validate_analytical_artifact(bad_obj, label="bad-top")
            self.assertEqual(set(res.keys()), expected_keys)
            self.assertIsNone(res["schema"])
            self.assertTrue(res["schema_errs"])
            self.assertIn("bad-top", res["schema_errs"][0])
            self.assertEqual(res["cons_errs"], [])
            self.assertIsNone(res["lineage"])
            self.assertIsNone(res["generator"])
            self.assertIs(res["replay_ready"], False)

        # 2. Fail-closed on missing / non-string / unsupported schema
        for bad_schema in (None, 123, "synthetic-aerial-artifact-bundle-export/1", "unknown/1"):
            payload: dict[str, Any] = {} if bad_schema is None else {"schema": bad_schema}
            res = abv.validate_analytical_artifact(payload, label="bad-sc")
            self.assertEqual(set(res.keys()), expected_keys)
            self.assertIsNone(res["schema"])
            self.assertTrue(res["schema_errs"])
            self.assertIn("bad-sc", res["schema_errs"][0])
            self.assertEqual(res["cons_errs"], [])
            self.assertIs(res["replay_ready"], False)

        # Fallback label when empty or non-string
        res_lbl = abv.validate_analytical_artifact([], label="")
        self.assertTrue(res_lbl["schema_errs"][0].startswith("artifact:"))

        # 3. Valid dispatch across all 7 analytical schemas
        h_deps = ROOT / "handoffs-with-dependencies.json"
        h_base = ROOT / "handoffs.json"
        raw_deps = h_deps.read_bytes()
        sha_deps = hashlib.sha256(raw_deps).hexdigest()
        doc_deps = json.loads(raw_deps.decode("utf-8"))
        raw_base = h_base.read_bytes()
        sha_base = hashlib.sha256(raw_base).hexdigest()
        doc_base = json.loads(raw_base.decode("utf-8"))

        strict_audit = queue_lifecycle.run_strict_audit_file(
            h_deps, as_of=55, compare_from=46, expected_sha256=sha_deps
        )
        ql_art = queue_lifecycle.analyze_document(
            doc_deps,
            input_name=h_deps.name,
            input_sha256=sha_deps,
            input_bytes=len(raw_deps),
            include_latency_sweep=False,
        )
        rd_art = review_decision.build_review_decision(
            doc_deps,
            queue_sha256=sha_deps,
            job_id="bw-016-restoration-photos",
            decision="acknowledged_in_simulation",
            as_of=55,
        )
        rt_art = review_triage.simulate_review_triage(
            doc_deps,
            shifts=[("shift-01", 55, 75)],
            review_minutes_per_item=10,
            policy=review_triage.POLICY_ROOT_CAUSE_FIRST,
            input_name=h_deps.name,
            input_sha256=sha_deps,
            input_bytes=len(raw_deps),
        )
        cmp_art = review_triage.compare_handoff_documents(
            doc_base,
            doc_deps,
            baseline_name=h_base.name,
            baseline_sha256=sha_base,
            baseline_bytes=len(raw_base),
            candidate_name=h_deps.name,
            candidate_sha256=sha_deps,
            candidate_bytes=len(raw_deps),
        )
        se_art = staffing_envelope.sweep_document(
            doc_deps,
            shift_starts=[55],
            shift_durations=[20],
            review_minutes=[10],
            receipt_deltas=[0],
            sla_max_wait=20,
            policies=[review_triage.POLICY_ROOT_CAUSE_FIRST],
            input_name=h_deps.name,
            input_sha256=sha_deps,
            input_bytes=len(raw_deps),
        )
        lir_art = _build_local_inspector_receipt(
            doc_deps, raw=raw_deps, source_name=h_deps.name
        )

        all_seven = [strict_audit, ql_art, rd_art, rt_art, cmp_art, se_art, lir_art]
        self.assertEqual(
            tuple(a["schema"] for a in all_seven),
            abv.SUPPORTED_ARTIFACT_SCHEMAS,
        )
        for art in all_seven:
            with self.subTest(schema=art["schema"]):
                res = abv.validate_analytical_artifact(art, label=art["schema"])
                self.assertEqual(set(res.keys()), expected_keys)
                self.assertEqual(res["schema"], art["schema"])
                self.assertEqual(res["schema_errs"], [])
                self.assertEqual(res["cons_errs"], [])
                self.assertIsNotNone(res["lineage"])
                self.assertIs(res["replay_ready"], True)

        # 4. Inner conservation tamper detected via public dispatcher
        rt_bad = copy.deepcopy(rt_art)
        rt_bad["summary"]["untriaged_persistent_count"] += 1
        res_bad = abv.validate_analytical_artifact(rt_bad, label="rt-tamper")
        self.assertEqual(res_bad["schema"], abv.SCHEMA_REVIEW_TRIAGE)
        self.assertEqual(res_bad["schema_errs"], [])
        self.assertTrue(res_bad["cons_errs"])


if __name__ == "__main__":
    unittest.main()
