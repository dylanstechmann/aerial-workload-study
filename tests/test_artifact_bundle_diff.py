from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import artifact_bundle_diff as abd
import artifact_bundle_export as abe
import artifact_bundle_verify as abv
import cli_hygiene
import explorer_report_inspector as eri
import review_triage
from tests import _node_harness


ROOT = Path(__file__).resolve().parent.parent
HOST_MARKER = "/" + "workspace/"
DEP_PATH = ROOT / "handoffs-with-dependencies.json"
BASE_PATH = ROOT / "handoffs.json"
DELAYED_PATH = ROOT / "handoffs-with-delayed-evidence.json"


def _contains_float(obj) -> bool:
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            return True
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False


def _export_canonical_bundle(
    out_dir: Path,
    *,
    handoffs_path: Path,
    baseline_path: Path | None = None,
    shifts=None,
    triage_policy: str = review_triage.POLICY_ROOT_CAUSE_FIRST,
    as_of: int | None = 55,
    compare_from: int | None = 46,
    envelope_shift_starts=None,
    envelope_shift_durations=None,
    envelope_review_minutes=None,
    envelope_sla_max_wait: int | None = 20,
    decision_job_id: str | None = None,
    decision: str | None = None,
    decision_as_of: int | None = None,
    include_handoffs: bool = True,
) -> dict:
    return abe.export_bundle(
        handoffs_path=handoffs_path,
        out_dir=out_dir,
        baseline_path=baseline_path,
        as_of=as_of,
        compare_from=compare_from,
        shifts=shifts if shifts is not None else [("shift-01", 55, 75)],
        triage_policy=triage_policy,
        triage_review_minutes=10,
        envelope_shift_starts=envelope_shift_starts if envelope_shift_starts is not None else [55],
        envelope_shift_durations=(
            envelope_shift_durations if envelope_shift_durations is not None else [20, 30]
        ),
        envelope_review_minutes=(
            envelope_review_minutes if envelope_review_minutes is not None else [10]
        ),
        envelope_sla_max_wait=envelope_sla_max_wait,
        decision_job_id=decision_job_id,
        decision=decision,
        decision_as_of=decision_as_of,
        include_handoffs=include_handoffs,
        repo_root=ROOT,
    )


def _assert_antisymmetric_pair(tc: unittest.TestCase, ab: dict, ba: dict) -> None:
    """Assert exact mathematical antisymmetry between diff(A, B) and diff(B, A)."""
    tc.assertIs(ab["valid"], True, ab["errors"])
    tc.assertIs(ba["valid"], True, ba["errors"])
    tc.assertIs(ab["unsafe_io"], False)
    tc.assertIs(ba["unsafe_io"], False)

    s_ab, s_ba = ab["summary"], ba["summary"]
    tc.assertEqual(s_ab["identical"], s_ba["identical"])
    tc.assertEqual(s_ab["compared_schema_count"], s_ba["compared_schema_count"])
    tc.assertEqual(s_ab["identical_schema_count"], s_ba["identical_schema_count"])
    tc.assertEqual(s_ab["changed_schema_count"], s_ba["changed_schema_count"])
    tc.assertEqual(s_ab["added_schema_count"], s_ba["removed_schema_count"])
    tc.assertEqual(s_ab["removed_schema_count"], s_ba["added_schema_count"])
    tc.assertEqual(s_ab["generator_drift_count"], s_ba["generator_drift_count"])
    tc.assertEqual(s_ab["regression_count"], s_ba["improvement_count"])
    tc.assertEqual(s_ab["improvement_count"], s_ba["regression_count"])

    d_ab, d_ba = ab["diff"], ba["diff"]
    tc.assertEqual(d_ab["identical"], d_ba["identical"])

    # Bundle metadata antisymmetry
    tc.assertEqual(ab["bundles"]["before"], ba["bundles"]["after"])
    tc.assertEqual(ab["bundles"]["after"], ba["bundles"]["before"])

    # Schema inventory antisymmetry
    inv_swap = {
        "identical": "identical",
        "changed": "changed",
        "added": "removed",
        "removed": "added",
        "absent": "absent",
    }
    for schema in abv.SUPPORTED_ARTIFACT_SCHEMAS:
        x = d_ab["schema_inventory"][schema]
        y = d_ba["schema_inventory"][schema]
        tc.assertEqual(x["status"], inv_swap[y["status"]], schema)
        tc.assertEqual(x["before_name"], y["after_name"], schema)
        tc.assertEqual(x["after_name"], y["before_name"], schema)
        tc.assertEqual(x["before_sha256"], y["after_sha256"], schema)
        tc.assertEqual(x["after_sha256"], y["before_sha256"], schema)
        tc.assertEqual(x["before_bytes"], y["after_bytes"], schema)
        tc.assertEqual(x["after_bytes"], y["before_bytes"], schema)
        if x["bytes_delta"] is None:
            tc.assertIsNone(y["bytes_delta"])
        else:
            tc.assertEqual(x["bytes_delta"], -y["bytes_delta"])

    # Generator drift antisymmetry
    tc.assertEqual(len(d_ab["generator_drift"]), len(d_ba["generator_drift"]))
    for gx, gy in zip(d_ab["generator_drift"], d_ba["generator_drift"]):
        tc.assertEqual(gx["schema"], gy["schema"])
        tc.assertEqual(gx["before"], gy["after"])
        tc.assertEqual(gx["after"], gy["before"])
        tc.assertEqual(gx["name_changed"], gy["name_changed"])
        tc.assertEqual(gx["version_changed"], gy["version_changed"])
        tc.assertEqual(gx["sha256_changed"], gy["sha256_changed"])

    # Lineage diff antisymmetry
    for role in ("primary", "baseline", "candidate"):
        lx = d_ab["handoffs_lineage_diff"][role]
        ly = d_ba["handoffs_lineage_diff"][role]
        tc.assertEqual(lx["before_sha256"], ly["after_sha256"], role)
        tc.assertEqual(lx["after_sha256"], ly["before_sha256"], role)
        tc.assertEqual(lx["changed"], ly["changed"], role)
        tc.assertEqual(lx["before_bytes"], ly["after_bytes"], role)
        tc.assertEqual(lx["after_bytes"], ly["before_bytes"], role)
        if lx["bytes_delta"] is None:
            tc.assertIsNone(ly["bytes_delta"])
        else:
            tc.assertEqual(lx["bytes_delta"], -ly["bytes_delta"])

    # Regressions <-> Improvements ledger swap
    def _invert_ledger(entries):
        return [
            {
                "schema": e["schema"],
                "scope": e["scope"],
                "metric": e["metric"],
                "before": e["after"],
                "after": e["before"],
                "delta": (-e["delta"] if e["delta"] is not None else None),
            }
            for e in entries
        ]

    def _strip_dir(entries):
        return [{k: v for k, v in e.items() if k != "direction"} for e in entries]

    tc.assertEqual(_strip_dir(d_ab["regressions"]), _invert_ledger(d_ba["improvements"]))
    tc.assertEqual(_strip_dir(d_ab["improvements"]), _invert_ledger(d_ba["regressions"]))

    # Recursive antisymmetry check across all per-schema structures
    status_swap = {
        "added": "removed",
        "removed": "added",
        "identical": "identical",
        "changed": "changed",
        "absent": "absent",
        "present": "present",
        "feasible -> infeasible": "infeasible -> feasible",
        "infeasible -> feasible": "feasible -> infeasible",
        "unchanged_feasible": "unchanged_feasible",
        "unchanged_infeasible": "unchanged_infeasible",
    }
    trans_swap = {
        "unchanged": "unchanged",
        "changed": "changed",
        "null_to_value": "value_to_null",
        "value_to_null": "null_to_value",
        "true -> false": "false -> true",
        "false -> true": "true -> false",
        "null -> true": "true -> null",
        "true -> null": "null -> true",
        "null -> false": "false -> null",
        "false -> null": "null -> false",
    }

    def _walk(a, b, path="schemas"):
        tc.assertEqual(type(a), type(b), path)
        if isinstance(a, dict):
            tc.assertEqual(set(a.keys()), set(b.keys()), path)
            if "before" in a and "after" in a:
                tc.assertEqual(a["before"], b["after"], f"{path}.before/after")
                tc.assertEqual(a["after"], b["before"], f"{path}.after/before")
                if "delta" in a:
                    if a["delta"] is None:
                        tc.assertIsNone(b["delta"], f"{path}.delta")
                    else:
                        tc.assertEqual(a["delta"], -b["delta"], f"{path}.delta")
                if "status" in a:
                    tc.assertEqual(a["status"], status_swap[b["status"]], f"{path}.status")
                if "transition" in a:
                    tc.assertEqual(
                        a["transition"], trans_swap[b["transition"]], f"{path}.transition"
                    )
                if "changed" in a:
                    tc.assertEqual(a["changed"], b["changed"], f"{path}.changed")
                return
            if "added" in a and "removed" in a and set(a.keys()) == {"added", "removed"}:
                tc.assertEqual(a["added"], b["removed"], f"{path}.added/removed")
                tc.assertEqual(a["removed"], b["added"], f"{path}.removed/added")
                return
            if "entered" in a and "exited" in a:
                tc.assertEqual(a["entered"], b["exited"], f"{path}.entered/exited")
                tc.assertEqual(a["exited"], b["entered"], f"{path}.exited/entered")
                if "count_delta" in a:
                    if a["count_delta"] is None:
                        tc.assertIsNone(b["count_delta"], f"{path}.count_delta")
                    else:
                        tc.assertEqual(a["count_delta"], -b["count_delta"], f"{path}.count_delta")
                if "before_count" in a and "after_count" in a:
                    tc.assertEqual(a["before_count"], b["after_count"], f"{path}.counts")
                    tc.assertEqual(a["after_count"], b["before_count"], f"{path}.counts")
                return
            if "sla_true_to_false_count" in a and "sla_false_to_true_count" in a:
                tc.assertEqual(
                    a["sla_true_to_false_count"],
                    b["sla_false_to_true_count"],
                    f"{path}.sla_flips",
                )
                tc.assertEqual(
                    a["sla_false_to_true_count"],
                    b["sla_true_to_false_count"],
                    f"{path}.sla_flips",
                )
            for k in sorted(a.keys()):
                if k in ("sla_true_to_false_count", "sla_false_to_true_count"):
                    continue
                if k == "status" and isinstance(a[k], str) and a[k] in status_swap:
                    tc.assertEqual(a[k], status_swap[b[k]], f"{path}.{k}")
                elif k == "sla_frontier_status" and isinstance(a[k], str) and a[k] in status_swap:
                    tc.assertEqual(a[k], status_swap[b[k]], f"{path}.{k}")
                elif k.endswith("_delta") and isinstance(a[k], int) and not isinstance(a[k], bool):
                    tc.assertEqual(a[k], -b[k], f"{path}.{k}")
                elif k == "before_sha256" and "after_sha256" in a:
                    tc.assertEqual(a["before_sha256"], b["after_sha256"], f"{path}.sha")
                    tc.assertEqual(a["after_sha256"], b["before_sha256"], f"{path}.sha")
                elif k == "after_sha256" and "before_sha256" in a:
                    continue
                elif k == "before_sha256" and "after_sha256" not in a:
                    # schema removed vs added
                    tc.assertEqual(a["before_sha256"], b["after_sha256"], f"{path}.added/removed")
                elif k == "after_sha256" and "before_sha256" not in a:
                    tc.assertEqual(a["after_sha256"], b["before_sha256"], f"{path}.added/removed")
                elif k == "before_deltas_minutes" and "after_deltas_minutes" in a:
                    tc.assertEqual(a["before_deltas_minutes"], b["after_deltas_minutes"], path)
                    tc.assertEqual(a["after_deltas_minutes"], b["before_deltas_minutes"], path)
                elif k == "after_deltas_minutes" and "before_deltas_minutes" in a:
                    continue
                else:
                    _walk(a[k], b[k], f"{path}.{k}")
        elif isinstance(a, list):
            tc.assertEqual(len(a), len(b), path)
            for idx, (xa, xb) in enumerate(zip(a, b)):
                _walk(xa, xb, f"{path}[{idx}]")
        else:
            tc.assertEqual(a, b, path)

    for schema in abv.SUPPORTED_ARTIFACT_SCHEMAS:
        sa = d_ab["schemas"][schema]
        sb = d_ba["schemas"][schema]
        if sa["status"] == "added" and sb["status"] == "removed":
            tc.assertEqual(sa["after_sha256"], sb["before_sha256"])
        elif sa["status"] == "removed" and sb["status"] == "added":
            tc.assertEqual(sa["before_sha256"], sb["after_sha256"])
        else:
            _walk(sa, sb, f"schemas[{schema}]")


class ArtifactBundleDiffTests(unittest.TestCase):
    def test_identity_invariant_four_report_and_full_six_report_bundles(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b4 = tmp / "bundle-4"
            _export_canonical_bundle(
                b4,
                handoffs_path=DELAYED_PATH,
                as_of=None,
                compare_from=None,
                shifts=[("shift-01", 42, 72)],
                envelope_shift_starts=[42],
                envelope_shift_durations=[20, 30],
                envelope_sla_max_wait=None,
                include_handoffs=False,
            )

            rep4 = abd.diff_bundles(before_dir=b4, after_dir=b4, repo_root=ROOT)
            self.assertIs(rep4["valid"], True, rep4["errors"])
            self.assertIs(rep4["unsafe_io"], False)
            self.assertEqual(rep4["schema"], abd.SCHEMA_DIFF)
            self.assertIs(rep4["diff"]["identical"], True)
            self.assertIs(rep4["summary"]["identical"], True)
            self.assertEqual(rep4["summary"]["compared_schema_count"], 4)
            self.assertEqual(rep4["summary"]["identical_schema_count"], 4)
            self.assertEqual(rep4["summary"]["changed_schema_count"], 0)
            self.assertEqual(rep4["summary"]["added_schema_count"], 0)
            self.assertEqual(rep4["summary"]["removed_schema_count"], 0)
            self.assertEqual(rep4["summary"]["regression_count"], 0)
            self.assertEqual(rep4["summary"]["improvement_count"], 0)
            self.assertEqual(rep4["diff"]["regressions"], [])
            self.assertEqual(rep4["diff"]["improvements"], [])
            self.assertFalse(_contains_float(rep4))
            for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
                self.assertIs(rep4[flag], expected, flag)
            self.assertEqual(rep4["authorizes"], [])
            self.assertEqual(rep4["bg_gates_status"], "BG-001..015 UNRESOLVED")

            # Full 6-report + --include-handoffs + --replay + --check-generator-sha256
            b6 = tmp / "bundle-6"
            _export_canonical_bundle(
                b6,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            rep6 = abd.diff_bundles(
                before_dir=b6,
                after_dir=b6,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(rep6["valid"], True, rep6["errors"])
            self.assertIs(rep6["diff"]["identical"], True)
            self.assertEqual(rep6["summary"]["compared_schema_count"], 6)
            self.assertEqual(rep6["summary"]["identical_schema_count"], 6)
            self.assertEqual(rep6["summary"]["regression_count"], 0)
            self.assertEqual(rep6["summary"]["improvement_count"], 0)
            self.assertEqual(rep6["diff"]["generator_drift"], [])
            self.assertFalse(_contains_float(rep6))

            # Identical baseline == candidate deduplicated single handoff copy auto-binds cleanly
            b_same_bc = tmp / "bundle-same-bc"
            _export_canonical_bundle(
                b_same_bc,
                handoffs_path=DEP_PATH,
                baseline_path=DEP_PATH,
                include_handoffs=True,
            )
            rep_same_bc = abd.diff_bundles(
                before_dir=b_same_bc,
                after_dir=b_same_bc,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(rep_same_bc["valid"], True, rep_same_bc["errors"])
            self.assertIs(rep_same_bc["diff"]["identical"], True)

    def test_exact_antisymmetry_cross_handoffs_and_shift_duration_delta(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_base = tmp / "bundle-base"
            b_dep_75 = tmp / "bundle-dep-75"
            b_dep_85 = tmp / "bundle-dep-85"

            _export_canonical_bundle(
                b_base,
                handoffs_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                include_handoffs=True,
            )
            _export_canonical_bundle(
                b_dep_75,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                shifts=[("shift-01", 55, 75)],
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            _export_canonical_bundle(
                b_dep_85,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                shifts=[("shift-01", 55, 85)],
                decision_job_id="bw-016-restoration-photos",
                decision="deferred",
                decision_as_of=55,
                include_handoffs=True,
            )

            # Pair 1: cross-handoffs (handoffs.json vs handoffs-with-dependencies.json)
            ab = abd.diff_bundles(
                before_dir=b_base,
                after_dir=b_dep_75,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            ba = abd.diff_bundles(
                before_dir=b_dep_75,
                after_dir=b_base,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            _assert_antisymmetric_pair(self, ab, ba)
            self.assertIs(ab["diff"]["identical"], False)
            self.assertEqual(ab["summary"]["added_schema_count"], 2)
            self.assertEqual(ba["summary"]["removed_schema_count"], 2)
            self.assertTrue(ab["diff"]["handoffs_lineage_diff"]["primary"]["changed"])
            # Real feasible -> infeasible SLA frontier transition on audit_queue_order & root_cause_first
            env_ab = ab["diff"]["schemas"][abv.SCHEMA_STAFFING_ENVELOPE]
            aq_front = [f for f in env_ab["frontier_shifts"] if f["policy"] == "audit_queue_order"][0]
            self.assertEqual(
                aq_front["min_shift_duration_for_sla_by_start"]["55"]["status"],
                "feasible -> infeasible",
            )
            env_ba = ba["diff"]["schemas"][abv.SCHEMA_STAFFING_ENVELOPE]
            aq_front_ba = [
                f for f in env_ba["frontier_shifts"] if f["policy"] == "audit_queue_order"
            ][0]
            self.assertEqual(
                aq_front_ba["min_shift_duration_for_sla_by_start"]["55"]["status"],
                "infeasible -> feasible",
            )
            self.assertGreater(env_ab["matched_cell_diffs"]["sla_true_to_false_count"], 0)
            self.assertEqual(
                env_ab["matched_cell_diffs"]["sla_true_to_false_count"],
                env_ba["matched_cell_diffs"]["sla_false_to_true_count"],
            )
            self.assertFalse(_contains_float(ab))
            self.assertFalse(_contains_float(ba))

            # Pair 2: same-handoffs shift-duration delta [55, 75) vs [55, 85)
            bc = abd.diff_bundles(
                before_dir=b_dep_75,
                after_dir=b_dep_85,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            cb = abd.diff_bundles(
                before_dir=b_dep_85,
                after_dir=b_dep_75,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            _assert_antisymmetric_pair(self, bc, cb)
            self.assertFalse(bc["diff"]["handoffs_lineage_diff"]["primary"]["changed"])
            self.assertEqual(bc["summary"]["regression_count"], 0)
            self.assertGreater(bc["summary"]["improvement_count"], 0)
            self.assertGreater(cb["summary"]["regression_count"], 0)
            self.assertEqual(cb["summary"]["improvement_count"], 0)
            # Review-decision drift captured cleanly
            rd_bc = bc["diff"]["schemas"][abv.SCHEMA_REVIEW_DECISION]
            self.assertTrue(rd_bc["decision"]["changed"])
            self.assertEqual(rd_bc["decision"]["before"], "acknowledged_in_simulation")
            self.assertEqual(rd_bc["decision"]["after"], "deferred")
            # Review-triage outcome delta captured cleanly
            rt_bc = bc["diff"]["schemas"][abv.SCHEMA_REVIEW_TRIAGE]
            self.assertEqual(rt_bc["outcome_count_deltas"]["untriaged_persistent_count"]["delta"], -1)
            self.assertEqual(rt_bc["outcome_count_deltas"]["triaged_persistent_count"]["delta"], 1)
            self.assertFalse(_contains_float(bc))
            self.assertFalse(_contains_float(cb))

    def test_all_seven_schemas_including_local_inspector_receipt_and_external_handoffs(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b1 = tmp / "bundle-7a"
            b2 = tmp / "bundle-7b"
            _export_canonical_bundle(
                b1,
                handoffs_path=BASE_PATH,
                baseline_path=BASE_PATH,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=False,
            )
            _export_canonical_bundle(
                b2,
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                decision_job_id="bw-016-restoration-photos",
                decision="deferred",
                decision_as_of=55,
                include_handoffs=False,
            )
            # Add valid local-inspector-receipt/1 to both bundles
            base_raw = BASE_PATH.read_bytes()
            dep_raw = DEP_PATH.read_bytes()
            ins1 = abv._build_local_inspector_receipt_for_check(
                json.loads(base_raw),
                raw=base_raw,
                source_name="handoffs.json",
                compare_from=46,
                as_of=55,
            )
            ins2 = abv._build_local_inspector_receipt_for_check(
                json.loads(dep_raw),
                raw=dep_raw,
                source_name="handoffs-with-dependencies.json",
                compare_from=46,
                as_of=55,
            )
            (b1 / "07-local-inspector.json").write_bytes(cli_hygiene.canonical_json_bytes(ins1))
            (b2 / "07-local-inspector.json").write_bytes(cli_hygiene.canonical_json_bytes(ins2))

            ab = abd.diff_bundles(
                before_dir=b1,
                after_dir=b2,
                before_handoffs=BASE_PATH,
                before_baseline=BASE_PATH,
                before_candidate=BASE_PATH,
                after_handoffs=DEP_PATH,
                after_baseline=BASE_PATH,
                after_candidate=DEP_PATH,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            ba = abd.diff_bundles(
                before_dir=b2,
                after_dir=b1,
                before_handoffs=DEP_PATH,
                before_baseline=BASE_PATH,
                before_candidate=DEP_PATH,
                after_handoffs=BASE_PATH,
                after_baseline=BASE_PATH,
                after_candidate=BASE_PATH,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            _assert_antisymmetric_pair(self, ab, ba)
            self.assertEqual(ab["summary"]["compared_schema_count"], 7)
            ins_diff = ab["diff"]["schemas"][abv.SCHEMA_LOCAL_INSPECTOR_RECEIPT]
            self.assertEqual(ins_diff["status"], "changed")
            self.assertIn("bw-016-restoration-photos", ins_diff["review_queue_diff"]["entered"])
            self.assertEqual(ins_diff["dependency_issue_count"]["delta"], 1)
            cmp_diff = ab["diff"]["schemas"][abv.SCHEMA_LIFECYCLE_COMPARISON]
            self.assertEqual(cmp_diff["status"], "changed")
            self.assertTrue(cmp_diff["candidate_linkage"]["changed"])
            self.assertFalse(cmp_diff["baseline_linkage"]["changed"])
            self.assertFalse(_contains_float(ab))

    def test_nullable_fields_handled_safely_across_mismatched_optional_sections(self):
        """Bundles with null as_of, null receipt_latency_sweep, null policy_comparison, null sla_max_wait."""
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b_min = tmp / "bundle-min"
            b_full = tmp / "bundle-full"
            _export_canonical_bundle(
                b_min,
                handoffs_path=BASE_PATH,
                as_of=None,
                compare_from=None,
                shifts=[],
                envelope_shift_starts=[58],
                envelope_shift_durations=[20],
                envelope_sla_max_wait=None,
                include_handoffs=True,
            )
            # Replace 02-queue-lifecycle.json and 04-review-triage.json with no-sweep / no-policy-comparison
            # valid reports regenerated via unmodified engines.
            base_raw = BASE_PATH.read_bytes()
            base_doc = json.loads(base_raw)
            base_sha = hashlib.sha256(base_raw).hexdigest()
            import queue_lifecycle as ql_mod

            ql_ns = ql_mod.analyze_document(
                base_doc,
                input_name="handoffs.json",
                input_sha256=base_sha,
                input_bytes=len(base_raw),
                include_latency_sweep=False,
            )
            rt_npc = review_triage.simulate_review_triage(
                base_doc,
                shifts=[],
                review_minutes_per_item=10,
                policy=review_triage.POLICY_AUDIT_QUEUE_ORDER,
                include_policy_comparison=False,
                input_name="handoffs.json",
                input_sha256=base_sha,
                input_bytes=len(base_raw),
            )
            (b_min / "02-queue-lifecycle.json").write_bytes(cli_hygiene.canonical_json_bytes(ql_ns))
            (b_min / "04-review-triage.json").write_bytes(cli_hygiene.canonical_json_bytes(rt_npc))

            _export_canonical_bundle(
                b_full,
                handoffs_path=BASE_PATH,
                as_of=58,
                compare_from=46,
                shifts=[("shift-01", 58, 78)],
                envelope_shift_starts=[58],
                envelope_shift_durations=[20, 30],
                envelope_sla_max_wait=20,
                include_handoffs=True,
            )

            ab = abd.diff_bundles(before_dir=b_min, after_dir=b_full, replay=True, repo_root=ROOT)
            ba = abd.diff_bundles(before_dir=b_full, after_dir=b_min, replay=True, repo_root=ROOT)
            _assert_antisymmetric_pair(self, ab, ba)
            self.assertEqual(
                ab["diff"]["schemas"][abv.SCHEMA_QUEUE_LIFECYCLE]["receipt_latency_sweep"]["status"],
                "added",
            )
            self.assertEqual(
                ab["diff"]["schemas"][abv.SCHEMA_REVIEW_TRIAGE]["policy_comparison"]["status"],
                "added",
            )
            self.assertFalse(_contains_float(ab))
            self.assertFalse(_contains_float(ba))

    def test_cli_fail_on_regression_out_roundtrip_and_determinism(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            b75 = tmp / "b75"
            b85 = tmp / "b85"
            _export_canonical_bundle(b75, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 75)])
            _export_canonical_bundle(b85, handoffs_path=DEP_PATH, shifts=[("shift-01", 55, 85)])

            out_improve = tmp / "diff-improve.json"
            proc_imp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(b75),
                    "--after-dir",
                    str(b85),
                    "--replay",
                    "--check-generator-sha256",
                    "--fail-on-regression",
                    "--json",
                    "--out",
                    str(out_improve),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_imp.returncode, 0, proc_imp.stderr)
            self.assertEqual(out_improve.read_text(encoding="utf-8"), proc_imp.stdout)
            self.assertIsNone(cli_hygiene.find_host_path_leak(proc_imp.stdout))
            self.assertNotIn(str(tmp), proc_imp.stdout)

            # Reverse direction regresses -> exit 1 with --fail-on-regression, exit 0 without it
            out_reg = tmp / "diff-reg.json"
            proc_reg_gate = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(b85),
                    "--after-dir",
                    str(b75),
                    "--replay",
                    "--check-generator-sha256",
                    "--fail-on-regression",
                    "--json",
                    "--out",
                    str(out_reg),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_reg_gate.returncode, 1, proc_reg_gate.stderr)
            self.assertEqual(out_reg.read_text(encoding="utf-8"), proc_reg_gate.stdout)
            parsed_reg = json.loads(proc_reg_gate.stdout)
            self.assertIs(parsed_reg["valid"], True)
            self.assertGreater(parsed_reg["summary"]["regression_count"], 0)

            proc_reg_nogate = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(b85),
                    "--after-dir",
                    str(b75),
                    "--replay",
                    "--check-generator-sha256",
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_reg_nogate.returncode, 0, proc_reg_nogate.stderr)
            # Exact byte-for-byte determinism regardless of --fail-on-regression
            self.assertEqual(proc_reg_gate.stdout, proc_reg_nogate.stdout)

    def test_adversarial_fail_closed_cases_and_early_out_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            _export_canonical_bundle(clean, handoffs_path=DEP_PATH, include_handoffs=True)

            # 1. Tampered report JSON -> exit 1, valid=False, unsafe_io=False, diff=None
            tampered = tmp / "tampered"
            shutil.copytree(clean, tampered)
            rt_path = tampered / "04-review-triage.json"
            rt_obj = json.loads(rt_path.read_text(encoding="utf-8"))
            rt_obj["summary"]["untriaged_persistent_count"] += 1
            rt_path.write_bytes(cli_hygiene.canonical_json_bytes(rt_obj))
            proc_tamp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(clean),
                    "--after-dir",
                    str(tampered),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tamp.returncode, 1)
            rep_tamp = json.loads(proc_tamp.stdout)
            self.assertIs(rep_tamp["valid"], False)
            self.assertIs(rep_tamp["unsafe_io"], False)
            self.assertEqual(rep_tamp["checks"]["both_bundles_verified"], abd.CHECK_FAIL)
            self.assertIsNone(rep_tamp["diff"])

            # 2. Mismatched lineage inside one bundle -> exit 1
            mixed = tmp / "mixed"
            shutil.copytree(clean, mixed)
            other = tmp / "other-base"
            _export_canonical_bundle(other, handoffs_path=BASE_PATH, include_handoffs=False)
            shutil.copy2(other / "02-queue-lifecycle.json", mixed / "02-queue-lifecycle.json")
            rep_mixed = abd.diff_bundles(before_dir=clean, after_dir=mixed, repo_root=ROOT)
            self.assertIs(rep_mixed["valid"], False)
            self.assertIs(rep_mixed["unsafe_io"], False)
            self.assertEqual(rep_mixed["checks"]["both_bundles_verified"], abd.CHECK_FAIL)
            self.assertIsNone(rep_mixed["diff"])

            # 3. Symlinked bundle dir (and trailing slash) -> exit 2, unsafe_io=True
            sym_dir = tmp / "sym-bundle"
            os.symlink(clean, sym_dir)
            for bad_arg in (str(sym_dir), f"{sym_dir}/"):
                with self.subTest(sym_bundle=bad_arg):
                    proc_sym = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "artifact_bundle_diff.py",
                            "diff",
                            "--before-dir",
                            bad_arg,
                            "--after-dir",
                            str(clean),
                            "--json",
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_sym.returncode, 2)
                    rep_sym = json.loads(proc_sym.stdout)
                    self.assertIs(rep_sym["valid"], False)
                    self.assertIs(rep_sym["unsafe_io"], True)
                    self.assertIsNone(rep_sym["diff"])

            # 4. Symlinked parent (including unnormalized '..' traversal across symlinked parent) -> exit 2
            real_parent = tmp / "real-parent"
            real_parent.mkdir()
            nested_clean = real_parent / "nested-clean"
            shutil.copytree(clean, nested_clean)
            sym_parent = tmp / "sym-parent"
            os.symlink(real_parent, sym_parent)
            dotdot_sym = sym_parent / "nested-clean" / ".." / "nested-clean"
            for bad_parent_path in (sym_parent / "nested-clean", dotdot_sym):
                with self.subTest(sym_parent_path=str(bad_parent_path)):
                    rep_sp = abd.diff_bundles(
                        before_dir=bad_parent_path, after_dir=clean, repo_root=ROOT
                    )
                    self.assertIs(rep_sp["valid"], False)
                    self.assertIs(rep_sp["unsafe_io"], True)
                    self.assertEqual(rep_sp["checks"]["no_symlink_parent"], abd.CHECK_FAIL)

            # 5. Subdirectory, stray non-JSON, export receipt, symlink inside dir, duplicate schema, empty dir, >32 files -> exit 2
            # 5a. Subdirectory
            with_sub = tmp / "with-sub"
            shutil.copytree(clean, with_sub)
            (with_sub / "subdir").mkdir()
            rep_sub = abd.diff_bundles(before_dir=with_sub, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_sub["unsafe_io"], True)
            self.assertEqual(rep_sub["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)

            # 5b. Stray non-JSON file
            with_stray = tmp / "with-stray"
            shutil.copytree(clean, with_stray)
            (with_stray / "README.txt").write_text("stray\n", encoding="utf-8")
            proc_stray = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(with_stray),
                    "--after-dir",
                    str(clean),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_stray.returncode, 2)

            # 5c. Unsupported schema (export receipt inside bundle dir)
            with_receipt = tmp / "with-receipt"
            shutil.copytree(clean, with_receipt)
            (with_receipt / "99-export-receipt.json").write_text(
                json.dumps({"schema": abe.SCHEMA_EXPORT}) + "\n", encoding="utf-8"
            )
            rep_rcpt = abd.diff_bundles(before_dir=with_receipt, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_rcpt["unsafe_io"], True)
            self.assertEqual(rep_rcpt["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)

            # 5d. Symlinked file inside bundle dir
            with_symfile = tmp / "with-symfile"
            shutil.copytree(clean, with_symfile)
            os.symlink(BASE_PATH, with_symfile / "link.json")
            rep_sf = abd.diff_bundles(before_dir=with_symfile, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_sf["unsafe_io"], True)

            # 5e. Duplicate analytical schema kind inside bundle dir
            with_dup = tmp / "with-dup"
            shutil.copytree(clean, with_dup)
            shutil.copy2(with_dup / "01-strict-audit.json", with_dup / "01-strict-audit-copy.json")
            rep_dup = abd.diff_bundles(before_dir=with_dup, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_dup["unsafe_io"], True)

            # 5f. 0 analytical artifacts (empty dir or handoffs-only dir)
            empty_dir = tmp / "empty-dir"
            empty_dir.mkdir()
            rep_empty = abd.diff_bundles(before_dir=empty_dir, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_empty["unsafe_io"], True)

            # 5g. >32 files in bundle dir
            too_many = tmp / "too-many"
            too_many.mkdir()
            for i in range(abd.MAX_ARTIFACTS + 10):
                (too_many / f"f{i:02d}.json").write_text("{}\n", encoding="utf-8")
            rep_many = abd.diff_bundles(before_dir=too_many, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_many["unsafe_io"], True)

            # 6. Early --out preflight (symlinked or existing --out rejected BEFORE reading inputs)
            existing_out = tmp / "existing.json"
            existing_out.write_text("keep\n", encoding="utf-8")
            sym_out = tmp / "sym-out.json"
            os.symlink(tmp / "target.json", sym_out)
            for bad_out in (existing_out, sym_out):
                with self.subTest(bad_out=bad_out.name):
                    err_buf: list[str] = []
                    with mock.patch(
                        "artifact_bundle_diff.diff_bundles",
                        side_effect=AssertionError("must preflight --out before reading inputs"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        rc = abd.main(
                            [
                                "diff",
                                "--before-dir",
                                str(tmp / "missing-before"),
                                "--after-dir",
                                str(tmp / "missing-after"),
                                "--out",
                                str(bad_out),
                            ]
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))
            self.assertEqual(existing_out.read_text(encoding="utf-8"), "keep\n")

            # 7. Output byte cap enforced on stdout & --out
            out_buf: list[str] = []
            err_buf = []
            with mock.patch("sys.stdout.write", side_effect=out_buf.append), mock.patch(
                "sys.stderr.write", side_effect=err_buf.append
            ):
                rc_cap = abd.main(
                    [
                        "diff",
                        "--before-dir",
                        str(clean),
                        "--after-dir",
                        str(clean),
                        "--max-output-bytes",
                        "50",
                        "--json",
                    ]
                )
            self.assertEqual(rc_cap, 2)
            self.assertEqual("".join(out_buf), "")
            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))

            # 8. Host path redaction on CLI stderr (including usage errors & bad paths)
            for bad_root in (
                "/" + "home/alice/secret-repo",
                "C:\\" + "Users\\bob\\secret-repo",
            ):
                with self.subTest(bad_root=bad_root):
                    proc_red = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            "artifact_bundle_diff.py",
                            "check",
                            "--repo-root",
                            bad_root,
                        ],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_red.returncode, 2)
                    self.assertIn("USAGE_ERROR", proc_red.stderr)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(proc_red.stderr))
                    self.assertNotIn("alice", proc_red.stderr)
                    self.assertNotIn("bob", proc_red.stderr)

            # 9. FIFO inside bundle dir rejected non-blockingly with exit 2
            if hasattr(os, "mkfifo"):
                with_fifo = tmp / "with-fifo"
                shutil.copytree(clean, with_fifo)
                os.mkfifo(with_fifo / "pipe.json")
                rep_fifo = abd.diff_bundles(before_dir=with_fifo, after_dir=clean, repo_root=ROOT)
                self.assertIs(rep_fifo["unsafe_io"], True)
                self.assertEqual(rep_fifo["checks"]["strict_regular_file"], abd.CHECK_FAIL)

            # 10. Duplicate identical raw handoffs & extraneous unreferenced raw handoffs -> exit 2
            with_dup_h = tmp / "with-dup-handoffs"
            shutil.copytree(clean, with_dup_h)
            shutil.copy2(
                with_dup_h / "handoffs-with-dependencies.json",
                with_dup_h / "handoffs-copy.json",
            )
            rep_dup_h = abd.diff_bundles(before_dir=with_dup_h, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_dup_h["unsafe_io"], True)
            self.assertEqual(rep_dup_h["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)

            with_extra_h = tmp / "with-extra-handoffs"
            shutil.copytree(clean, with_extra_h)
            shutil.copy2(DELAYED_PATH, with_extra_h / "extra-delayed.json")
            rep_extra_h = abd.diff_bundles(before_dir=with_extra_h, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_extra_h["unsafe_io"], True)
            self.assertEqual(rep_extra_h["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)

            # 11. Malformed JSON -> exit 1 (clean I/O); duplicate-key JSON -> exit 2 (unsafe I/O)
            with_malformed = tmp / "with-malformed"
            shutil.copytree(clean, with_malformed)
            (with_malformed / "01-strict-audit.json").write_text("{broken\n", encoding="utf-8")
            rep_mal = abd.diff_bundles(before_dir=with_malformed, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_mal["valid"], False)
            self.assertIs(rep_mal["unsafe_io"], False)

            with_dupkey = tmp / "with-dupkey"
            shutil.copytree(clean, with_dupkey)
            (with_dupkey / "01-strict-audit.json").write_text(
                '{"schema": "synthetic-aerial-strict-audit/1", "schema": "x"}\n',
                encoding="utf-8",
            )
            rep_dk = abd.diff_bundles(before_dir=with_dupkey, after_dir=clean, repo_root=ROOT)
            self.assertIs(rep_dk["valid"], False)
            self.assertIs(rep_dk["unsafe_io"], True)

            # 12. Symlinked explicit --before-handoffs rejected with exit 2 (unsafe_io=True)
            sym_h = tmp / "sym-handoffs.json"
            os.symlink(DEP_PATH, sym_h)
            rep_sh = abd.diff_bundles(
                before_dir=clean,
                after_dir=clean,
                before_handoffs=sym_h,
                repo_root=ROOT,
            )
            self.assertIs(rep_sh["valid"], False)
            self.assertIs(rep_sh["unsafe_io"], True)

            # 13. Generator drift detected cleanly when check_generator_sha256=False and rejected when True
            with_gen_drift = tmp / "with-gen-drift"
            shutil.copytree(clean, with_gen_drift)
            ql_p = with_gen_drift / "02-queue-lifecycle.json"
            ql_obj = json.loads(ql_p.read_text(encoding="utf-8"))
            ql_obj["generator"]["sha256"] = "a" * 64
            ql_p.write_bytes(cli_hygiene.canonical_json_bytes(ql_obj))
            rep_gd_ab = abd.diff_bundles(
                before_dir=clean,
                after_dir=with_gen_drift,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            rep_gd_ba = abd.diff_bundles(
                before_dir=with_gen_drift,
                after_dir=clean,
                check_generator_sha256=False,
                repo_root=ROOT,
            )
            _assert_antisymmetric_pair(self, rep_gd_ab, rep_gd_ba)
            self.assertEqual(rep_gd_ab["summary"]["generator_drift_count"], 1)
            self.assertIs(rep_gd_ab["diff"]["identical"], False)
            self.assertEqual(
                rep_gd_ab["diff"]["generator_drift"][0]["after"]["sha256"],
                "a" * 64,
            )
            self.assertEqual(
                rep_gd_ba["diff"]["generator_drift"][0]["before"]["sha256"],
                "a" * 64,
            )
            rep_gd_strict = abd.diff_bundles(
                before_dir=clean,
                after_dir=with_gen_drift,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(rep_gd_strict["valid"], False)
            self.assertIs(rep_gd_strict["unsafe_io"], False)
            self.assertIsNone(rep_gd_strict["diff"])

    def test_evaluate_check_passes_and_fails_closed_on_tampered_pin_and_symlink_generator(self):
        first = abd.evaluate_check(ROOT)
        second = abd.evaluate_check(ROOT)
        self.assertIs(first["valid"], True, first["errors"])
        self.assertIs(first["unsafe_io"], False)
        self.assertEqual(first["schema"], abd.SCHEMA_CHECK)
        self.assertEqual(
            cli_hygiene.canonical_json_bytes(first),
            cli_hygiene.canonical_json_bytes(second),
        )
        self.assertEqual(
            first["checks"],
            {k: abd.CHECK_PASS for k in abd.SELF_CHECK_KEYS},
        )
        self.assertEqual(first["summary"]["pin_verified_count"], 7)
        self.assertEqual(first["summary"]["adversarial_passed_count"], 4)
        self.assertEqual(first["summary"]["adversarial_total_count"], 4)
        self.assertFalse(_contains_float(first))
        serialized = cli_hygiene.canonical_json_bytes(first).decode("utf-8")
        self.assertNotIn(HOST_MARKER, serialized)
        self.assertNotIn(str(ROOT), serialized)
        for flag, expected in cli_hygiene.FAIL_CLOSED_FLAGS.items():
            self.assertIs(first[flag], expected, flag)
        self.assertEqual(first["authorizes"], [])
        self.assertEqual(first["bg_gates_status"], "BG-001..015 UNRESOLVED")

        # Isolated tampered pin -> valid=False, unsafe_io=False, exit 1
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            iso = tmp / "repo"

            def _ignore(_src, names):
                return [n for n in names if n in (".git", "__pycache__")]

            shutil.copytree(ROOT, iso, symlinks=False, ignore=_ignore)
            (iso / "handoffs.json").write_bytes((iso / "handoffs.json").read_bytes() + b"\n")
            proc_pin = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "check",
                    "--repo-root",
                    str(iso),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_pin.returncode, 1)
            rep_pin = json.loads(proc_pin.stdout)
            self.assertIs(rep_pin["valid"], False)
            self.assertIs(rep_pin["unsafe_io"], False)
            self.assertEqual(rep_pin["checks"]["pinned_inputs"], abd.CHECK_FAIL)

            # Symlinked generator self-hash -> valid=False, unsafe_io=True, exit 2
            with mock.patch(
                "artifact_bundle_diff._generator_sha256_with_kind",
                return_value=(None, abd.strict_inputs.KIND_SYMLINK),
            ):
                rep_sym_gen = abd.evaluate_check(ROOT)
            self.assertIs(rep_sym_gen["valid"], False)
            self.assertIs(rep_sym_gen["unsafe_io"], True)
            self.assertEqual(rep_sym_gen["checks"]["strict_regular_file"], abd.CHECK_FAIL)

            # CLI check --out atomic write & symlinked --out rejection
            chk_out = tmp / "nested" / "diff-check.json"
            proc_chk = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "check",
                    "--json",
                    "--out",
                    str(chk_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_chk.returncode, 0, proc_chk.stderr)
            self.assertEqual(chk_out.read_text(encoding="utf-8"), proc_chk.stdout)

            sym_chk = tmp / "sym-chk.json"
            os.symlink(chk_out, sym_chk)
            proc_sym_chk = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "check",
                    "--out",
                    str(sym_chk),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sym_chk.returncode, 2)
            self.assertIn("REPORT_WRITE_FAILED", proc_sym_chk.stderr)

    def test_round1_hardening_invariants_out_overlap_toctou_and_empty_handoffs(self):
        """Regression tests for Round 1 Important #1-#4, Minor #1-#3, and empty handoffs."""
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            _export_canonical_bundle(clean, handoffs_path=DEP_PATH, include_handoffs=True)

            # Important #1a: crafted extra float in generator block on replay=False fails cleanly
            # with valid=False, diff=None (never raises RuntimeError float-guard crash).
            with self.subTest(case="important1-generator-extra-float"):
                gen_float = tmp / "gen-float"
                shutil.copytree(clean, gen_float)
                ql_p = gen_float / "02-queue-lifecycle.json"
                ql_obj = json.loads(ql_p.read_text(encoding="utf-8"))
                ql_obj["generator"]["extra_float"] = 1.5
                ql_p.write_bytes(cli_hygiene.canonical_json_bytes(ql_obj))
                rep = abd.diff_bundles(before_dir=clean, after_dir=gen_float, repo_root=ROOT)
                self.assertIs(rep["valid"], False)
                self.assertIs(rep["unsafe_io"], False)
                self.assertEqual(rep["checks"]["diff_computed"], abd.CHECK_FAIL)
                self.assertIsNone(rep["diff"])

            # Important #1b: crafted float in persistent_queued_jobs_at_horizon fails cleanly.
            with self.subTest(case="important1-persistent-list-float"):
                ql_float = tmp / "ql-float"
                shutil.copytree(clean, ql_float)
                ql_p = ql_float / "02-queue-lifecycle.json"
                ql_obj = json.loads(ql_p.read_text(encoding="utf-8"))
                ql_obj["scenarios"][0]["summary"]["persistent_queued_jobs_at_horizon"] = [1.5]
                ql_p.write_bytes(cli_hygiene.canonical_json_bytes(ql_obj))
                rep = abd.diff_bundles(before_dir=clean, after_dir=ql_float, repo_root=ROOT)
                self.assertIs(rep["valid"], False)
                self.assertIs(rep["unsafe_io"], False)
                self.assertEqual(rep["checks"]["diff_computed"], abd.CHECK_FAIL)
                self.assertIsNone(rep["diff"])

            # Important #1c: crafted float in remains_queued_at_horizon & slash-colliding job_outcomes.
            with self.subTest(case="important1-triage-remains-float-and-slash-collision"):
                rt_float = tmp / "rt-float"
                shutil.copytree(clean, rt_float)
                rt_p = rt_float / "04-review-triage.json"
                rt_obj = json.loads(rt_p.read_text(encoding="utf-8"))
                rt_obj["job_outcomes"][0]["remains_queued_at_horizon"] = 1.5
                rt_p.write_bytes(cli_hygiene.canonical_json_bytes(rt_obj))
                rep = abd.diff_bundles(before_dir=clean, after_dir=rt_float, repo_root=ROOT)
                self.assertIs(rep["valid"], False)
                self.assertEqual(rep["checks"]["diff_computed"], abd.CHECK_FAIL)
                self.assertIsNone(rep["diff"])

                # Slash collision ("a/b", "c") vs ("a", "b/c") must NOT collide or break antisymmetry.
                rt_slash_a = tmp / "rt-slash-a"
                rt_slash_b = tmp / "rt-slash-b"
                shutil.copytree(clean, rt_slash_a)
                shutil.copytree(clean, rt_slash_b)
                for d_path, s0, j0, s1, j1 in (
                    (rt_slash_a, "a/b", "c", "a", "b/c"),
                    (rt_slash_b, "a", "b/c", "a/b", "c"),
                ):
                    p = d_path / "04-review-triage.json"
                    obj = json.loads(p.read_text(encoding="utf-8"))
                    obj["job_outcomes"][0]["scenario_id"] = s0
                    obj["job_outcomes"][0]["job_id"] = j0
                    obj["job_outcomes"][1]["scenario_id"] = s1
                    obj["job_outcomes"][1]["job_id"] = j1
                    p.write_bytes(cli_hygiene.canonical_json_bytes(obj))
                ab_sl = abd.diff_bundles(before_dir=rt_slash_a, after_dir=rt_slash_b, repo_root=ROOT)
                ba_sl = abd.diff_bundles(before_dir=rt_slash_b, after_dir=rt_slash_a, repo_root=ROOT)
                _assert_antisymmetric_pair(self, ab_sl, ba_sl)

                # Duplicate (scenario_id, job_id) in job_outcomes must fail closed with ValidationError.
                rt_dup_jo = tmp / "rt-dup-jo"
                shutil.copytree(clean, rt_dup_jo)
                p = rt_dup_jo / "04-review-triage.json"
                obj = json.loads(p.read_text(encoding="utf-8"))
                obj["job_outcomes"][1]["scenario_id"] = obj["job_outcomes"][0]["scenario_id"]
                obj["job_outcomes"][1]["job_id"] = obj["job_outcomes"][0]["job_id"]
                p.write_bytes(cli_hygiene.canonical_json_bytes(obj))
                rep_dup = abd.diff_bundles(before_dir=clean, after_dir=rt_dup_jo, repo_root=ROOT)
                self.assertIs(rep_dup["valid"], False)
                self.assertEqual(rep_dup["checks"]["diff_computed"], abd.CHECK_FAIL)

            # Important #1d: strict-audit without as_of_minute ignores/rejects injected review_queue float.
            with self.subTest(case="important1-strict-audit-no-asof-injected-rq"):
                sa_no_asof = tmp / "sa-no-asof"
                _export_canonical_bundle(
                    sa_no_asof, handoffs_path=DEP_PATH, as_of=None, compare_from=None
                )
                sa_p = sa_no_asof / "01-strict-audit.json"
                sa_obj = json.loads(sa_p.read_text(encoding="utf-8"))
                sa_obj["audits"][0]["review_queue"] = [1.5]
                sa_p.write_bytes(cli_hygiene.canonical_json_bytes(sa_obj))
                rep = abd.diff_bundles(before_dir=sa_no_asof, after_dir=sa_no_asof, repo_root=ROOT)
                self.assertIs(rep["valid"], True, rep["errors"])
                self.assertFalse(_contains_float(rep))
                self.assertIs(
                    rep["diff"]["schemas"][abv.SCHEMA_STRICT_AUDIT]["scenarios"][0][
                        "review_queue_diff"
                    ]["available"],
                    False,
                )

            # Important #2: diff --out inside --before-dir or --after-dir rejected with exit 2 BEFORE
            # touching disk, while sibling prefix file (/tmp/clean-diff.json) is allowed!
            with self.subTest(case="important2-out-outside-bundle-dirs"):
                other = tmp / "other"
                _export_canonical_bundle(other, handoffs_path=BASE_PATH, include_handoffs=True)
                for bad_out in (clean / "diff.json", other / "diff.json"):
                    err_buf: list[str] = []
                    with mock.patch(
                        "artifact_bundle_diff.diff_bundles",
                        side_effect=AssertionError("must reject --out inside bundle dir before diff"),
                    ), mock.patch("sys.stderr.write", side_effect=err_buf.append):
                        rc = abd.main(
                            [
                                "diff",
                                "--before-dir",
                                str(clean),
                                "--after-dir",
                                str(other),
                                "--out",
                                str(bad_out),
                            ]
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf))
                    self.assertFalse(bad_out.exists())

                # Prefix sibling like clean-diff.json MUST succeed (no false positive).
                sibling_out = tmp / "clean-diff.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_sib = abd.main(
                        [
                            "diff",
                            "--before-dir",
                            str(clean),
                            "--after-dir",
                            str(clean),
                            "--out",
                            str(sibling_out),
                        ]
                    )
                self.assertEqual(rc_sib, 0)
                self.assertTrue(sibling_out.is_file())

                # Round 2 Important #1: symlink + '..' traversal on --before-dir / --after-dir
                # must NOT bypass --out overlap detection via lexical abspath collapse.
                sym_parent = tmp / "sym-parent-r2"
                sym_parent.mkdir()
                dummy = tmp / "dummy-r2"
                dummy.mkdir()
                os.symlink(dummy, sym_parent / "sym")
                os.symlink(clean / "nonexistent_sub", sym_parent / "sym2")
                for sym_bundle in (
                    sym_parent / "sym" / ".." / "clean",
                    sym_parent / "sym2" / "..",
                ):
                    for side_flag in ("--before-dir", "--after-dir"):
                        with self.subTest(r2_sym_dotdot=str(sym_bundle), side_flag=side_flag):
                            target_in_clean = clean / "diff.json"
                            err_buf2: list[str] = []
                            before_arg = str(sym_bundle) if side_flag == "--before-dir" else str(other)
                            after_arg = str(sym_bundle) if side_flag == "--after-dir" else str(other)
                            with mock.patch(
                                "artifact_bundle_diff.diff_bundles",
                                side_effect=AssertionError(
                                    "must reject --out inside symlink+dotdot bundle dir before diff"
                                ),
                            ), mock.patch("sys.stderr.write", side_effect=err_buf2.append):
                                rc_r2 = abd.main(
                                    [
                                        "diff",
                                        "--before-dir",
                                        before_arg,
                                        "--after-dir",
                                        after_arg,
                                        "--out",
                                        str(target_in_clean),
                                    ]
                                )
                            self.assertEqual(rc_r2, 2)
                            self.assertIn("REPORT_WRITE_FAILED", "".join(err_buf2))
                            self.assertFalse(target_in_clean.exists())

                # Round 3 Important #1 + Minor #1: cyclic symlinks raise RuntimeError in
                # Path.resolve() on Python 3.9-3.12 and must never crash or leak host paths;
                # partial-error candidate collection must preserve surviving candidates.
                with self.subTest(case="r3-cyclic-symlink-and-partial-error-preservation"):
                    loop = tmp / "loop"
                    os.symlink(loop, loop)
                    out_loop = tmp / "out-loop.json"
                    out_buf_l = io.StringIO()
                    err_buf_l = io.StringIO()
                    with contextlib.redirect_stdout(out_buf_l), contextlib.redirect_stderr(err_buf_l):
                        rc_loop = abd.main(
                            [
                                "diff",
                                "--before-dir",
                                str(loop),
                                "--after-dir",
                                str(clean),
                                "--out",
                                str(out_loop),
                                "--json",
                            ]
                        )
                    self.assertEqual(rc_loop, 2)
                    self.assertIsNone(cli_hygiene.find_host_path_leak(out_buf_l.getvalue()))
                    self.assertIsNone(cli_hygiene.find_host_path_leak(err_buf_l.getvalue()))
                    rep_loop = json.loads(out_buf_l.getvalue())
                    self.assertIs(rep_loop["valid"], False)
                    self.assertIs(rep_loop["unsafe_io"], True)
                    self.assertIsNone(rep_loop["diff"])

                    target_loop_clean = clean / "diff.json"
                    err_buf_lc = io.StringIO()
                    with contextlib.redirect_stderr(err_buf_lc):
                        rc_lc = abd.main(
                            [
                                "diff",
                                "--before-dir",
                                str(tmp / "loop" / ".." / "clean"),
                                "--after-dir",
                                str(other),
                                "--out",
                                str(target_loop_clean),
                            ]
                        )
                    self.assertEqual(rc_lc, 2)
                    self.assertIn("REPORT_WRITE_FAILED", err_buf_lc.getvalue())
                    self.assertFalse(target_loop_clean.exists())

                    # Mock Path.resolve raising RuntimeError (exercises Python 3.9-3.12 branch on 3.13+).
                    with mock.patch.object(
                        Path, "resolve", side_effect=RuntimeError("Symlink loop")
                    ):
                        cands = abd._collect_lexical_and_resolved_paths(str(clean))
                        self.assertEqual(cands, [Path(os.path.abspath(str(clean)))])
                        self.assertTrue(abd._same_existing_dir(clean, clean))
                        self.assertFalse(abd._same_existing_dir(clean, other))

                    # Partial-error 1: os.path.abspath fails -> Path.resolve() candidate still retained.
                    expected_res = clean.resolve()
                    with mock.patch(
                        "artifact_bundle_diff.os.path.abspath",
                        side_effect=OSError("deleted cwd"),
                    ), mock.patch.object(Path, "resolve", return_value=expected_res):
                        cands_res = abd._collect_lexical_and_resolved_paths(str(clean))
                    self.assertEqual(cands_res, [expected_res])

                    # Partial-error 2: lex_path.resolve() fails -> lex_path & raw Path.resolve() retained.
                    call_idx = {"n": 0}

                    def _first_resolve_fails(self_p):
                        call_idx["n"] += 1
                        if call_idx["n"] == 1:
                            raise RuntimeError("Symlink loop")
                        return expected_res

                    with mock.patch.object(Path, "resolve", _first_resolve_fails):
                        cands_partial = abd._collect_lexical_and_resolved_paths(
                            str(sym_parent / "sym" / ".." / "clean")
                        )
                    self.assertIn(
                        Path(os.path.abspath(str(sym_parent / "sym" / ".." / "clean"))),
                        cands_partial,
                    )
                    self.assertIn(expected_res, cands_partial)

            # Important #3: bundles[side].unsafe_io and verified accuracy on malformed JSON & TOCTOU.
            with self.subTest(case="important3-bundle-meta-malformed-and-toctou"):
                mal = tmp / "mal-meta"
                shutil.copytree(clean, mal)
                (mal / "01-strict-audit.json").write_text("{broken\n", encoding="utf-8")
                rep_mal = abd.diff_bundles(before_dir=mal, after_dir=clean, repo_root=ROOT)
                self.assertIs(rep_mal["valid"], False)
                self.assertIs(rep_mal["unsafe_io"], False)
                self.assertIs(rep_mal["bundles"]["before"]["unsafe_io"], False)
                self.assertIs(rep_mal["bundles"]["before"]["verified"], False)

                with mock.patch(
                    "artifact_bundle_diff.check_verify_toctou",
                    side_effect=lambda side, _d, _v: (
                        "after/01-strict-audit.json: file bytes changed concurrently during verification"
                        if side == "after"
                        else None
                    ),
                ):
                    rep_toctou = abd.diff_bundles(before_dir=clean, after_dir=clean, repo_root=ROOT)
                self.assertIs(rep_toctou["valid"], False)
                self.assertIs(rep_toctou["unsafe_io"], True)
                self.assertIs(rep_toctou["bundles"]["after"]["unsafe_io"], True)
                self.assertIs(rep_toctou["bundles"]["after"]["verified"], False)
                self.assertIs(rep_toctou["bundles"]["before"]["unsafe_io"], False)
                self.assertIs(rep_toctou["bundles"]["before"]["verified"], True)

            # Important #4: evaluate_check propagates unsafe_io / no_symlink_parent from diff_bundles.
            with self.subTest(case="important4-evaluate-check-propagates-unsafe-io"):
                fake_unsafe = {
                    "valid": False,
                    "unsafe_io": True,
                    "checks": {
                        "strict_regular_file": abd.CHECK_FAIL,
                        "no_symlink_parent": abd.CHECK_FAIL,
                        "strict_bundle_discovery": abd.CHECK_FAIL,
                        "both_bundles_verified": abd.CHECK_NOT_EVALUATED,
                        "diff_computed": abd.CHECK_NOT_EVALUATED,
                    },
                    "bundles": {
                        "before": {"checks": {}},
                        "after": {"checks": {}},
                    },
                    "diff": None,
                    "summary": {
                        "added_schema_count": 0,
                        "changed_schema_count": 0,
                        "compared_schema_count": 0,
                        "generator_drift_count": 0,
                        "identical": None,
                        "identical_schema_count": 0,
                        "improvement_count": 0,
                        "regression_count": 0,
                        "removed_schema_count": 0,
                    },
                    "errors": ["symlinked parent"],
                    "authorizes": [],
                    "bg_gates_status": "BG-001..015 UNRESOLVED",
                    **cli_hygiene.FAIL_CLOSED_FLAGS,
                }
                orig_diff = abd.diff_bundles
                call_n = {"n": 0}

                def _first_unsafe(*args, **kwargs):
                    call_n["n"] += 1
                    if call_n["n"] == 1:
                        return fake_unsafe
                    return orig_diff(*args, **kwargs)

                with mock.patch("artifact_bundle_diff.diff_bundles", side_effect=_first_unsafe):
                    chk = abd.evaluate_check(ROOT)
                self.assertIs(chk["valid"], False)
                self.assertIs(chk["unsafe_io"], True)
                self.assertEqual(chk["checks"]["no_symlink_parent"], abd.CHECK_FAIL)

            # Minor #1: stray regular non-.json file fails discovery (unsafe_io=True) while keeping
            # strict_regular_file=pass; verify_bundle strict_json unsafe_io preserves strict_regular_file=pass.
            with self.subTest(case="minor1-strict-regular-file-precision"):
                stray_reg = tmp / "stray-reg"
                shutil.copytree(clean, stray_reg)
                (stray_reg / "notes.txt").write_text("hi\n", encoding="utf-8")
                rep_sr = abd.diff_bundles(before_dir=stray_reg, after_dir=clean, repo_root=ROOT)
                self.assertIs(rep_sr["valid"], False)
                self.assertIs(rep_sr["unsafe_io"], True)
                self.assertEqual(rep_sr["checks"]["strict_regular_file"], abd.CHECK_PASS)
                self.assertEqual(rep_sr["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)

                fake_json_unsafe = {
                    "valid": False,
                    "unsafe_io": True,
                    "checks": {
                        "strict_regular_file": abd.CHECK_PASS,
                        "no_symlink_parent": abd.CHECK_PASS,
                        "strict_json": abd.CHECK_FAIL,
                    },
                    "lineage": {},
                    "artifacts": [],
                    "errors": ["duplicate JSON key"],
                }
                with mock.patch(
                    "artifact_bundle_diff.artifact_bundle_verify.verify_bundle",
                    return_value=fake_json_unsafe,
                ):
                    rep_ju = abd.diff_bundles(before_dir=clean, after_dir=clean, repo_root=ROOT)
                self.assertIs(rep_ju["valid"], False)
                self.assertIs(rep_ju["unsafe_io"], True)
                self.assertEqual(rep_ju["checks"]["strict_regular_file"], abd.CHECK_PASS)
                self.assertIs(rep_ju["bundles"]["before"]["unsafe_io"], True)

            # Minor #2: duplicate shift labels / duplicate frontier keys raise ValidationError cleanly.
            with self.subTest(case="minor2-duplicate-frontier-and-shift-keys"):
                dup_env = tmp / "dup-env"
                shutil.copytree(clean, dup_env)
                ep = dup_env / "06-staffing-envelope.json"
                eobj = json.loads(ep.read_text(encoding="utf-8"))
                eobj["document"]["frontiers"].append(copy.deepcopy(eobj["document"]["frontiers"][0]))
                ep.write_bytes(cli_hygiene.canonical_json_bytes(eobj))
                rep_df = abd.diff_bundles(before_dir=clean, after_dir=dup_env, repo_root=ROOT)
                self.assertIs(rep_df["valid"], False)
                self.assertEqual(rep_df["checks"]["diff_computed"], abd.CHECK_FAIL)

            # Minor #3: empty handoffs: [] scenario (max_delay_minutes: null) diffs & swaps cleanly.
            with self.subTest(case="minor3-empty-handoffs-null-max-delay"):
                empty_h = tmp / "empty-handoffs.json"
                empty_doc = {
                    "schema": "synthetic-aerial-handoffs/1",
                    "scenarios": [
                        {
                            "id": "empty-scenario",
                            "jobs": [
                                {"id": "job-01", "ready_minute": 0, "due_minute": 30},
                            ],
                            "handoffs": [],
                        }
                    ],
                }
                empty_h.write_bytes(cli_hygiene.canonical_json_bytes(empty_doc))
                b_emp = tmp / "bundle-empty"
                _export_canonical_bundle(
                    b_emp,
                    handoffs_path=empty_h,
                    as_of=35,
                    compare_from=20,
                    shifts=[("shift-01", 31, 51)],
                    envelope_shift_starts=[31],
                    envelope_shift_durations=[20],
                    envelope_sla_max_wait=20,
                    include_handoffs=True,
                )
                rep_emp_id = abd.diff_bundles(
                    before_dir=b_emp, after_dir=b_emp, replay=True, repo_root=ROOT
                )
                self.assertIs(rep_emp_id["valid"], True, rep_emp_id["errors"])
                self.assertIs(rep_emp_id["diff"]["identical"], True)
                ql_s0 = rep_emp_id["diff"]["schemas"][abv.SCHEMA_QUEUE_LIFECYCLE]["scenarios"][0]
                self.assertIsNone(ql_s0["max_delay_minutes"]["before"])
                self.assertIsNone(ql_s0["max_delay_minutes"]["after"])

                ab_e = abd.diff_bundles(before_dir=b_emp, after_dir=clean, replay=True, repo_root=ROOT)
                ba_e = abd.diff_bundles(before_dir=clean, after_dir=b_emp, replay=True, repo_root=ROOT)
                _assert_antisymmetric_pair(self, ab_e, ba_e)
                self.assertFalse(_contains_float(ab_e))
                self.assertFalse(_contains_float(ba_e))

    @unittest.skipUnless(
        shutil.which("node"),
        "node not available for Explorer v7 bundle-diff drop-in compatibility test",
    )
    def test_explorer_v7_nodejs_bundle_diff_drop_in_compatibility(self) -> None:
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        engine_js = _node_harness.extract_audit_engine_js(html)

        # Verify temp-file runner avoids the 131 KiB Linux MAX_ARG_STRLEN (E2BIG) cliff.
        oversized_probe = _node_harness.run_node_script(
            ("// " + ("x" * 145_000) + "\n")
            + "process.stdout.write(JSON.stringify({ ok: true }));\n"
        )
        self.assertEqual(oversized_probe.returncode, 0, oversized_probe.stderr)
        self.assertEqual(json.loads(oversized_probe.stdout), {"ok": True})

        check_keys = (
            "strict_json",
            "schema_and_fail_closed",
            "hygiene_and_privacy",
            "internal_conservation",
            "lineage_consistency",
        )
        raw_base = BASE_PATH.read_bytes()
        raw_dep = DEP_PATH.read_bytes()
        sha_base = hashlib.sha256(raw_base).hexdigest()
        sha_dep = hashlib.sha256(raw_dep).hexdigest()

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            dir_a = tmp / "bundle-before"
            dir_b = tmp / "bundle-after"
            dir_c = tmp / "bundle-other"

            rcpt_a = abe.export_bundle(
                handoffs_path=BASE_PATH,
                out_dir=dir_a,
                include_handoffs=True,
            )
            rcpt_b = abe.export_bundle(
                handoffs_path=DEP_PATH,
                baseline_path=BASE_PATH,
                out_dir=dir_b,
                as_of=55,
                compare_from=46,
                decision_job_id="bw-016-restoration-photos",
                decision="acknowledged_in_simulation",
                decision_as_of=55,
                include_handoffs=True,
            )
            rcpt_c = abe.export_bundle(
                handoffs_path=DELAYED_PATH,
                out_dir=dir_c,
                include_handoffs=True,
            )

            diff_id = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_a,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(diff_id["valid"], True, diff_id["errors"])
            self.assertIs(diff_id["diff"]["identical"], True)

            diff_ab = abd.diff_bundles(
                before_dir=dir_a,
                after_dir=dir_b,
                replay=True,
                check_generator_sha256=True,
                repo_root=ROOT,
            )
            self.assertIs(diff_ab["valid"], True, diff_ab["errors"])
            self.assertIs(diff_ab["diff"]["identical"], False)

            cli_diff_out = tmp / "cli-diff-out.json"
            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "artifact_bundle_diff.py",
                    "diff",
                    "--before-dir",
                    str(dir_a),
                    "--after-dir",
                    str(dir_b),
                    "--replay",
                    "--check-generator-sha256",
                    "--out",
                    str(cli_diff_out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr)
            cli_diff_bytes = cli_diff_out.read_bytes()

            id_bytes = cli_hygiene.canonical_json_bytes(diff_id)
            ab_bytes = cli_hygiene.canonical_json_bytes(diff_ab)

            # Negative tamper payloads
            tamper_flag_obj = copy.deepcopy(diff_ab)
            tamper_flag_obj["controls_flight"] = True
            tamper_flag_bytes = cli_hygiene.canonical_json_bytes(tamper_flag_obj)

            tamper_identical_obj = copy.deepcopy(diff_ab)
            tamper_identical_obj["diff"]["identical"] = True
            tamper_identical_bytes = cli_hygiene.canonical_json_bytes(tamper_identical_obj)

            a_reports = [
                (f["name"], (dir_a / f["name"]).read_bytes())
                for f in rcpt_a["bundle"]["files"]
                if f["role"] == "report"
            ]
            b_reports = [
                (f["name"], (dir_b / f["name"]).read_bytes())
                for f in rcpt_b["bundle"]["files"]
                if f["role"] == "report"
            ]
            c_reports = [
                (f["name"], (dir_c / f["name"]).read_bytes())
                for f in rcpt_c["bundle"]["files"]
                if f["role"] == "report"
            ]
            h_a = [{"name": BASE_PATH.name, "bytes": len(raw_base), "sha256": sha_base}]
            h_b = [
                {"name": DEP_PATH.name, "bytes": len(raw_dep), "sha256": sha_dep},
                {"name": BASE_PATH.name, "bytes": len(raw_base), "sha256": sha_base},
            ]

            # (label, items, opts, expected_valid, expected_diff_matched_side)
            cases: list[tuple[str, list[tuple[str, bytes]], dict, bool, str | None]] = [
                ("standalone-identity", [("diff-id.json", id_bytes)], {}, True, None),
                ("standalone-asymmetric", [("diff-ab.json", ab_bytes)], {}, True, None),
                ("standalone-cli-out", [("cli-diff-out.json", cli_diff_bytes)], {}, True, None),
                (
                    "codrop-identity-both",
                    [("diff-id.json", id_bytes)] + a_reports,
                    {
                        "handoffFiles": h_a,
                        "handoffsSha256": sha_base,
                        "handoffsBytes": len(raw_base),
                    },
                    True,
                    "both",
                ),
                (
                    "codrop-before-bundle-and-handoffs",
                    [("diff-ab.json", ab_bytes)] + a_reports,
                    {
                        "handoffFiles": h_a,
                        "handoffsSha256": sha_base,
                        "handoffsBytes": len(raw_base),
                    },
                    True,
                    "before",
                ),
                (
                    "codrop-after-bundle-and-handoffs",
                    [("diff-ab.json", ab_bytes)] + b_reports,
                    {
                        "handoffFiles": h_b,
                        "handoffsSha256": sha_dep,
                        "handoffsBytes": len(raw_dep),
                        "baselineSha256": sha_base,
                        "baselineBytes": len(raw_base),
                        "candidateSha256": sha_dep,
                        "candidateBytes": len(raw_dep),
                    },
                    True,
                    "after",
                ),
                (
                    "tamper-fail-closed-flag",
                    [("tamper-flag.json", tamper_flag_bytes)],
                    {},
                    False,
                    None,
                ),
                (
                    "tamper-identical-conservation",
                    [("tamper-identical.json", tamper_identical_bytes)],
                    {},
                    False,
                    None,
                ),
                (
                    "tamper-unrelated-codrop-bundle",
                    [("diff-ab.json", ab_bytes)] + c_reports,
                    {},
                    False,
                    None,
                ),
            ]

            batch = []
            py_by_label = {}
            expected_by_label = {}
            for lbl, items, opts, exp_valid, exp_side in cases:
                py_res = eri.verify_v7_bundle_bytes(
                    items,
                    handoff_files=opts.get("handoffFiles"),
                    handoffs_sha256=opts.get("handoffsSha256"),
                    handoffs_bytes=opts.get("handoffsBytes"),
                    baseline_sha256=opts.get("baselineSha256"),
                    baseline_bytes=opts.get("baselineBytes"),
                    candidate_sha256=opts.get("candidateSha256"),
                    candidate_bytes=opts.get("candidateBytes"),
                )
                self.assertIs(py_res["valid"], exp_valid, f"{lbl}: {py_res['errors']}")
                if exp_valid:
                    self.assertEqual(py_res["lineage"].get("diff_matched_side"), exp_side, lbl)
                py_by_label[lbl] = py_res
                expected_by_label[lbl] = (exp_valid, exp_side)
                batch.append(
                    {
                        "label": lbl,
                        "items": [
                            {"name": name, "b64": base64.b64encode(raw).decode("ascii")}
                            for name, raw in items
                        ],
                        "options": opts,
                    }
                )

            js_harness = (
                engine_js
                + "\nconst batch = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
                + "const out = batch.map(c => {\n"
                + "  const items = c.items.map(it => ({ name: it.name, bytes: Uint8Array.from(Buffer.from(it.b64, 'base64')) }));\n"
                + "  const res = verifyReportBundle(items, c.options || {});\n"
                + "  return {\n"
                + "    label: c.label,\n"
                + "    valid: res.valid,\n"
                + "    unsafe_io: res.unsafe_io,\n"
                + "    checks: res.checks,\n"
                + "    diff_matched_side: res.lineage && res.lineage.diff_matched_side !== undefined ? res.lineage.diff_matched_side : null,\n"
                + "    errors: res.errors,\n"
                + "  };\n"
                + "});\n"
                + "process.stdout.write(JSON.stringify(out));\n"
            )
            proc = _node_harness.run_node_script(js_harness, stdin_text=json.dumps(batch))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            js_results = json.loads(proc.stdout)
            self.assertEqual(len(js_results), len(cases))

            for js_res in js_results:
                lbl = js_res["label"]
                py_res = py_by_label[lbl]
                exp_valid, exp_side = expected_by_label[lbl]
                with self.subTest(case=lbl):
                    self.assertIs(js_res["valid"], exp_valid, js_res["errors"])
                    self.assertEqual(js_res["valid"], py_res["valid"], js_res["errors"])
                    self.assertEqual(js_res["unsafe_io"], py_res["unsafe_io"])
                    if exp_valid:
                        self.assertEqual(js_res["diff_matched_side"], exp_side)
                    self.assertEqual(
                        js_res["diff_matched_side"],
                        py_res["lineage"].get("diff_matched_side"),
                    )
                    for ck in check_keys:
                        self.assertEqual(js_res["checks"][ck], py_res["checks"][ck], f"{lbl}/{ck}")

    def test_diff_verified_bundles_fail_closed_validation(self) -> None:
        empty_disc = {"by_schema": {}, "analytical": [], "colocated_handoffs": []}
        valid_ver = {"valid": True, "unsafe_io": False, "lineage": {}}

        # Invalid/unsafe ver_before or ver_after rejected fail-closed (I-5).
        bad_vers: list[object] = [
            None,
            [],
            {},
            {"valid": False, "unsafe_io": False},
            {"valid": True, "unsafe_io": True},
            {"valid": 1, "unsafe_io": False},
            {"valid": True, "unsafe_io": 0},
        ]
        for bad_v in bad_vers:
            with self.subTest(bad_ver_before=bad_v):
                with self.assertRaises(abd.ValidationError):
                    abd.diff_verified_bundles(empty_disc, bad_v, empty_disc, valid_ver)  # type: ignore[arg-type]
            with self.subTest(bad_ver_after=bad_v):
                with self.assertRaises(abd.ValidationError):
                    abd.diff_verified_bundles(empty_disc, valid_ver, empty_disc, bad_v)  # type: ignore[arg-type]

        # Non-bool include_schemas rejected.
        for bad_inc in (1, 0, "true", None):
            with self.subTest(bad_include_schemas=bad_inc):
                with self.assertRaises(abd.ValidationError):
                    abd.diff_verified_bundles(
                        empty_disc,
                        valid_ver,
                        empty_disc,
                        valid_ver,
                        include_schemas=bad_inc,  # type: ignore[arg-type]
                    )

        # str/bytes, unknown absent schema, and duplicate schemas rejected.
        for bad_schemas in (
            abv.SCHEMA_STRICT_AUDIT,
            b"synthetic-aerial-strict-audit/1",
            ["synthetic-aerial-unknown/99"],
            [abv.SCHEMA_STRICT_AUDIT, abv.SCHEMA_STRICT_AUDIT],
            [123],
        ):
            with self.subTest(bad_schemas=bad_schemas):
                with self.assertRaises(abd.ValidationError):
                    abd.diff_verified_bundles(
                        empty_disc,
                        valid_ver,
                        empty_disc,
                        valid_ver,
                        schemas=bad_schemas,  # type: ignore[arg-type]
                    )

        # Valid call with include_schemas=True vs False works cleanly.
        res_with = abd.diff_verified_bundles(
            empty_disc, valid_ver, empty_disc, valid_ver, include_schemas=True
        )
        res_without = abd.diff_verified_bundles(
            empty_disc, valid_ver, empty_disc, valid_ver, include_schemas=False
        )
        self.assertIn("schemas", res_with)
        self.assertNotIn("schemas", res_without)
        self.assertIs(res_with["identical"], True)
        self.assertEqual(res_with["summary"], res_without["summary"])

    def test_non_utf8_surrogateescape_filenames_fail_closed_without_unicode_encode_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            _export_canonical_bundle(clean, handoffs_path=BASE_PATH, include_handoffs=True)

            for tag, raw_name, payload in (
                ("surrogate-json", b"/bad\xff.json", b"{}\n"),
                ("surrogate-stray", b"/stray\xff.txt", b"x\n"),
            ):
                with self.subTest(case=tag):
                    bad_dir = tmp / tag
                    shutil.copytree(clean, bad_dir)
                    raw_path = os.fsencode(str(bad_dir)) + raw_name
                    try:
                        with open(raw_path, "wb") as fh:
                            fh.write(payload)
                    except OSError:
                        self.skipTest("filesystem does not allow non-UTF-8 raw byte filenames")

                    rep = abd.diff_bundles(before_dir=bad_dir, after_dir=clean, repo_root=ROOT)
                    self.assertIs(rep["valid"], False)
                    self.assertIs(rep["unsafe_io"], True)
                    self.assertEqual(rep["checks"]["strict_regular_file"], abd.CHECK_FAIL)
                    self.assertEqual(rep["checks"]["strict_bundle_discovery"], abd.CHECK_FAIL)
                    self.assertIsNone(rep["diff"])
                    raw_out = cli_hygiene.canonical_json_bytes(rep).decode("utf-8")
                    self.assertFalse(cli_hygiene.has_surrogates(raw_out))
                    self.assertIsNone(cli_hygiene.find_host_path_leak(raw_out))

    def test_discover_bundle_dir_supports_dot_dotdot_and_preserves_symlink_kinds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory).resolve()
            clean = tmp / "clean"
            _export_canonical_bundle(clean, handoffs_path=BASE_PATH, include_handoffs=True)
            nested_child = tmp / "sibling-cwd"
            nested_child.mkdir()
            sym = tmp / "sym-clean"
            os.symlink(clean, sym)

            # '.' and './' inside clean bundle dir succeed cleanly
            old_cwd = os.getcwd()
            try:
                os.chdir(clean)
                d_dot = abd.discover_bundle_dir(".", side="before")
                self.assertGreaterEqual(len(d_dot["analytical"]), 4)
                d_slash = abd.discover_bundle_dir("./", side="before")
                self.assertEqual(len(d_slash["analytical"]), len(d_dot["analytical"]))
            finally:
                os.chdir(old_cwd)

            # bundle/. succeeds cleanly
            d_bdot = abd.discover_bundle_dir(f"{clean}/.", side="before")
            self.assertEqual(len(d_bdot["analytical"]), len(d_dot["analytical"]))

            # '..' from a subdirectory inside clean (when clean itself has no subdirs, use tmp/clean via ../clean)
            old_cwd = os.getcwd()
            try:
                os.chdir(nested_child)
                d_rel = abd.discover_bundle_dir("../clean", side="before")
                self.assertEqual(len(d_rel["analytical"]), len(d_dot["analytical"]))
            finally:
                os.chdir(old_cwd)

            # sym/. -> KIND_SYMLINK; sym/.. -> KIND_SYMLINK_PARENT
            with self.assertRaises(abd.UnsafeIOError) as sd_ctx:
                abd.discover_bundle_dir(f"{sym}/.", side="before")
            self.assertEqual(sd_ctx.exception.kind, abd.strict_inputs.KIND_SYMLINK)

            with self.assertRaises(abd.UnsafeIOError) as sp_ctx:
                abd.discover_bundle_dir(f"{sym}/..", side="before")
            self.assertEqual(sp_ctx.exception.kind, abd.strict_inputs.KIND_SYMLINK_PARENT)


if __name__ == "__main__":
    unittest.main()
