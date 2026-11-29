import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import oce_evidence
import survey_evidence


ROOT = Path(__file__).parent


def digest(graph):
    return hashlib.sha256(json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ScheduleComparisonTests(unittest.TestCase):
    def setUp(self):
        self.graph = {"BW-005": [], "BW-021": []}
        self.packages = {key: {"dependencies": deps} for key, deps in self.graph.items()}
        self.report = {
            "schemaVersion": "1.0.0",
            "comparisonScope": "work package IDs and direct prerequisites",
            "suppliedGraphSha256": digest(self.graph), "suppliedPackageCount": 2,
            "referenceGraphSha256": digest(self.graph), "referencePackageCount": 2,
            "missingPackageIds": [], "extraPackageIds": [], "sharedPackageDifferences": [],
            "graphMatches": True,
        }

    def test_both_adapters_attach_only_scope_and_source(self):
        for module, manifest, source in [
            (survey_evidence, "examples/survey-evidence.json", "oce-result-survey-fixture.json"),
            (oce_evidence, "aerial-oce-evidence.json", "oce-result-fixture.json"),
        ]:
            with self.subTest(module=module), tempfile.TemporaryDirectory() as directory:
                original = module.validate_files(ROOT / manifest, ROOT / source)
                scope = original["dependency_scope"]
                n = len(scope["included_package_ids"])
                sha = scope["supplied_graph_sha256"]
                comparison = dict(self.report, suppliedPackageCount=n, referencePackageCount=n,
                                  suppliedGraphSha256=sha, referenceGraphSha256=sha)
                path = Path(directory) / "comparison.json"
                path.write_text(json.dumps(comparison))
                checked = module.validate_files(ROOT / manifest, ROOT / source, comparison_path=path)
                checked_scope = checked.pop("dependency_scope")
                self.assertEqual(checked_scope["canonical_schedule_completeness"], "complete")
                self.assertTrue(checked_scope["canonical_register_comparison_performed"])
                self.assertEqual(checked["source"].pop("scheduleComparisonSha256"),
                                 hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertEqual(checked, {k: v for k, v in original.items() if k != "dependency_scope"})

    def test_missing_reference_package_with_edge_and_detects_drift(self):
        reference = dict(self.graph, **{"BW-005": ["BW-003"], "BW-003": []})
        report = dict(self.report, referenceGraphSha256=digest(reference), referencePackageCount=3,
                      missingPackageIds=["BW-003"], graphMatches=False, sharedPackageDifferences=[
                          {"packageId": "BW-005", "missingPrerequisites": ["BW-003"], "extraPrerequisites": []},
                      ])
        self.assertEqual(oce_evidence.dependency_scope(self.packages, report)["canonical_schedule_completeness"],
                         "partial")
        for changes in ({"suppliedGraphSha256": "a" * 64}, {"missingPackageIds": ["BW-021"]},
                        {"graphMatches": True}, {"referencePackageCount": 4},
                        {"sharedPackageDifferences": [{"packageId": "BW-005", "missingPrerequisites": [],
                                                       "extraPrerequisites": ["BW-021"]}]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                oce_evidence.dependency_scope(self.packages, {**report, **changes})

    def test_extra_edge_and_reference_digest_reconstruction(self):
        packages = copy.deepcopy(self.packages)
        packages["BW-021"]["dependencies"] = ["BW-005"]
        supplied_sha = digest({key: row["dependencies"] for key, row in packages.items()})
        report = dict(self.report, suppliedGraphSha256=supplied_sha, graphMatches=False, sharedPackageDifferences=[
            {"packageId": "BW-021", "missingPrerequisites": [], "extraPrerequisites": ["BW-005"]},
        ])
        self.assertEqual(oce_evidence.dependency_scope(packages, report)["canonical_schedule_completeness"],
                         "different")
        with self.assertRaisesRegex(ValueError, "reference graph digest"):
            oce_evidence.dependency_scope(packages, dict(report, referenceGraphSha256="0" * 64))
