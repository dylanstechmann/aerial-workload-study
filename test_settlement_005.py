import copy
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import settlement_005_contract as s5
import settlement_005_contribution as s5c


ROOT = Path(__file__).resolve().parent
S001_DIR = ROOT / "examples" / "settlement-001"
S002_DIR = ROOT / "examples" / "settlement-002"
S003_DIR = ROOT / "examples" / "settlement-003"
S004_DIR = ROOT / "examples" / "settlement-004"
S005_DIR = ROOT / "examples" / "settlement-005"
SCENARIO_PATH = S005_DIR / "scenario.json"
CONTRIBUTION_PATH = S005_DIR / "operations-contribution.json"
CONTRACT_PATH = ROOT / "settlement_005_contract.py"
S003_VALIDATOR_PATH = ROOT / "settlement_operations.py"
S004_CONTRACT_PATH = ROOT / "settlement_004_contract.py"
S004_CONTRIBUTION_SCRIPT_PATH = ROOT / "settlement_004_contribution.py"
HANDOFFS_PATH = ROOT / "handoffs.json"

PINNED_S005_SCENARIO_BYTES = 15581
PINNED_S005_SCENARIO_SHA256 = (
    "0be359efe13d7fd471f9e825d8a384507638dda0080895e984ff94ad61611217"
)
PINNED_CONTRACT_BYTES = 66976
PINNED_CONTRACT_SHA256 = (
    "e7835fac2ac0c7d4af753f0c92c229546ca0ee2c5e6a015a1b4ac8db3dfd5607"
)
PINNED_S005_CONTRIBUTION_BYTES = 11498
PINNED_S005_CONTRIBUTION_SHA256 = (
    "73fe1949bd1e4ccb5e4c871b4a68e727ff6b8c2371bb831e8cee92d29d7040e6"
)

# Pinned untouched invariants from prior settlement waves (001..004).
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
PINNED_S003_SCENARIO_SHA256 = (
    "c5ec0463af9f6ed752ff8cb39713ca837bd8c80b98f7d0114fa46f3c4c8219c6"
)
PINNED_S003_CONTRIBUTION_SHA256 = (
    "46054e2c522d5de3b36be9dd0c79d4b57f05eaf1b03b0609a283d9344ff68fc0"
)
PINNED_S003_VALIDATOR_SHA256 = (
    "fb45a5010c0db2917913efa9fc7dfab8d63b81b9a0612ff7718751b9122ec402"
)
PINNED_S004_SCENARIO_SHA256 = (
    "a6294aebab8d506ac3039c3cfb3256060952581cf8ce54d9908264246b12846b"
)
PINNED_S004_CONTRIBUTION_SHA256 = (
    "e004e9b1691886388ec6041529b1477431f138e0c19027dd83bf147490d27205"
)
PINNED_S004_CONTRACT_SHA256 = (
    "79caca0e4e5c874382bf08ba822a8ce6b73cd934e2cd99ef1244705afa416a47"
)
PINNED_S004_CONTRIBUTION_SCRIPT_SHA256 = (
    "30fc3b129be255bb782f263320dd3f0a8aa8f392dd494a8ae89e2d37136c5b4c"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Settlement005Tests(unittest.TestCase):
    def test_vendored_contract_pins_and_untouched_prior_settlement_invariants(self):
        scenario_raw = SCENARIO_PATH.read_bytes()
        self.assertEqual(len(scenario_raw), PINNED_S005_SCENARIO_BYTES)
        self.assertEqual(s5.sha256_bytes(scenario_raw), PINNED_S005_SCENARIO_SHA256)

        contract_raw = CONTRACT_PATH.read_bytes()
        self.assertEqual(len(contract_raw), PINNED_CONTRACT_BYTES)
        self.assertEqual(s5.sha256_bytes(contract_raw), PINNED_CONTRACT_SHA256)

        # Prior settlement-001..004 artifacts and validators remain untouched.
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
        self.assertEqual(sha256_file(S003_DIR / "scenario.json"), PINNED_S003_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S003_DIR / "operations-contribution.json"),
            PINNED_S003_CONTRIBUTION_SHA256,
        )
        self.assertEqual(sha256_file(S003_VALIDATOR_PATH), PINNED_S003_VALIDATOR_SHA256)
        self.assertEqual(sha256_file(S004_DIR / "scenario.json"), PINNED_S004_SCENARIO_SHA256)
        self.assertEqual(
            sha256_file(S004_DIR / "operations-contribution.json"),
            PINNED_S004_CONTRIBUTION_SHA256,
        )
        self.assertEqual(sha256_file(S004_CONTRACT_PATH), PINNED_S004_CONTRACT_SHA256)
        self.assertEqual(
            sha256_file(S004_CONTRIBUTION_SCRIPT_PATH),
            PINNED_S004_CONTRIBUTION_SCRIPT_SHA256,
        )

    def test_reemit_matches_committed_contribution_bytes_sha256_and_no_host_paths(self):
        contribution = s5c.build_operations_contribution()
        emitted_bytes = s5.canonical_json_bytes(contribution)

        self.assertEqual(len(emitted_bytes), PINNED_S005_CONTRIBUTION_BYTES)
        self.assertEqual(s5.sha256_bytes(emitted_bytes), PINNED_S005_CONTRIBUTION_SHA256)
        self.assertEqual(CONTRIBUTION_PATH.read_bytes(), emitted_bytes)

        # No absolute host workspace path leaked into emitted JSON or committed settlement-005 files.
        host_prefix = "/" + "workspace/"
        for path in (
            CONTRACT_PATH,
            SCENARIO_PATH,
            CONTRIBUTION_PATH,
            ROOT / "settlement_005_contribution.py",
            ROOT / "docs" / "settlement-005.md",
            ROOT / "test_settlement_005.py",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(host_prefix, text, f"host path leaked into {path.name}")
            self.assertNotIn(str(ROOT), text, f"repo root path leaked into {path.name}")

        # Repeated emission is byte-identical.
        contribution_2 = s5c.build_operations_contribution()
        self.assertEqual(s5.canonical_json_bytes(contribution_2), emitted_bytes)

    def test_validate_contribution_with_repo_root_and_domain_invariants(self):
        scenario, scenario_sha = s5.load_scenario(SCENARIO_PATH)
        self.assertEqual(scenario_sha, PINNED_S005_SCENARIO_SHA256)

        contribution, _ = s5.load_strict_json(CONTRIBUTION_PATH)
        self.assertEqual(
            s5.validate_contribution(
                contribution, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
            ),
            [],
        )

        self.assertEqual(set(contribution.keys()), s5.REQUIRED_CONTRIBUTION_KEYS)
        self.assertEqual(contribution["schema"], "operations-contribution/3")
        self.assertEqual(contribution["scenario_id"], "settlement-005")
        self.assertEqual(contribution["scenario_sha256"], PINNED_S005_SCENARIO_SHA256)
        self.assertEqual(contribution["repo"], "aerial-workload-study")
        self.assertEqual(contribution["zone_id"], "drone-ops")
        self.assertEqual(contribution["generated_by"], s5c.GENERATED_BY)

        # Capability invariants across all 9 sites.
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
        all_scenario_sites = sorted(s["site_id"] for s in scenario["sites"])
        self.assertEqual(len(all_scenario_sites), 9)
        self.assertEqual(cap["site_ids"], all_scenario_sites)

        # Task invariants (7 tasks: 4 retained + 3 new settlement-005 tasks).
        tasks_by_id = {t["task_id"]: t for t in contribution["tasks"]}
        self.assertEqual(
            sorted(tasks_by_id.keys()),
            [
                "aerial-workload-study:automated-coverage-gap-dispatch-audit",
                "aerial-workload-study:deep-space-transit-telemetry-resupply-check",
                "aerial-workload-study:human-coverage-gap-exception-review",
                "aerial-workload-study:mars-exploratory-exception-audit",
                "aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit",
                "aerial-workload-study:orbital-station-freeflyer-exception-review",
                "aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit",
            ],
        )

        expected_tasks = {
            "aerial-workload-study:automated-coverage-gap-dispatch-audit": {
                "site_ids": [
                    "earth-subsurface",
                    "earth-surface-rural-florida",
                    "mars-subsurface",
                    "sky-island",
                ],
                "required_skills": ["data_review_evidence", "scheduling_planning"],
                "safety_class": "S0_software_only",
                "hours_per_week": "3.5",
                "source_ref": "domain_survey_evidence.py",
            },
            "aerial-workload-study:human-coverage-gap-exception-review": {
                "site_ids": [
                    "earth-subsurface",
                    "earth-surface-rural-florida",
                    "sky-island",
                ],
                "required_skills": ["data_review_evidence"],
                "safety_class": "S3_crew_judgement_only",
                "hours_per_week": "1",
                "source_ref": "review_decision.py",
            },
            "aerial-workload-study:mars-exploratory-exception-audit": {
                "site_ids": ["mars-subsurface"],
                "required_skills": ["data_review_evidence"],
                "safety_class": "S3_crew_judgement_only",
                "hours_per_week": "0.5",
                "source_ref": "review_decision.py",
            },
            "aerial-workload-study:deep-space-transit-telemetry-resupply-check": {
                "site_ids": ["deep-space-ship"],
                "required_skills": ["scheduling_planning"],
                "safety_class": "S0_software_only",
                "hours_per_week": "1",
                "source_ref": "audit.py",
            },
            "aerial-workload-study:orbital-station-telemetry-and-freeflyer-schedule-audit": {
                "site_ids": ["orbital-station"],
                "required_skills": ["data_review_evidence", "scheduling_planning"],
                "safety_class": "S0_software_only",
                "hours_per_week": "1.5",
                "source_ref": "settlement_multisite.py",
            },
            "aerial-workload-study:orbital-station-freeflyer-exception-review": {
                "site_ids": ["orbital-station"],
                "required_skills": ["data_review_evidence"],
                "safety_class": "S3_crew_judgement_only",
                "hours_per_week": "0.5",
                "source_ref": "review_decision.py",
            },
            "aerial-workload-study:multisite-dispatch-charging-and-spares-queue-audit": {
                "site_ids": [
                    "earth-subsurface",
                    "earth-surface-rural-florida",
                    "sky-island",
                ],
                "required_skills": ["scheduling_planning"],
                "safety_class": "S0_software_only",
                "hours_per_week": "1",
                "source_ref": "audit.py",
            },
        }
        for tid, spec in expected_tasks.items():
            task = tasks_by_id[tid]
            self.assertEqual(task["zone_id"], "drone-ops")
            self.assertEqual(task["site_ids"], spec["site_ids"])
            self.assertEqual(task["required_skills"], spec["required_skills"])
            self.assertEqual(task["safety_class"], spec["safety_class"])
            self.assertEqual(task["hours_per_week"], spec["hours_per_week"])
            self.assertEqual(task["status"], "declared_assumption")
            self.assertEqual(task["source_ref"], spec["source_ref"])
            self.assertTrue((ROOT / task["source_ref"]).is_file())
            self.assertEqual(task["longevity_hallmarks"], [])

        # Symmetry invariant: every site receiving automated data_review_evidence audit
        # has a paired S3_crew_judgement_only human exception review task.
        auto_review_sites = sorted(
            {
                site
                for t in contribution["tasks"]
                if t["safety_class"] == "S0_software_only"
                and "data_review_evidence" in t["required_skills"]
                for site in t["site_ids"]
            }
        )
        s3_sites = sorted(
            {
                site
                for t in contribution["tasks"]
                if t["safety_class"] == "S3_crew_judgement_only"
                for site in t["site_ids"]
            }
        )
        self.assertEqual(
            auto_review_sites,
            [
                "earth-subsurface",
                "earth-surface-rural-florida",
                "mars-subsurface",
                "orbital-station",
                "sky-island",
            ],
        )
        self.assertEqual(s3_sites, auto_review_sites)

        # Live-dependency invariant: zero retired dependencies, all active repos.
        active_repos = set(scenario["contributing_repos"])
        retired_repos = {r["repo"] for r in scenario["retired_repos"]}
        self.assertEqual(len(active_repos), 14)
        self.assertEqual(len(retired_repos), 6)
        dep_repos = [d["on_repo"] for d in contribution["dependencies"]]
        self.assertEqual(
            dep_repos,
            [
                "follow-me-drone-agent",
                "habitat-resource-sandbox",
                "open-construction-equipment",
                "rural-florida-agriculture",
                "uniStemCourseSimulators",
            ],
        )
        self.assertEqual(set(dep_repos) & retired_repos, set())
        self.assertTrue(set(dep_repos).issubset(active_repos))

        # Longevity scope and governance gates.
        self.assertEqual(contribution["longevity_links"], [])
        self.assertIsInstance(contribution["longevity_note"], str)
        self.assertTrue(contribution["longevity_note"].strip())

        gates_text = "\n".join(contribution["gates"])
        for marker in (
            "BG-001..015 remain UNRESOLVED",
            "not_assessed",
            "deep-space-ship",
            "comparative_transit_ledger",
            "physical_flight_ready=false",
            "habitability_assessed=false",
            "orbital-station",
            "limited_envelope",
            "pressurized microgravity interior free-flyer",
            "no exposed-prop follow-me-drone-agent flight in microgravity",
            "WO-DRN-001",
            "midday solar charging window",
            "controls_robot=false",
            "controls_flight=false",
            "physical_operation_authorized=false",
            "resolves_human_gate=false",
            "human_review_still_required=true",
            "S3_crew_judgement_only",
            "mars-subsurface",
            "scenario.retired_repos",
        ):
            self.assertIn(marker, gates_text)

    def test_validation_fails_closed_on_tampered_contributions(self):
        scenario, scenario_sha = s5.load_scenario(SCENARIO_PATH)
        contribution = s5c.build_operations_contribution()

        mutations = [
            ("extra-top-key", lambda c: c.update(extra=1)),
            ("bad-scenario-sha", lambda c: c.update(scenario_sha256="0" * 64)),
            ("wrong-schema-v2", lambda c: c.update(schema="operations-contribution/2")),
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
            (
                "retired-repo-dependency",
                lambda c: c["dependencies"].append(
                    {"on_repo": "open-perfusion-rig", "reason": "retired repo must fail"}
                ),
            ),
            (
                "self-dependency",
                lambda c: c["dependencies"].append(
                    {"on_repo": "aerial-workload-study", "reason": "self dep must fail"}
                ),
            ),
            (
                "duplicate-dependency",
                lambda c: c["dependencies"].append(
                    {"on_repo": "habitat-resource-sandbox", "reason": "duplicate must fail"}
                ),
            ),
            (
                "longevity-link-missing-owner-review-status",
                lambda c: c.update(
                    longevity_links=[
                        {
                            "link_id": "aerial-workload-study:bad-link",
                            "hallmarks": ["cellular_senescence"],
                            "approach": "in_vitro_models",
                            "evidence_level": "synthetic_fixture",
                            "evidence_depth": "in_silico_or_synthetic_only",
                            "description": "missing owner_review_status must fail",
                            "source_ref": "audit.py",
                        }
                    ]
                ),
            ),
            (
                "longevity-link-synthetic-claims-empirical-depth",
                lambda c: c.update(
                    longevity_links=[
                        {
                            "link_id": "aerial-workload-study:overclaim-link",
                            "hallmarks": ["cellular_senescence"],
                            "approach": "in_vitro_models",
                            "evidence_level": "synthetic_fixture",
                            "evidence_depth": "E3_in_vivo_model",
                            "owner_review_status": "pending",
                            "description": "synthetic_fixture claiming E3 must fail",
                            "source_ref": "audit.py",
                        }
                    ]
                ),
            ),
        ]

        for label, mutate in mutations:
            with self.subTest(mutation=label):
                tampered = copy.deepcopy(contribution)
                mutate(tampered)
                errors = s5.validate_contribution(
                    tampered, scenario, scenario_sha, repo_root=ROOT, raise_on_error=False
                )
                self.assertTrue(errors, f"expected validation error for {label}")
                with self.assertRaises(s5.ContractError):
                    s5.validate_contribution(
                        tampered, scenario, scenario_sha, repo_root=ROOT, raise_on_error=True
                    )

    def test_cli_emit_validate_check_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            out_path = tmp / "operations-contribution.json"

            emit_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_005_contribution.py",
                    "emit-settlement-005",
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
                    "settlement_005_contribution.py",
                    "emit-settlement-005",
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
                    "settlement_005_contribution.py",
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
                    "settlement_005_contribution.py",
                    "check",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk_proc.returncode, 0, chk_proc.stderr)
            self.assertIn("OK:", chk_proc.stdout)

            # Vendored settlement_005_contract.py CLI validates scenario & contribution with --repo-root .
            vendored_scen = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_005_contract.py",
                    "validate-scenario",
                    "examples/settlement-005/scenario.json",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(vendored_scen.returncode, 0, vendored_scen.stderr)
            self.assertIn("OK:", vendored_scen.stdout)

            vendored_val = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "settlement_005_contract.py",
                    "validate-contribution",
                    "examples/settlement-005/operations-contribution.json",
                    "--scenario",
                    "examples/settlement-005/scenario.json",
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
                    "settlement_005_contribution.py",
                    "emit-settlement-005",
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
                    "settlement_005_contribution.py",
                    "emit-settlement-005",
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
                    "settlement_005_contribution.py",
                    "emit-settlement-005",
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


if __name__ == "__main__":
    unittest.main()
