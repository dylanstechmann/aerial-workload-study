# Survey evidence fixture provenance

`survey-evidence.json` is a vendored, aggregate-only synthetic manifest. It is
not a real survey, flight, site, person, or place record, and it was never
produced by field equipment.

- Source repository: `follow-me-drone-agent` (sibling checkout, read only here)
- Source HEAD: `899bd26c291334e9c159efd3bb17937e96ceec7c`
- Generator command, run from the source repository root:
  `PYTHONPATH=src python3 -B -m follow_me.survey_receipt --evidence-out /tmp/survey-evidence.json`
- Generated: 2026-11-29 (agent run)
- File size: 856 bytes
- SHA-256 of this vendored file:
  `e75cb33acd935201ad55d92549a81b07e7c70f14111c198fe1cb1ad7e2efe973`
- Embedded `receipt_sha256`:
  `6be4cf94785f865b84f008bccf9c9bd20b970fb8af8fdb189c709c87b5a9e272`
- Embedded `trace_sha256`:
  `be08325f83cfb019deeb311ed0ea3dbd7684b2dd2d6fd0dcbed61ddd43a73582`
- Fixture ID: `bunker-corridor-survey`

The manifest contains no ticks, coordinates, route or world data, filenames,
relative or absolute paths, or absolute timestamps. It is copied verbatim from
the generator output and is used only by this repository's offline examples and
tests. A later consumer must not treat it as survey control, gate acceptance,
flight evidence, or a real-site finding.
