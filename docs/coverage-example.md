# Worked example — ATT&CK coverage of the example rule set

This page records a measured coverage run over the rules shipped in
`examples/`, so the number below is reproducible rather than asserted.
`tests/test_coverage_example.py` re-runs the same computation and fails
if the result drifts from this page.

## Command

```bash
python -m rulebench coverage --rules examples/rules --techniques examples/techniques.json
```

## Measured result

```text
rulebench coverage — 3/4 techniques covered (75.0%)
  MISSING  T1112
```

The expected technique set is T1059, T1059.001, T1105, and T1112. The
example rules cover T1059 (Command and Scripting Interpreter), its
PowerShell sub-technique T1059.001, and T1105 (Ingress Tool Transfer).
T1112 (Modify Registry) is deliberately left uncovered by the example
set, which is what makes the missing-technique line a useful check: a
coverage report that only ever prints 100% would prove nothing.

The JSON form (`--format json`) additionally lists techniques the rules
cover beyond the expected set (T1033, T1218, T1218.011) and the rule IDs
behind each covered technique, so a detection engineer can trace every
coverage claim back to a rule.

## Why it matters

Detection content is only as good as its conformance evidence. The same
harness that produces this report lints the rules, runs them against
the example events in `examples/cases.yaml`, and fails CI when a rule
stops matching the event it was written for.
