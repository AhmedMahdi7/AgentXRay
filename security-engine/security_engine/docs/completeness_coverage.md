# Completeness and Detection Coverage Semantics

## Purpose

The engine distinguishes whether a rule is supported, whether its analysis execution ran to completion, and whether detection coverage has been measured.

## Rule-level fields

- `applicability=SUPPORTED`: the rule's analysis pattern is supported by the available input representation.
- `applicability=NOT_SUPPORTED`: the current input contract does not provide the required representation for this rule.
- `applicability=NOT_APPLICABLE`: a value permitted by the model and reserved for a case where the rule is supported but its preconditions do not apply to the analyzed target. The current implementation does not assign this value; it is not an observed execution state in this release. It must not be inferred merely because no finding was produced.
- `execution_status=COMPLETED`: the rule's graph search completed without a configured path/time limit being reached.
- `execution_status=INCOMPLETE`: the search stopped because a path or time limit was reached.
- `execution_status=NOT_RUN`: the rule could not run because its required input representation was unavailable.
- `complete` remains for backward compatibility and is false whenever execution did not complete or did not run. In the current rule implementations, it reflects whether that rule's graph-search execution completed; it is not, by itself, a measure of detection quality or coverage.

### Model validation boundary

`RuleAnalysisResult` declares `applicability` and `execution_status` as `Literal` fields, which restricts each field to its permitted values during model validation. These field declarations do not, by themselves, enforce cross-field invariants between `applicability`, `execution_status`, and `complete`. For example, the model type annotations alone do not guarantee that every `NOT_SUPPORTED` result must also be `NOT_RUN` with `complete=False`. That combination is the behavior implemented by the current Identity Privilege rule for Static Analyzer 1.2.0; it should not be described as an automatic Pydantic guarantee for every possible `RuleAnalysisResult` instance.

## Identity privilege rule

The current Static Analyzer 1.2.0 input does not emit `IDENTITY` nodes. When none are present, Identity Privilege Abuse is reported as `NOT_SUPPORTED` and `NOT_RUN`, not as a completed negative detection and not as an ordinary truncated search.

## Detection coverage

`SecurityAnalysisResult.coverage_status` is `NOT_MEASURED`. Completing graph searches does not establish detection coverage. Coverage requires a documented benchmark corpus with expected outcomes, including positive and negative cases, and measurement of true positives, false positives, false negatives, and applicable denominators. No coverage percentage is inferred from rule execution status or the absence of findings.

## Overall completeness

The existing `SecurityAnalysisResult.complete` remains conservative: it is true only when every configured rule reports `complete=True`. A rule that is `NOT_SUPPORTED`/`NOT_RUN` therefore keeps overall analysis incomplete. The additional fields explain why it is incomplete instead of conflating unsupported input with search truncation.
