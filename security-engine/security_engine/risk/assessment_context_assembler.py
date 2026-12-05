from __future__ import annotations

from security_engine.models.models import (
    AssessmentContextValue,
    AssessmentContextConflict,
    RiskAssessmentInput,
)


CONTEXT_GROUPS = (
    "impact",
    "exploitability",
    "exposure",
)


def _valid_evidence(evidence):
    if not isinstance(evidence, list):
        return []

    return [
        item
        for item in evidence
        if isinstance(item, dict) and item
    ]


def _merge_evidence(*evidence_groups):
    merged = []

    for group in evidence_groups:
        for item in _valid_evidence(group):
            if item not in merged:
                merged.append(dict(item))

    return merged


def _values_equal(first, second):
    return first == second


def _is_confirmed(value):
    return (
        value.status == "CONFIRMED"
        and value.value is not None
        and bool(_valid_evidence(value.evidence))
    )


def _is_inferred(value):
    return (
        value.status == "INFERRED"
        and value.value is not None
        and bool(_valid_evidence(value.evidence))
    )


def _is_reported(value):
    return (
        value.status == "REPORTED"
        and value.value is not None
    )


def _collect_conflicts(graph_value, external_value):
    conflicts = []

    # Preserve conflicts collected in previous assembly operations.
    for context_value in (graph_value, external_value):
        for conflict in context_value.conflicts:
            if conflict not in conflicts:
                conflicts.append(conflict.model_copy(deep=True))

    graph_has_value = (
        graph_value.status in ("CONFIRMED", "INFERRED", "REPORTED")
        and graph_value.value is not None
    )

    external_has_value = (
        external_value.status in ("CONFIRMED", "INFERRED", "REPORTED")
        and external_value.value is not None
    )

    # Record a new conflict only when both values exist and differ.
    if (
        graph_has_value
        and external_has_value
        and not _values_equal(
            graph_value.value,
            external_value.value,
        )
    ):
        candidates = (
            ("GRAPH", graph_value),
            ("EXTERNAL", external_value),
        )

        for source, context_value in candidates:
            conflict = AssessmentContextConflict(
                source=source,
                value=context_value.value,
                status=context_value.status,
                provenance=context_value.provenance,
                evidence=_valid_evidence(context_value.evidence),
            )

            if conflict not in conflicts:
                conflicts.append(conflict)

    return conflicts


def _unknown_value(
    graph_value,
    external_value,
    conflicts=None,
):
    return AssessmentContextValue(
        value=None,
        status="UNKNOWN",
        provenance=None,
        evidence=_merge_evidence(
            graph_value.evidence,
            external_value.evidence,
        ),
        conflicts=conflicts or [],
    )


def _preserve_value(value, conflicts):
    result = value.model_copy(deep=True)
    result.conflicts = conflicts
    return result


def _merge_context_value(
    graph_value: AssessmentContextValue,
    external_value: AssessmentContextValue,
) -> AssessmentContextValue:

    conflicts = _collect_conflicts(
        graph_value,
        external_value,
    )

    graph_confirmed = _is_confirmed(graph_value)
    external_confirmed = _is_confirmed(external_value)

    graph_inferred = _is_inferred(graph_value)
    external_inferred = _is_inferred(external_value)

    graph_reported = _is_reported(graph_value)
    external_reported = _is_reported(external_value)

    # Both confirmed.
    if graph_confirmed and external_confirmed:

        if not _values_equal(
            graph_value.value,
            external_value.value,
        ):
            return _unknown_value(
                graph_value,
                external_value,
                conflicts,
            )

        result = graph_value.model_copy(deep=True)
        result.evidence = _merge_evidence(
            graph_value.evidence,
            external_value.evidence,
        )
        result.provenance = (
            graph_value.provenance
            if graph_value.provenance == external_value.provenance
            else None
        )
        result.conflicts = conflicts
        return result

    # Confirmed takes precedence over inferred or reported.
    if graph_confirmed:
        if (
            external_value.value is not None
            and external_value.status in ("INFERRED", "REPORTED")
            and not _values_equal(
                graph_value.value,
                external_value.value,
            )
        ):
            return _preserve_value(graph_value, conflicts)

        return _preserve_value(graph_value, conflicts)

    if external_confirmed:
        if (
            graph_value.value is not None
            and graph_value.status in ("INFERRED", "REPORTED")
            and not _values_equal(
                graph_value.value,
                external_value.value,
            )
        ):
            return _preserve_value(external_value, conflicts)

        return _preserve_value(external_value, conflicts)

    # Both inferred.
    if graph_inferred and external_inferred:

        if not _values_equal(
            graph_value.value,
            external_value.value,
        ):
            return _unknown_value(
                graph_value,
                external_value,
                conflicts,
            )

        result = graph_value.model_copy(deep=True)
        result.evidence = _merge_evidence(
            graph_value.evidence,
            external_value.evidence,
        )
        result.provenance = (
            graph_value.provenance
            if graph_value.provenance == external_value.provenance
            else None
        )
        result.conflicts = conflicts
        return result

    # Inferred takes precedence over reported.
    if graph_inferred:
        if (
            external_reported
            and not _values_equal(
                graph_value.value,
                external_value.value,
            )
        ):
            return _unknown_value(
                graph_value,
                external_value,
                conflicts,
            )

        return _preserve_value(graph_value, conflicts)

    if external_inferred:
        if (
            graph_reported
            and not _values_equal(
                graph_value.value,
                external_value.value,
            )
        ):
            return _unknown_value(
                graph_value,
                external_value,
                conflicts,
            )

        return _preserve_value(external_value, conflicts)

    # Both reported.
    if graph_reported and external_reported:

        if not _values_equal(
            graph_value.value,
            external_value.value,
        ):
            return _unknown_value(
                graph_value,
                external_value,
                conflicts,
            )

        result = graph_value.model_copy(deep=True)
        result.provenance = (
            graph_value.provenance
            if graph_value.provenance == external_value.provenance
            else None
        )
        result.conflicts = conflicts
        return result

    # One reported, other unknown.
    if graph_reported:
        return _preserve_value(graph_value, conflicts)

    if external_reported:
        return _preserve_value(external_value, conflicts)

    return _unknown_value(
        graph_value,
        external_value,
        conflicts,
    )


def assemble_risk_assessment_input(
    graph_context: RiskAssessmentInput,
    external_context: RiskAssessmentInput | None = None,
) -> RiskAssessmentInput:

    if not isinstance(graph_context, RiskAssessmentInput):
        raise TypeError(
            "graph_context must be a RiskAssessmentInput."
        )

    if external_context is not None and not isinstance(
        external_context,
        RiskAssessmentInput,
    ):
        raise TypeError(
            "external_context must be a RiskAssessmentInput or None."
        )

    if external_context is None:
        external_context = RiskAssessmentInput()

    merged_groups = {}

    for group_name in CONTEXT_GROUPS:

        graph_group = getattr(
            graph_context,
            group_name,
        )

        external_group = getattr(
            external_context,
            group_name,
        )

        merged_fields = {}

        for field_name in type(graph_group).model_fields:

            merged_fields[field_name] = _merge_context_value(
                getattr(graph_group, field_name),
                getattr(external_group, field_name),
            )

        merged_groups[group_name] = type(graph_group)(
            **merged_fields
        )

    return RiskAssessmentInput(
        impact=merged_groups["impact"],
        exploitability=merged_groups["exploitability"],
        exposure=merged_groups["exposure"],
    )