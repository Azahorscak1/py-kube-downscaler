import re

from kube_downscaler.resources.constrainttemplate import (
    ConstraintTemplate,
    _sanitize_for_rego_string,
)
from kube_downscaler.resources.policy import (
    KubeDownscalerJobsPolicy,
    _sanitize_for_kyverno_expr,
)


# --- Tests for _sanitize_for_rego_string ---


def test_sanitize_for_rego_string_escapes_double_quotes():
    assert _sanitize_for_rego_string('foo"bar') == 'foo\\"bar'


def test_sanitize_for_rego_string_escapes_backslashes():
    assert _sanitize_for_rego_string("foo\\bar") == "foo\\\\bar"


def test_sanitize_for_rego_string_escapes_both():
    assert _sanitize_for_rego_string('a\\"b') == 'a\\\\\\"b'


def test_sanitize_for_rego_string_no_change_for_safe_input():
    assert _sanitize_for_rego_string("my-safe-job-name") == "my-safe-job-name"


# --- Tests for _sanitize_for_kyverno_expr ---


def test_sanitize_for_kyverno_expr_escapes_single_quotes():
    assert _sanitize_for_kyverno_expr("foo'bar") == "foo\\'bar"


def test_sanitize_for_kyverno_expr_escapes_template_close():
    assert _sanitize_for_kyverno_expr("foo}}bar") == "foo} }bar"


def test_sanitize_for_kyverno_expr_no_change_for_safe_input():
    assert _sanitize_for_kyverno_expr("my-safe-job-name") == "my-safe-job-name"


# --- Tests for injection prevention in ConstraintTemplate ---


def test_constraint_template_excluded_jobs_injection_prevented():
    """A malicious excluded_jobs value should be escaped, not injected into Rego."""
    # excluded_jobs are plain strings (not compiled regexes), so injection payloads
    # with unbalanced parens are valid input. re.escape() + Rego string escaping
    # neutralizes them.
    malicious_input = '")}\n violation[{"msg": "pwned"}] { true\nfoo("'
    matching_labels = frozenset([re.compile("")])

    result = ConstraintTemplate.create_constraint_template_crd(
        excluded_jobs=[malicious_input], matching_labels=matching_labels
    )

    rego = result["spec"]["targets"][0]["rego"]
    # The malicious payload should NOT appear as a raw Rego violation rule
    assert 'violation[{"msg": "pwned"}]' not in rego


def test_constraint_template_matching_labels_injection_prevented():
    """A malicious matching_labels value containing quotes should be escaped in Rego."""
    # Use a pattern that is valid regex but contains a double quote,
    # which would break out of a Rego string literal if not escaped.
    malicious_pattern = 'foo"bar'
    matching_labels = frozenset([re.compile(malicious_pattern)])

    result = ConstraintTemplate.create_constraint_template_crd(
        excluded_jobs=["safe-job"], matching_labels=matching_labels
    )

    rego = result["spec"]["targets"][0]["rego"]
    # The double quote should be escaped in the Rego string
    assert 'has_matched_labels("foo\\"bar"' in rego
    # It should NOT contain the raw unescaped pattern that would break the Rego string
    assert 'has_matched_labels("foo"bar"' not in rego


def test_constraint_template_normal_input_works():
    """Normal (safe) inputs should produce valid policy CRDs."""
    matching_labels = frozenset([re.compile("")])
    result = ConstraintTemplate.create_constraint_template_crd(
        excluded_jobs=["my-job", "another-job"], matching_labels=matching_labels
    )

    rego = result["spec"]["targets"][0]["rego"]
    # re.escape escapes hyphens, and _sanitize_for_rego_string doubles the backslash
    assert "my\\\\-job" in rego or "my-job" in rego
    assert "another\\\\-job" in rego or "another-job" in rego
    assert "package kubedownscalerjobsconstraint" in rego


# --- Tests for injection prevention in Kyverno Policy ---


def test_kyverno_excluded_jobs_injection_prevented():
    """A malicious excluded_jobs value should be escaped in Kyverno expressions."""
    malicious_input = "') }}malicious{{ regex_match('"
    obj = KubeDownscalerJobsPolicy.create_job_policy("default")

    result = KubeDownscalerJobsPolicy.append_excluded_jobs_condition(
        obj, excluded_jobs=[malicious_input], has_matching_labels_arg=False
    )

    condition = result["spec"]["rules"][0]["validate"]["deny"]["conditions"]["all"][-1]
    key = condition["key"]
    # The malicious payload should be escaped, not raw
    assert "malicious{{ regex_match" not in key


def test_kyverno_matching_labels_injection_prevented():
    """A malicious matching_labels value containing quotes should be escaped."""
    # Use a pattern that is valid regex but contains a single quote,
    # which would break out of a Kyverno JMESPath string if not escaped.
    malicious_pattern = "foo'bar"
    matching_labels = frozenset([re.compile(malicious_pattern)])

    result = KubeDownscalerJobsPolicy.create_job_policy_with_matching_labels(
        "default", matching_labels
    )

    conditions = result["spec"]["rules"][0]["validate"]["foreach"][0]["deny"]["conditions"]["all"]
    # Find the condition that was added for matching_labels
    found = False
    for cond in conditions:
        if "regex_match" in cond["key"] and "element.key" in cond["key"]:
            # The single quote should be escaped
            assert "foo\\'bar" in cond["key"]
            # The raw unescaped pattern should NOT be present
            assert "foo'bar'" not in cond["key"]
            found = True
            break
    assert found, "matching_labels condition not found in policy"


def test_kyverno_normal_input_works():
    """Normal (safe) inputs should produce valid Kyverno policy conditions."""
    obj = KubeDownscalerJobsPolicy.create_job_policy("default")
    result = KubeDownscalerJobsPolicy.append_excluded_jobs_condition(
        obj, excluded_jobs=["my-job", "another-job"], has_matching_labels_arg=False
    )

    condition = result["spec"]["rules"][0]["validate"]["deny"]["conditions"]["all"][-1]
    key = condition["key"]
    assert "regex_match" in key
    assert "request.object.metadata.name" in key


def test_excluded_jobs_regex_escapes_special_chars():
    """Special regex chars in job names should be escaped with re.escape()."""
    matching_labels = frozenset([re.compile("")])
    result = ConstraintTemplate.create_constraint_template_crd(
        excluded_jobs=["job.with.dots", "job(parens)"], matching_labels=matching_labels
    )

    rego = result["spec"]["targets"][0]["rego"]
    # re.escape() produces backslashes, and _sanitize_for_rego_string doubles them
    # for Rego string literal embedding. In the Python string, this means:
    # "job\\.with\\.dots" (re.escape) -> "job\\\\.with\\\\.dots" (Rego string escaped)
    # When Rego parses the string literal, \\\\ becomes \\, giving the regex "job\.with\.dots"
    assert "job\\\\.with\\\\.dots" in rego
    assert "job\\\\(parens\\\\)" in rego
