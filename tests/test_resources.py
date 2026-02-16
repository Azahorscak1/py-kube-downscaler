import re
from unittest.mock import MagicMock

from pykube import Deployment
from pykube import StatefulSet
from pykube.objects import APIObject
from pykube.objects import NamespacedAPIObject

from kube_downscaler.resources.autoscalingrunnerset import AutoscalingRunnerSet
from kube_downscaler.resources.constraint import KubeDownscalerJobsConstraint
from kube_downscaler.resources.constrainttemplate import ConstraintTemplate
from kube_downscaler.resources.keda import ScaledObject
from kube_downscaler.resources.policy import KubeDownscalerJobsPolicy
from kube_downscaler.resources.stack import Stack


def test_deployment():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    scalable_mock = {"spec": {"replicas": 3}}
    api_mock.obj = MagicMock(name="APIObjMock")
    d = Deployment(api_mock, scalable_mock)
    r = d.replicas
    assert r == 3

    d.replicas = 10
    assert scalable_mock["spec"]["replicas"] == 10


def test_statefulset():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    scalable_mock = {"spec": {"replicas": 3}}
    api_mock.obj = MagicMock(name="APIObjMock")
    d = StatefulSet(api_mock, scalable_mock)
    r = d.replicas
    assert r == 3
    d.replicas = 10
    assert scalable_mock["spec"]["replicas"] == 10


def test_stack():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    scalable_mock = {"spec": {"replicas": 3}}
    api_mock.obj = MagicMock(name="APIObjMock")
    d = Stack(api_mock, scalable_mock)
    r = d.replicas
    assert r == 3
    d.replicas = 10
    assert scalable_mock["spec"]["replicas"] == 10


def test_scaledobject():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    scalable_mock = {"metadata": {}}
    api_mock.obj = MagicMock(name="APIObjMock")
    d = ScaledObject(api_mock, scalable_mock)
    assert d.replicas == -1
    d.annotations[ScaledObject.keda_pause_annotation] = "0"
    assert d.replicas == 0


def test_kubedownscalerjobsconstraint():
    api_mock = MagicMock(spec=APIObject, name="APIMock")
    api_mock.obj = MagicMock(name="APIObjMock")
    d = KubeDownscalerJobsConstraint.create_job_constraint("constraint")
    assert d["metadata"]["name"] == "constraint"
    assert d["spec"]["match"]["namespaces"][0] == "constraint"


def test_gatekeeper_crd():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    api_mock.obj = MagicMock(name="APIObjMock")
    d = ConstraintTemplate.create_constraint_template_crd(
        ["kube-downscaler, downscaler"], matching_labels=frozenset([re.compile("")])
    )
    assert d["metadata"]["name"] == "kubedownscalerjobsconstraint"
    assert '"^(kube-downscaler, downscaler)$"' in d["spec"]["targets"][0]["rego"]


def test_kubedownscalerjobspolicy():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    api_mock.obj = MagicMock(name="APIObjMock")
    d = KubeDownscalerJobsPolicy.create_job_policy("policy")
    assert d["metadata"]["name"] == "kube-downscaler-jobs-policy"
    assert d["metadata"]["namespace"] == "policy"


def test_autoscalingrunnersets():
    api_mock = MagicMock(spec=NamespacedAPIObject, name="APIMock")
    scalable_mock = {"spec": {"minRunners": 3}}
    api_mock.obj = MagicMock(name="APIObjMock")
    d = AutoscalingRunnerSet(api_mock, scalable_mock)
    r = d.replicas
    assert r == 3
    d.replicas = 10
    assert scalable_mock["spec"]["minRunners"] == 10


def test_gatekeeper_crd_escapes_double_quotes_in_excluded_jobs():
    """Excluded job names containing double quotes must be escaped in Rego strings."""
    d = ConstraintTemplate.create_constraint_template_crd(
        ['job-with"quote'], matching_labels=frozenset([re.compile("")])
    )
    rego = d["spec"]["targets"][0]["rego"]
    # The double quote inside the job name must be escaped so it doesn't
    # break out of the Rego string literal
    assert 'job-with\\"quote' in rego
    assert 'job-with"quote' not in rego


def test_gatekeeper_crd_escapes_backslash_in_excluded_jobs():
    """Excluded job names containing backslashes must be escaped in Rego strings."""
    d = ConstraintTemplate.create_constraint_template_crd(
        ["job-with\\slash"], matching_labels=frozenset([re.compile("")])
    )
    rego = d["spec"]["targets"][0]["rego"]
    assert "job-with\\\\slash" in rego


def test_gatekeeper_crd_escapes_matching_labels():
    """Matching label patterns with double quotes must be escaped in Rego strings."""
    d = ConstraintTemplate.create_constraint_template_crd(
        ["safe-job"],
        matching_labels=frozenset([re.compile('label"inject')]),
    )
    rego = d["spec"]["targets"][0]["rego"]
    assert 'label\\"inject' in rego
    assert 'label"inject' not in rego


def test_kyverno_policy_escapes_single_quotes_in_matching_labels():
    """Matching label patterns with single quotes must be escaped in Kyverno expressions."""
    obj = KubeDownscalerJobsPolicy.create_job_policy_with_matching_labels(
        "test-ns",
        matching_labels=frozenset([re.compile("label'inject")]),
    )
    conditions = obj["spec"]["rules"][0]["validate"]["foreach"][0]["deny"]["conditions"]["all"]
    # Find the matching_labels condition (the last one added)
    last_condition = conditions[-1]
    assert "label\\'inject" in last_condition["key"]
    assert "label'inject" not in last_condition["key"]


def test_kyverno_policy_escapes_single_quotes_in_excluded_jobs():
    """Excluded job names with single quotes must be escaped in Kyverno expressions."""
    obj = KubeDownscalerJobsPolicy.create_job_policy("test-ns")
    obj = KubeDownscalerJobsPolicy.append_excluded_jobs_condition(
        obj, ["job'inject"], has_matching_labels_arg=False
    )
    conditions = obj["spec"]["rules"][0]["validate"]["deny"]["conditions"]["all"]
    last_condition = conditions[-1]
    assert "job\\'inject" in last_condition["key"]
    assert "job'inject" not in last_condition["key"]


def test_kyverno_policy_escapes_backslash_in_excluded_jobs():
    """Excluded job names with backslashes must be escaped in Kyverno expressions."""
    obj = KubeDownscalerJobsPolicy.create_job_policy("test-ns")
    obj = KubeDownscalerJobsPolicy.append_excluded_jobs_condition(
        obj, ["job\\path"], has_matching_labels_arg=False
    )
    conditions = obj["spec"]["rules"][0]["validate"]["deny"]["conditions"]["all"]
    last_condition = conditions[-1]
    assert "job\\\\path" in last_condition["key"]
