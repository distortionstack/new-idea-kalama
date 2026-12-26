import threading
import time
import unittest
from uuid import uuid4
import copy
import json
from pathlib import Path

from standalone_evidence_collector.providers import ProviderSpec, RetryPolicy, StaticProviderRegistry
from standalone_evidence_collector.scheduler import Scheduler, SchedulerBudgetError


def uid():
    return str(uuid4())


class EmptyProvider:
    def __init__(self, *, delay=0.0, statuses=None, consume=None):
        self.delay = delay
        self.statuses = list(statuses or ["COLLECTED"])
        self.consume = consume
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.lock = threading.Lock()

    def collect(self, context, package):
        with self.lock:
            self.calls += 1
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            call = self.calls
        try:
            if self.consume:
                context.consume(*self.consume)
            if self.delay:
                time.sleep(self.delay)
            status = self.statuses[min(call - 1, len(self.statuses) - 1)]
            return {
                "provider_result_id": uid(),
                "task_id": package.task_id,
                "attempt_id": package.attempt_id,
                "provider_name": package.provider_id,
                "provider_version": "1.0.0",
                "status": status,
                "output": {"output_type": "observation_batch", "observations": []},
                "raw_snapshot_ids": [],
                "errors": [],
                "warnings": [],
                "elapsed_seconds": self.delay,
            }
        finally:
            with self.lock:
                self.active -= 1


class FactProvider(EmptyProvider):
    def __init__(self):
        super().__init__()
        fixture_path = Path(__file__).parents[2] / "fixtures" / "valid" / "complete_partial_bundle.json"
        self.registry = json.loads(fixture_path.read_text())["fact_registry"]

    def collect(self, context, package):
        with self.lock:
            self.calls += 1
        registry = copy.deepcopy(self.registry)
        registry["facts"][0]["origin_attempt_id"] = package.attempt_id
        return {
            "provider_result_id": uid(),
            "task_id": package.task_id,
            "attempt_id": package.attempt_id,
            "provider_name": package.provider_id,
            "provider_version": "1.0.0",
            "status": "PARTIAL",
            "output": {"output_type": "fact_registry", "registry": registry},
            "raw_snapshot_ids": [],
            "errors": [],
            "warnings": [],
            "elapsed_seconds": 0.0,
        }


def request(definitions, **limits):
    base_limits = {
        "max_tasks": len(definitions),
        "max_parallelism": 2,
        "max_provider_timeout_seconds": 2,
        "max_collection_duration_seconds": 20,
        "max_retries_per_task": 0,
    }
    base_limits.update(limits)
    return {
        "request_id": uid(),
        "read_only": True,
        "requested_predicates": ["component.name"],
        "target": {"identity_kind": "target", "identity_id": uid()},
        "limits": base_limits,
        "task_definitions": definitions,
    }


def definition(provider_id, *, task_id=None, prerequisites=None, timeout=2, retry_policy=None):
    return {
        "task_definition_id": task_id or uid(),
        "name": provider_id,
        "provider_id": provider_id,
        "provider_kind": "manual",
        "requested_predicates": ["component.name"],
        "prerequisites": list(prerequisites or []),
        "read_only": True,
        "timeout_seconds": timeout,
        "retry_policy": retry_policy or {"max_attempts": 1},
    }


def registry(provider_id, provider, *, capabilities=(), retries=1):
    return StaticProviderRegistry([
        ProviderSpec(
            provider_id=provider_id,
            provider_version="1.0.0",
            provider_kind="manual",
            provider=provider,
            supported_predicates=("component.name", "component.version", "one", "two"),
            capabilities=capabilities,
            retry_policy=RetryPolicy(max_attempts=retries),
        )
    ])


class SchedulerTests(unittest.TestCase):
    def test_pool_is_bounded_and_dispatch_order_is_stable(self):
        provider = EmptyProvider(delay=0.03)
        definitions = [definition("p", task_id=f"00000000-0000-4000-8000-0000000000{i:02d}") for i in range(11, 15)]
        scheduler = Scheduler(registry("p", provider))
        result = scheduler.run(request(definitions, max_parallelism=2))
        self.assertEqual(2, provider.max_active)
        self.assertEqual(["COLLECTED"] * 4, [task["state"] for task in result.tasks])
        self.assertEqual(sorted(item["task_definition_id"] for item in definitions), [
            item["task_definition_id"] for item in result.tasks
        ])

    def test_prerequisites_use_partial_facts_independently_and_reject_bad_attempts(self):
        scheduler = Scheduler(StaticProviderRegistry())
        accepted_one, accepted_two = uid(), uid()
        timed_out, superseded, invalid = uid(), uid(), uid()
        attempts = [
            {"attempt_id": accepted_one, "task_id": uid(), "state": "PARTIAL", "fact_publication": "ACCEPTED"},
            {"attempt_id": accepted_two, "task_id": uid(), "state": "COLLECTED", "fact_publication": "ACCEPTED"},
            {"attempt_id": timed_out, "task_id": uid(), "state": "TIMEOUT", "fact_publication": "REJECTED"},
            {"attempt_id": superseded, "task_id": uid(), "state": "SUPERSEDED", "fact_publication": "SUPERSEDED"},
            {"attempt_id": invalid, "task_id": uid(), "state": "FAILED", "fact_publication": "REJECTED"},
        ]
        bundle = {
            "attempts": attempts,
            "identities": {"subjects": [{"subject_id": "subject", "subject_kind": "COMPONENT"}], "resources": []},
            "facts": [
                {"subject": {"identity_kind": "component", "identity_id": "subject"}, "predicate": "one", "value": {"value_type": "string", "value": "a"}, "origin_attempt_id": accepted_one, "verification": {}},
                {"subject": {"identity_kind": "component", "identity_id": "subject"}, "predicate": "two", "value": {"value_type": "string", "value": "b"}, "origin_attempt_id": accepted_two, "verification": {}},
                {"subject": {"identity_kind": "component", "identity_id": "subject"}, "predicate": "one", "value": {"value_type": "string", "value": "bad"}, "origin_attempt_id": timed_out, "verification": {}},
            ],
            "request": {"task_definitions": [{"task_definition_id": uid()}]},
        }
        prerequisites = [
            {"kind": "predicate", "predicate": "one", "operator": "equals", "expected": {"value_type": "string", "value": "a"}},
            {"kind": "predicate", "predicate": "two", "operator": "equals", "expected": {"value_type": "string", "value": "b"}},
        ]
        evaluation = scheduler.evaluate_prerequisites(prerequisites, bundle)
        self.assertEqual(["SATISFIED", "SATISFIED"], [item.status for item in evaluation])
        rejected = scheduler.evaluate_prerequisites([
            {"kind": "predicate", "predicate": "one", "operator": "equals", "expected": {"value_type": "string", "value": "bad"}},
        ], bundle)
        self.assertEqual("UNSATISFIED", rejected[0].status)

    def test_rejected_provider_result_cannot_make_history_fact_publishable(self):
        attempt_id = uid()
        bundle = {
            "attempts": [{"attempt_id": attempt_id, "task_id": uid(), "state": "COLLECTED", "fact_publication": "ACCEPTED"}],
            "provider_results": [{"attempt_id": attempt_id, "status": "TIMEOUT"}],
            "identities": {"subjects": [{"subject_id": "subject", "subject_kind": "COMPONENT"}], "resources": []},
            "facts": [{
                "subject": {"identity_kind": "component", "identity_id": "subject"},
                "predicate": "one",
                "value": {"value_type": "string", "value": "a"},
                "origin_attempt_id": attempt_id,
                "verification": {},
            }],
            "request": {"task_definitions": [{"task_definition_id": uid()}]},
        }
        evaluation = Scheduler(StaticProviderRegistry()).evaluate_prerequisites([
            {"kind": "predicate", "predicate": "one", "operator": "exists"},
        ], bundle)
        self.assertEqual("UNSATISFIED", evaluation[0].status)

    def test_task_resource_and_capability_prerequisites_are_typed(self):
        task_definition_id = uid()
        task_id = uid()
        attempt_id = uid()
        scheduler = Scheduler(StaticProviderRegistry())
        bundle = {
            "capabilities": ["read.registry"],
            "identities": {"subjects": [], "resources": [{"resource_id": "resource", "resource_type": "file"}]},
            "request": {"task_definitions": [{"task_definition_id": task_definition_id}]},
            "tasks": [{"task_id": task_id, "task_definition_id": task_definition_id, "state": "COLLECTED", "attempt_ids": [attempt_id]}],
            "attempts": [{"attempt_id": attempt_id, "task_id": task_id, "state": "COLLECTED", "fact_publication": "ACCEPTED"}],
        }
        prerequisites = [
            {"kind": "task", "task_definition_id": task_definition_id},
            {"kind": "resource", "resource_type": "file", "resource_id": "resource"},
            {"kind": "capability", "capability": "read.registry"},
        ]
        self.assertEqual(["SATISFIED"] * 3, [item.status for item in scheduler.evaluate_prerequisites(prerequisites, bundle)])
        mismatched_resource = scheduler.evaluate_prerequisites([
            {"kind": "resource", "resource_type": "directory", "resource_id": "resource"},
        ], bundle)
        self.assertEqual("UNSATISFIED", mismatched_resource[0].status)

    def test_accepted_partial_fact_registry_is_published(self):
        provider = FactProvider()
        task = definition("p")
        scheduler = Scheduler(registry("p", provider))
        result = scheduler.run(request([task]))
        self.assertEqual("PARTIAL", result.attempts[0]["state"])
        self.assertEqual("ACCEPTED", result.attempts[0]["fact_publication"])
        self.assertEqual(1, len(result.bundle["fact_registry"]["facts"]))

    def test_timeout_is_rejected_and_recorded_without_publication(self):
        provider = EmptyProvider(delay=1.15)
        task = definition("p", timeout=1)
        scheduler = Scheduler(registry("p", provider))
        result = scheduler.run(request([task], max_provider_timeout_seconds=1))
        self.assertEqual("TIMEOUT", result.attempts[0]["state"])
        self.assertEqual("REJECTED", result.attempts[0]["fact_publication"])
        self.assertEqual("TIMEOUT", result.provider_results[0]["status"])
        self.assertEqual("TIMEOUT", result.errors[0]["code"])

    def test_run_deadline_rejects_late_collected_result_and_marks_exhaustion(self):
        provider = EmptyProvider()
        task = definition("p", timeout=2)
        monotonic = iter((0.0, 2.0)).__next__
        scheduler = Scheduler(registry("p", provider), monotonic=monotonic)
        result = scheduler.run(request([task], max_provider_timeout_seconds=2, max_collection_duration_seconds=1))
        self.assertEqual("TIMEOUT", result.attempts[0]["state"])
        self.assertEqual("REJECTED", result.attempts[0]["fact_publication"])
        self.assertIn("max_collection_duration_seconds", result.exhausted_limits)
        self.assertNotEqual("COLLECTED", result.provider_results[0]["status"])

    def test_resource_usage_is_global_across_parallel_contexts_and_attempts(self):
        provider = EmptyProvider(consume=("candidates", 1))
        definitions = [definition("p"), definition("p")]
        scheduler = Scheduler(registry("p", provider))
        result = scheduler.run(request([*definitions], max_candidates=1, max_parallelism=2))
        self.assertEqual(1, result.bundle["request"]["limits"]["used_candidates"])
        self.assertIn("candidates", result.exhausted_limits)
        self.assertEqual(1, sum(task["state"] == "COLLECTED" for task in result.tasks))
        self.assertEqual(1, sum(task["state"] == "FAILED" for task in result.tasks))

    def test_resource_usage_is_not_reset_for_retries(self):
        provider = EmptyProvider(statuses=["TIMEOUT", "COLLECTED"], consume=("candidates", 1))
        task = definition("p", retry_policy={"max_attempts": 2, "retryable_error_codes": ["TIMEOUT"]})
        result = Scheduler(registry("p", provider, retries=2)).run(
            request([task], max_candidates=1, max_retries_per_task=1)
        )
        self.assertEqual(2, provider.calls)
        self.assertEqual(1, result.bundle["request"]["limits"]["used_candidates"])
        self.assertEqual("TIMEOUT", result.attempts[0]["state"])
        self.assertEqual("FAILED", result.attempts[1]["state"])
        self.assertIn("candidates", result.exhausted_limits)

    def test_retries_stop_at_request_budget_and_keep_attempt_history(self):
        provider = EmptyProvider(statuses=["TIMEOUT", "COLLECTED", "COLLECTED"])
        task = definition("p", retry_policy={"max_attempts": 4, "retryable_error_codes": ["TIMEOUT"]})
        scheduler = Scheduler(registry("p", provider, retries=4))
        result = scheduler.run(request([task], max_retries_per_task=1))
        self.assertEqual(2, provider.calls)
        self.assertEqual(2, len(result.attempts))
        self.assertEqual("TIMEOUT", result.attempts[0]["state"])
        self.assertEqual("COLLECTED", result.attempts[1]["state"])
        self.assertEqual((), result.exhausted_limits)

        failing = EmptyProvider(statuses=["TIMEOUT", "TIMEOUT", "TIMEOUT"])
        failed = Scheduler(registry("p", failing, retries=4)).run(request([task], max_retries_per_task=1))
        self.assertEqual(("max_retries_per_task",), failed.exhausted_limits)

    def test_static_registry_rejects_unknown_provider_before_dispatch(self):
        task = definition("missing")
        result = Scheduler(StaticProviderRegistry()).run(request([task]))
        self.assertEqual("BLOCKED", result.tasks[0]["state"])
        self.assertEqual("INVALID_REQUEST", result.errors[0]["code"])

    def test_requested_provider_version_mismatch_is_rejected_before_dispatch(self):
        provider = EmptyProvider()
        task = definition("p")
        task["provider_version"] = "9.9.9"
        result = Scheduler(registry("p", provider)).run(request([task]))
        self.assertEqual(0, provider.calls)
        self.assertEqual("BLOCKED", result.tasks[0]["state"])
        self.assertEqual("INVALID_REQUEST", result.errors[0]["code"])

    def test_requested_provider_version_mismatch_is_not_reused_from_history(self):
        provider = EmptyProvider()
        task = definition("p")
        task["provider_version"] = "9.9.9"
        current_request = request([task])
        old_task = {
            "task_id": uid(),
            "request_id": current_request["request_id"],
            "task_definition_id": task["task_definition_id"],
            "target": current_request["target"],
            "state": "COLLECTED",
            "attempt_ids": [uid()],
        }
        old_attempt = {
            "attempt_id": old_task["attempt_ids"][0],
            "task_id": old_task["task_id"],
            "state": "COLLECTED",
            "fact_publication": "ACCEPTED",
        }
        result = Scheduler(registry("p", provider)).run(
            current_request,
            {"tasks": [old_task], "attempts": [old_attempt]},
        )
        self.assertEqual(0, provider.calls)
        self.assertEqual("BLOCKED", result.tasks[0]["state"])
        self.assertEqual("INVALID_REQUEST", result.errors[0]["code"])

    def test_replay_history_from_other_request_or_target_is_not_reused(self):
        provider = EmptyProvider()
        task_definition = definition("p")
        old_request = request([task_definition])
        old_task = {
            "task_id": uid(),
            "request_id": old_request["request_id"],
            "task_definition_id": task_definition["task_definition_id"],
            "target": old_request["target"],
            "state": "COLLECTED",
            "prerequisites": [],
            "attempt_ids": [uid()],
        }
        old_attempt = {
            "attempt_id": old_task["attempt_ids"][0],
            "task_id": old_task["task_id"],
            "ordinal": 1,
            "state": "COLLECTED",
            "fact_publication": "ACCEPTED",
        }
        new_request = request([task_definition])
        state = {"tasks": [old_task], "attempts": [old_attempt]}
        result = Scheduler(registry("p", provider)).run(new_request, state)
        self.assertEqual(0, provider.calls)
        self.assertEqual("BLOCKED", result.tasks[0]["state"])
        self.assertEqual("INVALID_REQUEST", result.errors[0]["code"])

    def test_max_tasks_is_checked_before_any_dispatch(self):
        provider = EmptyProvider()
        definitions = [definition("p"), definition("p")]
        with self.assertRaises(SchedulerBudgetError):
            Scheduler(registry("p", provider)).run(request(definitions, max_tasks=1))
        self.assertEqual(0, provider.calls)


if __name__ == "__main__":
    unittest.main()
