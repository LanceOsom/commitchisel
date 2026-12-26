"""Mock the exact inline workflow entry point; never invoke gh or publish comments."""
import copy
import textwrap
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).parents[1] / ".github/workflows/commitchisel-sticky-status.yml"
workflow_text = WORKFLOW.read_text(encoding="utf-8-sig")
script = textwrap.dedent(workflow_text.split("          python3 - <<'PY'\n", 1)[1].rsplit("\n          PY", 1)[0])
namespace = {"__name__": "offline_sticky_test"}
exec(compile(script, str(WORKFLOW), "exec"), namespace)
upsert = namespace["upsert"]
REPO, REPO_ID, OWNER, MARKER, BOT, BOT_ID = (namespace[k] for k in ("REPO", "REPO_ID", "OWNER", "MARKER", "BOT", "BOT_ID"))
P = f"repos/{REPO}"
SHA = "a" * 40
RUN_ID = 123
class Mock:
    def __init__(self, result="failure"):
        self.run = {"id": RUN_ID, "run_attempt": 1, "run_number": 10, "workflow_id": namespace["WORKFLOW"],
                    "path": namespace["PATH"], "name": "CommitChisel CI", "event": "pull_request",
                    "status": "completed", "conclusion": result, "head_sha": SHA,
                    "head_repository": {"full_name": REPO}, "actor": {"login": OWNER},
                    "triggering_actor": {"login": OWNER}, "pull_requests": [{
                        "number": 3, "head": {"sha": SHA, "repo": {"id": REPO_ID}},
                        "base": {"ref": "main", "repo": {"id": REPO_ID}},
                    }]}
        self.request = {"CI_RUN_ID":str(RUN_ID), "CI_ATTEMPT":"1", "CI_PR":"3", "CI_HEAD":SHA}
        self.pr = {"number": 3, "state": "open", "user": {"login": OWNER},
                   "head": {"repo": {"full_name": REPO}, "sha": SHA},
                   "base": {"repo": {"full_name": REPO}, "ref": "main"}}
        self.latest = {"total_count": 1, "workflow_runs": [copy.deepcopy(self.run)]}
        self.comments, self.calls, self.writes = [], [], []
        self.pr_reads, self.stale_second_read = 0, False
    def __call__(self, method, path, payload=None):
        self.calls.append((method, path))
        if method == "POST":
            self.writes.append((method, path, payload))
            self.comments.append({"id": 12, "user": {"login": BOT, "id": BOT_ID}, "body": payload["body"]})
            return {}
        if method == "PATCH":
            self.writes.append((method, path, payload))
            next(c for c in self.comments if str(c["id"]) == path.split("/")[-1])["body"] = payload["body"]
            return {}
        if path == f"{P}/actions/runs/{RUN_ID}":
            return self.run
        if path == f"{P}/pulls/3":
            self.pr_reads += 1
            if self.stale_second_read and self.pr_reads > 1:
                self.pr["head"]["sha"] = "b" * 40
            return self.pr
        if path.startswith(f"{P}/actions/workflows/"):
            return self.latest
        if path == f"{P}/issues/3/comments?per_page=100":
            return self.comments
        raise AssertionError("Unexpected endpoint")
def test_workflow_privilege_separation():
    assert "\npermissions: {}\n" in workflow_text
    assert "on:\n  workflow_dispatch:" in workflow_text and "workflow_run:" not in workflow_text
    assert "\n    permissions:\n      actions: read #" in workflow_text and "\n      pull-requests: write #" in workflow_text
    assert workflow_text.count("      - name:") == 1 and "uses:" not in workflow_text
    assert "\nconcurrency:" not in workflow_text and "queue: max" not in workflow_text
    assert "github.ref == 'refs/heads/main'" in workflow_text and "github.actor == github.repository_owner" in workflow_text
    assert "github.event.repository.private == false" in workflow_text
    assert "${{" not in script
    for prohibited in ("git checkout", "download-artifact", "pull_request_target", "pip install", "shell=True"):
        assert prohibited not in script
def test_one_failure_and_repeat_noop_then_success_upsert():
    mock = Mock()
    assert upsert(mock.request, mock) == "CREATED"
    assert len(mock.writes) == 1 and mock.writes[0][0] == "POST"
    posted = mock.writes[0][2]["body"]
    assert posted.startswith(MARKER + "\n") and SHA in posted and "failure" in posted
    assert upsert(mock.request, mock) == "SKIP_UNCHANGED" and len(mock.writes) == 1
    mock.run["conclusion"] = mock.latest["workflow_runs"][0]["conclusion"] = "success"
    assert upsert(mock.request, mock) == "UPDATED"
    assert mock.writes[-1][1] == f"{P}/issues/comments/12"
    assert "success" in mock.comments[0]["body"]
    assert upsert(mock.request, mock) == "SKIP_UNCHANGED"
def test_success_without_failure_does_not_comment():
    mock = Mock("success")
    assert upsert(mock.request, mock) == "SKIP_NO_ACTION" and not mock.writes
@pytest.mark.parametrize("field,value", [
    ("CI_RUN_ID", True), ("CI_RUN_ID", "1; cat secret"), ("CI_ATTEMPT", "0"),
    ("CI_PR", "03"), ("CI_PR", "other"), ("CI_HEAD", "'; cat secret"),
])
def test_bad_dispatch_inputs_no_api_or_writes(field, value):
    mock = Mock()
    mock.request[field] = value
    assert upsert(mock.request, mock).startswith("SKIP") and not mock.calls
@pytest.mark.parametrize("mod", [
    lambda m: m.run.update(event="push"), lambda m: m.run.update(status="in_progress"),
    lambda m: m.run.update(workflow_id=3), lambda m: m.run.update(path="evil.yml"),
    lambda m: m.run.update(conclusion="cancelled"), lambda m: m.run.update(name="Other"),
    lambda m: m.run.update(head_repository=None), lambda m: m.run.update(head_repository={"full_name":"other/repo"}),
    lambda m: m.run.update(actor={"login":"other"}), lambda m: m.run.update(triggering_actor={"login":"other"}),
    lambda m: m.run.update(run_number=0), lambda m: m.run.update(head_sha="b"*40),
    lambda m: m.run["pull_requests"][0].update(number=4),
    lambda m: m.run.update(run_attempt=2),
    lambda m: m.run.update(pull_requests=[]),
    lambda m: m.run["pull_requests"].append(copy.deepcopy(m.run["pull_requests"][0])),
    lambda m: m.run["pull_requests"][0]["head"]["repo"].update(id=42),
    lambda m: m.run["pull_requests"][0]["head"].update(repo=None),
    lambda m: m.pr.update(state="closed"),
    lambda m: m.pr["user"].update(login="other"),
    lambda m: m.pr["head"].update(sha="b" * 40),
    lambda m: m.pr["head"].update(repo=None),
    lambda m: m.pr["base"].update(ref="other"),
    lambda m: m.latest["workflow_runs"][0].update(run_attempt=2),
    lambda m: m.latest.update(total_count=101),
    lambda m: m.latest.update(total_count=2, workflow_runs=[m.run, copy.deepcopy(m.run)]),
    lambda m: setattr(m, "stale_second_read", True),
])
def test_bad_metadata_or_stale_head_never_writes(mod):
    mock = Mock()
    mod(mock)
    assert upsert(mock.request, mock).startswith("SKIP") and not mock.writes
def test_spoofed_marker_never_edited_and_duplicate_bot_markers_fail_closed():
    mock = Mock()
    spoof = {"id": 9, "user": {"login": "attacker", "id": BOT_ID}, "body": MARKER + "\nsecret"}
    mock.comments.append(spoof)
    assert upsert(mock.request, mock) == "CREATED" and mock.comments[0] == spoof
    duplicate = copy.deepcopy(mock.comments[1])
    duplicate["id"] = 99
    mock.comments.append(duplicate)
    assert upsert(mock.request, mock) == "SKIP_DUPLICATE" and len(mock.writes) == 1
def test_comment_page_saturation_fails_closed():
    mock = Mock()
    mock.comments = [{"id": id_, "user": {"login": "other"}, "body": ""} for id_ in range(100)]
    assert upsert(mock.request, mock) == "SKIP_COMMENT_LIMIT" and not mock.writes
def test_write_failure_does_not_blind_retry():
    mock = Mock()
    def failing(method, path, payload=None):
        if method == "POST":
            mock.writes.append((method, path, payload))
            raise TimeoutError()
        return mock(method, path, payload)
    with pytest.raises(TimeoutError):
        upsert(mock.request, failing)
    assert len(mock.writes) == 1
@pytest.mark.parametrize("newer,newest_status", [(True, "completed"), (False, "completed"), (False, "in_progress")])
def test_same_sha_newer_run_wins_regardless_listing_order(newer, newest_status):
    mock = Mock("success" if newer else "failure")
    mock.comments = [{"id": 9, "user": {"login": BOT, "id": BOT_ID}, "body": MARKER + "\nold failure"}]
    previous = dict(mock.run, id=122, run_number=9 if newer else 11,
                    conclusion="failure" if newer else "success", status=newest_status)
    mock.latest = {"total_count": 2, "workflow_runs": [previous, mock.run]}
    assert upsert(mock.request, mock) == ("UPDATED" if newer else "SKIP_STALE")
    assert [w[0] for w in mock.writes] == (["PATCH"] if newer else [])
def test_deleted_user_does_not_block_and_crlf_marker_updates_not_duplicates():
    mock = Mock()
    mock.comments = [{"id": 8, "user": None, "body": MARKER + "\nnot owned"},
                     {"id": 9, "user": {"login": BOT, "id": BOT_ID}, "body": MARKER + "\r\nold status"}]
    assert upsert(mock.request, mock) == "UPDATED"
    assert [w[0] for w in mock.writes] == ["PATCH"] and mock.writes[0][1].endswith("/9")
    mock.comments[1]["body"] = mock.comments[1]["body"].replace("\n", "\r\n")
    assert upsert(mock.request, mock) == "SKIP_UNCHANGED"
