import importlib.util
import pathlib
import subprocess
import sys


MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "day-one-payload-steward.py"
spec = importlib.util.spec_from_file_location("day_one_payload_steward", MODULE_PATH)
steward = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = steward
spec.loader.exec_module(steward)


def test_workflow_command_targets_release_docker():
    command = steward.build_workflow_command(".github/workflows/release-docker.yml", "main")
    assert command == "gh workflow run release-docker.yml --ref main"


def test_receipt_binds_intent_to_workflow_hash():
    workflow = steward.REPO_ROOT / steward.DEFAULT_WORKFLOW
    branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=steward.REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    receipt = steward.build_receipt("test-intent", workflow, "workflow", branch)
    expected_commit = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"],
        cwd=steward.REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert receipt.intent == "test-intent"
    assert receipt.target == ".github/workflows/release-docker.yml"
    assert receipt.command == f"gh workflow run release-docker.yml --ref {branch}"
    assert len(receipt.workflow_sha256) == 64
    assert receipt.dispatch_ref == branch
    assert receipt.resolved_commit_sha == expected_commit
    assert len(receipt.receipt_sha256) == 64


def test_workflow_command_quotes_ref():
    command = steward.build_workflow_command(
        ".github/workflows/release-docker.yml", "feature/name with spaces"
    )
    assert command == "gh workflow run release-docker.yml --ref 'feature/name with spaces'"
