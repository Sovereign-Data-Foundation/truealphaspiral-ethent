import subprocess
from types import SimpleNamespace

import codex_tas_runner


class FakeWakeChain:
    session_id = "test-session"
    head = b"test-head"

    def __len__(self):
        return 1

    def verify(self):
        return True


def test_main_returns_generated_script_failure(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        codex_tas_runner, "_load_openai", lambda: SimpleNamespace(api_key=None)
    )
    monkeypatch.setattr(codex_tas_runner, "_require_api_key", lambda: "test-key")
    monkeypatch.setattr(codex_tas_runner, "get_codex_script", lambda _client: "exit 23")
    monkeypatch.setattr(
        codex_tas_runner,
        "run_bash",
        lambda _script: subprocess.CompletedProcess(
            args=["bash"], returncode=23, stdout="", stderr="failed"
        ),
    )
    monkeypatch.setattr(
        codex_tas_runner, "get_default_chain", lambda: FakeWakeChain()
    )

    assert codex_tas_runner.main() == 23
    assert '"returncode": 23' in capsys.readouterr().out
