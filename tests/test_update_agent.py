"""Behavioural checks for the host-side web update agent.

The agent is run with temporary checkout/state/log directories and stub
git/update.sh/start.sh commands. Nothing on the host is touched.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "deploy" / "update-agent.sh"
LOCAL = "a" * 40
REMOTE = "b" * 40


def write_exec(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o755)


GIT_STUB = f"""#!/bin/bash
if [ "${{1:-}}" = "-C" ]; then shift 2; fi
case "${{1:-}}" in
  fetch) exit "${{STUB_FETCH_RC:-0}}" ;;
  rev-parse)
    case "${{2:-}}" in
      --abbrev-ref) echo "${{STUB_BRANCH:-main}}" ;;
      HEAD)
        if [ -n "${{STUB_PULLED:-}}" ] && [ -f "$STUB_PULLED" ]; then
          echo "${{STUB_REMOTE_COMMIT:-{REMOTE}}}"
        else
          echo "${{STUB_LOCAL_COMMIT:-{LOCAL}}}"
        fi ;;
      origin/main) echo "${{STUB_REMOTE_COMMIT:-{REMOTE}}}" ;;
      *) echo "${{STUB_LOCAL_COMMIT:-{LOCAL}}}" ;;
    esac ;;
  show) echo "${{STUB_REMOTE_VERSION:-3.25.0}}" ;;
  merge-base) exit "${{STUB_MERGE_RC:-0}}" ;;
esac
exit 0
"""


class UpdateAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.checkout = self.dir / "checkout"
        self.state = self.dir / "state"
        self.logs = self.dir / "logs"
        self.bin = self.dir / "bin"
        for path in (self.checkout, self.state, self.bin):
            path.mkdir()
        self.status_dir = self.state / "update-status.d"
        self.request_dir = self.state / "update-request.d"
        self.status_dir.mkdir()
        self.request_dir.mkdir()
        self.status = self.status_dir / "status.ini"
        self.request = self.request_dir / "request.ini"
        self.stub_log = self.dir / "stub.log"
        self.pulled = self.dir / "pulled"
        self.stub_log.write_text("", encoding="utf-8")
        write_exec(self.bin / "git", GIT_STUB)
        write_exec(
            self.checkout / "update.sh",
            f"""#!/bin/bash
printf 'update %s\\n' "$*" >> {self.stub_log}
touch "${{STUB_PULLED:-/dev/null}}" 2>/dev/null || true
echo "backup and pull"
exit "${{STUB_UPDATE_RC:-0}}"
""",
        )
        write_exec(
            self.checkout / "start.sh",
            f"""#!/bin/bash
printf 'start %s\\n' "$*" >> {self.stub_log}
echo "build and start"
exit "${{STUB_START_RC:-0}}"
""",
        )
        (self.checkout / "VERSION").write_text("3.24.0\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_agent(self, **env: str) -> subprocess.CompletedProcess:
        environment = os.environ.copy()
        environment.update({
            "PATH": f"{self.bin}:{environment.get('PATH', '/usr/bin:/bin')}",
            "HV_CHECKOUT": str(self.checkout),
            "HV_STATE_DIR": str(self.state),
            "HV_UPDATE_LOG_DIR": str(self.logs),
            "HV_UPDATE_AGENT_LOCK": str(self.dir / "agent.lock"),
            "HV_UPDATE_CHECK_INTERVAL": "900",
            "HV_UPDATE_AGENT_ALLOW_NONROOT_STATE": "1",
            "STUB_PULLED": str(self.pulled),
        })
        for key, value in env.items():
            environment[key] = value
        return subprocess.run(
            ["/bin/bash", str(AGENT)], capture_output=True, text=True,
            timeout=60, env=environment,
        )

    def write_request(self, action: str, created_at: int | None = None,
                      user: str = "admin") -> None:
        if created_at is None:
            created_at = int(subprocess.run(
                ["date", "+%s"], capture_output=True, text=True, check=True,
            ).stdout.strip())
        self.request.write_text(
            f"action={action}\nrequested_by={user}\ncreated_at={created_at}\n",
            encoding="utf-8",
        )
        os.chmod(self.request, 0o600)

    def read_status(self) -> dict[str, str]:
        values = {}
        for line in self.status.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values[key] = value
        return values

    def calls(self) -> list[str]:
        return self.stub_log.read_text(encoding="utf-8").splitlines()

    # ------------------------------------------------------------ checks

    def test_check_request_reports_an_available_update(self) -> None:
        self.write_request("check")
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        status = self.read_status()
        self.assertEqual(status["agent"], "1")
        self.assertEqual(status["state"], "available")
        self.assertEqual(status["update_available"], "1")
        self.assertEqual(status["current_commit"], LOCAL)
        self.assertEqual(status["remote_commit"], REMOTE)
        self.assertEqual(status["remote_version"], "3.25.0")
        self.assertEqual(status["requested_by"], "admin")
        self.assertGreater(int(status["checked_at"]), 0)
        self.assertFalse(self.request.exists())

    def test_failed_fetch_is_reported(self) -> None:
        self.write_request("check")
        result = self.run_agent(STUB_FETCH_RC="1")
        self.assertEqual(result.returncode, 1)
        status = self.read_status()
        self.assertEqual(status["state"], "check_failed")
        self.assertEqual(status["update_available"], "0")
        self.assertEqual(status["check_error"], "git fetch failed")

    def test_the_entrypoint_keeps_the_status_dir_root_owned(self) -> None:
        entrypoint = (ROOT / "docker" / "entrypoint.sh").read_text(
            encoding="utf-8")
        self.assertIn('"$path" = "$STATE_DIR/update-status.d"', entrypoint)
        self.assertIn(
            'chown -R root:root "$STATE_DIR/update-status.d"', entrypoint)
        self.assertIn('chown root:root "$STATUS_DIR"',
                      AGENT.read_text(encoding="utf-8"))

    def test_a_symlinked_status_directory_is_refused(self) -> None:
        shutil.rmtree(self.status_dir)
        target = self.dir / "elsewhere"
        target.mkdir()
        self.status_dir.symlink_to(target, target_is_directory=True)
        result = self.run_agent()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("status directory", result.stderr)

    def test_periodic_check_runs_without_a_request(self) -> None:
        self.status.write_text(
            "agent=1\nstate=idle\nchecked_at=0\nupdate_available=0\n",
            encoding="utf-8",
        )
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_status()["state"], "available")

    # ------------------------------------------------------------ updates

    def test_update_request_runs_pull_and_start(self) -> None:
        self.write_request("update")
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            "update --yes",
            "start --build --rollback-on-fail --yes",
        ])
        status = self.read_status()
        self.assertEqual(status["state"], "done")
        self.assertEqual(status["stage"], "done")
        self.assertEqual(status["result"], "updated")
        self.assertEqual(status["update_by"], "admin")
        self.assertEqual(status["update_available"], "0")
        self.assertTrue(status["log_tail_b64"])
        log_tail = base64.b64decode(status["log_tail_b64"]).decode("utf-8")
        self.assertIn("backup and pull", log_tail)
        self.assertIn("build and start", log_tail)
        log_files = list(self.logs.glob("update-*.log"))
        self.assertEqual(len(log_files), 1)
        self.assertEqual(stat.S_IMODE(log_files[0].stat().st_mode), 0o600)

    def test_pull_failure_stops_before_the_rebuild(self) -> None:
        self.write_request("update")
        result = self.run_agent(STUB_UPDATE_RC="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), ["update --yes"])
        status = self.read_status()
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["stage"], "backup")
        self.assertEqual(status["result"], "pull_failed")

    def test_rollback_exit_is_reported(self) -> None:
        self.write_request("update")
        result = self.run_agent(STUB_START_RC="2")
        self.assertEqual(result.returncode, 0, result.stderr)
        status = self.read_status()
        self.assertEqual(status["state"], "rolled_back")
        self.assertEqual(status["stage"], "build")
        self.assertEqual(status["result"], "rolled_back")

    # ------------------------------------------------------------ requests

    def test_stale_request_is_ignored(self) -> None:
        self.write_request("update", created_at=1)
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        status = self.read_status()
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["result"], "stale_request")
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.request.exists())

    def test_unknown_action_is_reported(self) -> None:
        self.write_request("rm-rf")
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        status = self.read_status()
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["result"], "bad_request")
        self.assertEqual(self.calls(), [])

    def test_an_abandoned_updating_status_becomes_an_error(self) -> None:
        self.status.write_text(
            "agent=1\nstate=updating\nstage=build\n"
            f"checked_at={int(__import__('time').time())}\n",
            encoding="utf-8",
        )
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        status = self.read_status()
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["stage"], "build")
        self.assertEqual(status["result"], "interrupted")


if __name__ == "__main__":
    unittest.main()
