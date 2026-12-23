"""Checks for the admin update status parser, the derived flags and the UI.

The host agent writes a key=value status file; the portal must only expose
sanitised fields to the admin UI. The UI wiring is checked against index.html.
"""

from __future__ import annotations

import base64
import unittest
from pathlib import Path

import server

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "index.html"


class UpdateStatusParserTests(unittest.TestCase):
    def test_parses_and_sanitises_the_status(self) -> None:
        log = "build failed\nsecond line"
        text = (
            "# comment\n"
            "agent=1\n"
            "state=available\n"
            "stage=check\n"
            "update_available=1\n"
            "current_version=3.24.0\n"
            "remote_version=3.25.0\n"
            "current_commit=" + "a" * 40 + "\n"
            "remote_commit=" + "b" * 40 + "\n"
            "branch=main\n"
            "checkout=/root/dropjak\n"
            "checked_at=1700000000\n"
            "started_at=1700000100\n"
            "finished_at=1700000200\n"
            "requested_by=admin\n"
            "result=updated\n"
            "message=done\n"
            "check_error=\n"
            "log_tail_b64=" + base64.b64encode(log.encode()).decode() + "\n"
            "unknown=ignored\n"
        )
        data = server._parse_update_status(text)
        self.assertEqual(data["agent"], 1)
        self.assertEqual(data["state"], "available")
        self.assertEqual(data["stage"], "check")
        self.assertTrue(data["update_available"])
        self.assertEqual(data["current_version"], "3.24.0")
        self.assertEqual(data["remote_version"], "3.25.0")
        self.assertEqual(data["current_commit"], "a" * 40)
        self.assertEqual(data["remote_commit"], "b" * 40)
        self.assertEqual(data["branch"], "main")
        self.assertEqual(data["checked_at"], 1700000000)
        self.assertEqual(data["requested_by"], "admin")
        self.assertEqual(data["log_tail"], log)

    def test_bad_values_are_dropped_not_executed(self) -> None:
        data = server._parse_update_status(
            "agent=1\n"
            "state=<script>\n"
            "stage=evil\n"
            "current_commit=not-a-commit\n"
            "current_version=../../etc/passwd\n"
            "requested_by=a b\n"
            "log_tail_b64=!!!not-base64!!!\n"
        )
        self.assertEqual(data["state"], "unknown")
        self.assertEqual(data["stage"], "")
        self.assertEqual(data["current_commit"], "")
        self.assertEqual(data["current_version"], "")
        self.assertEqual(data["requested_by"], "")
        self.assertEqual(data["log_tail"], "")

    def test_the_log_tail_is_bounded(self) -> None:
        log = "x" * (server.UPDATE_LOG_MAX_BYTES + 100)
        text = "agent=1\nlog_tail_b64=" + base64.b64encode(
            log.encode()).decode() + "\n"
        data = server._parse_update_status(text)
        self.assertEqual(len(data["log_tail"]),
                         server.UPDATE_LOG_MAX_BYTES)

    def test_missing_agent_is_unavailable(self) -> None:
        data = server._update_status_view(
            server._parse_update_status(""),
            "3.24.0", "", False, 1000,
        )
        self.assertFalse(data["configured"])
        self.assertEqual(data["state"], "unavailable")
        self.assertFalse(data["can_update"])


class UpdateStatusViewTests(unittest.TestCase):
    def status(self, **values) -> dict:
        base = server._parse_update_status(
            "agent=1\nstate=up_to_date\nbranch=main\n"
            f"current_commit={'a' * 40}\n"
            f"remote_commit={'a' * 40}\n"
            "checked_at=1000\n"
        )
        base.update(values)
        return base

    def test_pending_deploy_allows_a_rebuild(self) -> None:
        data = server._update_status_view(
            self.status(current_commit="b" * 40),
            "3.24.0", "a" * 40, True, 1000,
        )
        self.assertTrue(data["deploy_pending"])
        self.assertFalse(data["update_available"])
        self.assertTrue(data["can_update"])

    def test_an_update_in_progress_blocks_a_new_request(self) -> None:
        data = server._update_status_view(
            self.status(state="updating", stage="build", update_available=True),
            "3.24.0", "a" * 40, True, 1000,
        )
        self.assertTrue(data["update_running"])
        self.assertFalse(data["can_update"])

    def test_a_stale_agent_blocks_a_new_request(self) -> None:
        data = server._update_status_view(
            self.status(update_available=True, checked_at=1),
            "3.24.0", "a" * 40, True, 4000,
        )
        self.assertTrue(data["agent_stale"])
        self.assertFalse(data["can_update"])

    def test_an_available_commit_allows_the_update(self) -> None:
        data = server._update_status_view(
            self.status(state="available", update_available=True,
                        remote_commit="b" * 40),
            "3.24.0", "a" * 40, True, 1000,
        )
        self.assertTrue(data["update_available"])
        self.assertTrue(data["can_update"])

    def test_up_to_date_has_nothing_to_install(self) -> None:
        data = server._update_status_view(
            self.status(), "3.24.0", "a" * 40, True, 1000,
        )
        self.assertFalse(data["deploy_pending"])
        self.assertFalse(data["can_update"])


class UpdateUiWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = INDEX.read_text(encoding="utf-8")

    def test_the_admin_nav_has_a_separate_update_tab(self) -> None:
        for needle in (
            'data-admin="update"',
            'data-icon="refresh"',
            'id="admin-update-badge"',
            "function renderUpdate()",
            "adminTabName === 'update'",
            "'/api/admin/update'",
            "function requestUpdateAction",
            "UPDATE_STEPS",
        ):
            self.assertIn(needle, self.source)

    def test_log_summary_is_wired_and_translated(self) -> None:
        for needle in (
            "function logSummary(rows)",
            "adminPanel.append(logSummary(logRows));",
            ".log-summary{",
        ):
            self.assertIn(needle, self.source)
        en_start = self.source.index("const I18N = {")
        de_start = self.source.index("\n  de: {", en_start)
        patterns_start = self.source.index("const I18N_PATTERNS", de_start)
        en = self.source[en_start:de_start]
        de = self.source[de_start:patterns_start]
        for text in (
            "Napló összegzése",
            "Betöltött bejegyzés",
            "Egyedi felhasználó",
            "Egyedi IP-cím",
        ):
            self.assertIn(f"'{text}':", en)
            self.assertIn(f"'{text}':", de)

    def test_the_update_panel_has_steps_warning_and_log(self) -> None:
        for needle in (
            ".update-steps{",
            ".update-step.current{",
            ".update-log{",
            "update-spinner",
            "Rendszerfrissítés telepítése",
            "Frissítési napló",
            "A frissítés újraindítja a portált",
        ):
            self.assertIn(needle, self.source)

    def test_the_update_does_not_require_a_typed_name(self) -> None:
        for text in (
            "A frissítéshez írd be",
            "A megerősítéshez a Tűzfal neve",
            "update_confirmation",
        ):
            self.assertNotIn(text, self.source)
        # The step-up password/2FA prompt remains.
        self.assertIn("await askStepUp(tr('Rendszerfrissítés telepítése'))",
                      self.source)

    def test_the_new_ui_strings_are_translated(self) -> None:
        en_start = self.source.index("const I18N = {")
        de_start = self.source.index("\n  de: {", en_start)
        patterns_start = self.source.index("const I18N_PATTERNS", de_start)
        en = self.source[en_start:de_start]
        de = self.source[de_start:patterns_start]
        for text in (
            "Rendszerfrissítés",
            "Rendszerfrissítés telepítése",
            "Frissítési napló",
            "A webes frissítés nincs bekapcsolva",
            "A frissítés újraindítja a portált, ezért a munkamenet "
            "megszakad, az SSH pedig bezárulhat. Az update automatikus "
            "biztonsági mentést készít. Tartsd kéznél a szolgáltatói "
            "konzolt, ha az új verzió nem indulna el.",
            "Az ellenőrzés kész: naprakész.",
            "Az ellenőrzés kész: rendszerfrissítés érhető el.",
            "Az ellenőrzés befejeződött.",
            "Az ellenőrzés nem fejeződött be időben.",
        ):
            self.assertIn(f"'{text}':", en, f"missing English: {text}")
            self.assertIn(f"'{text}':", de, f"missing German: {text}")

    def test_a_manual_check_finishes_and_clears_the_pending_state(self) -> None:
        # The check request must resolve when the status moves on, otherwise
        # "the check has started" stays on screen and the buttons stay disabled.
        for needle in (
            "let adminUpdatePendingAction = null;",
            "let adminUpdateCheckBaseline = null;",
            "function resolveUpdatePending(data)",
            "resolveUpdatePending(data);",
            "adminUpdatePendingAction = 'check';",
            "adminUpdateCheckBaseline = {",
            "adminUpdateRequestedUntil = 0;",
            "Az ellenőrzés kész: naprakész.",
            "Az ellenőrzés nem fejeződött be időben.",
        ):
            self.assertIn(needle, self.source)
        # The resolution runs right after the fresh state is stored.
        stored = self.source.index("adminUpdateState = data;\n    adminUpdateError = '';")
        resolved = self.source.index("resolveUpdatePending(data);", stored)
        self.assertLess(resolved - stored, 80)


if __name__ == "__main__":
    unittest.main()
