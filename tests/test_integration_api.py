#!/usr/bin/env python3
"""Server-to-server integration API used by gshost.

The tests use the real HTTP handler with dry-run nftables and a fake tunnel
manager, so the settings, audit, rule and session revocation paths are
exercised without touching the host firewall or WireGuard.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import gateway  # noqa: E402
import fail2ban as fail2ban_mod  # noqa: E402
import server  # noqa: E402
import settings_store  # noqa: E402


def key(byte: bytes) -> str:
    return base64.b64encode(byte * 32).decode("ascii")


KEY_A = key(b"a")
KEY_B = key(b"b")
KEY_C = key(b"c")
KEY_D = key(b"d")
TOKEN = "t" * 32
INT_TOKEN = "integration-token-" + "x" * 32
AUTH = {"Authorization": f"Bearer {INT_TOKEN}"}


def mapping(proto="tcp", listen="25565", target="25565") -> dict:
    return {"proto": proto, "listen": listen, "target": target}


def service(service_id="mc", target_host="mc", mappings=None, **over) -> dict:
    entry = {
        "id": service_id,
        "label": "Minecraft",
        "target_host": target_host,
        "enabled": True,
        "mappings": mappings if mappings is not None else [mapping()],
    }
    entry.update(over)
    return entry


def agent(agent_id="gshost", address="10.77.0.2", **over) -> dict:
    entry = {
        "id": agent_id,
        "label": agent_id,
        "address": address,
        "private_key": KEY_A,
        "public_key": KEY_B,
        "preshared_key": KEY_C,
        "token": TOKEN,
        "enabled": True,
        "services": [],
    }
    entry.update(over)
    return entry


def tunnels(agents=None, **over) -> dict:
    data = {
        "port": 51820,
        "endpoint": "",
        "server_private_key": KEY_A,
        "server_public_key": KEY_B,
        "agents": list(agents or []),
    }
    data.update(over)
    return data


def canonical_sha(value) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _solve(challenge: dict) -> dict:
    zeros = "0" * int(challenge["difficulty"])
    number = 0
    while True:
        digest = hashlib.sha256(
            f'{challenge["salt"]}{number}'.encode()
        ).hexdigest()
        if digest.startswith(zeros):
            return {**challenge, "number": number}
        number += 1


class FakeTunnelManager:
    def __init__(self) -> None:
        self.reconciled: list[dict] = []
        self.removed = 0
        self.counter = 0

    def generate_keys(self) -> dict:
        self.counter += 1
        return {
            "private_key": key(bytes([self.counter])),
            "public_key": key(bytes([self.counter + 40])),
            "preshared_key": key(bytes([self.counter + 80])),
        }

    def reconcile(self, state: dict) -> bool:
        self.reconciled.append(state)
        return True

    def status(self, state: dict, now=None) -> dict:
        return {
            "error": "",
            "agents": [
                {
                    "id": item["id"],
                    "online": bool(item.get("enabled")),
                    "last_handshake": 0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                }
                for item in state.get("agents", [])
            ],
        }

    def remove_all(self) -> None:
        self.removed += 1


class IntegrationApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls._old_difficulty = gateway.POW_DIFFICULTY
        cls._old_portal_url = gateway.PORTAL_URL
        cls._old_token = gateway.INTEGRATION_TOKEN
        cls._old_agents = gateway.INTEGRATION_AGENTS
        gateway.POW_DIFFICULTY = 2
        gateway.PORTAL_URL = ""
        gateway.INTEGRATION_TOKEN = INT_TOKEN
        gateway.INTEGRATION_AGENTS = frozenset({"gshost"})
        cls.audit = gateway.AuditLog(
            os.path.join(cls.tmp.name, "audit.jsonl"),
            logger=lambda *_: None,
        )
        cls.users = gateway.UserStore(
            os.path.join(cls.tmp.name, "users.json"), iterations=10_000
        )
        cls.rules = gateway.RuleStore(
            os.path.join(cls.tmp.name, "rules.json"),
            catalog=gateway.ServiceCatalog.load(str(ROOT / "services.json")),
            logger=lambda *_: None,
        )
        cls.groups = gateway.GroupStore(
            os.path.join(cls.tmp.name, "groups.json"), logger=lambda *_: None
        )
        cls.fw = gateway.Firewall(
            dry_run=True,
            logger=lambda *_: None,
            lan_if="eth1",
            wan_if="eth0",
        )
        cls.settings = settings_store.SettingsStore(
            os.path.join(cls.tmp.name, "settings.json"),
            logger=lambda *_: None,
        )
        cls.certs = settings_store.CertStore(
            os.path.join(cls.tmp.name, "certs")
        )
        cls.drops = gateway.droplog.DropLogService(
            os.path.join(cls.tmp.name, "drops.jsonl"),
            enabled=False,
            logger=lambda *_: None,
        )
        cls.fail2ban = fail2ban_mod.Fail2ban(
            cls.fw,
            path=os.path.join(cls.tmp.name, "fail2ban.json"),
            audit=cls.audit,
            logger=lambda *_: None,
            enabled=False,
        )
        cls.gw = gateway.Gateway(
            users=cls.users,
            firewall=cls.fw,
            rules=cls.rules,
            groups=cls.groups,
            audit=cls.audit,
            settings=cls.settings,
            certs=cls.certs,
            drops=cls.drops,
            fail2ban=cls.fail2ban,
            rate_limiter=gateway.RateLimiter(window=60, maximum=1000),
        )
        cls.app = server.AppServer(("127.0.0.1", 0), cls.gw)
        cls.thread = threading.Thread(
            target=cls.app.serve_forever, daemon=True
        )
        cls.thread.start()
        cls.port = cls.app.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.app.shutdown()
        cls.app.server_close()
        cls.thread.join(timeout=5)
        gateway.POW_DIFFICULTY = cls._old_difficulty
        gateway.PORTAL_URL = cls._old_portal_url
        gateway.INTEGRATION_TOKEN = cls._old_token
        gateway.INTEGRATION_AGENTS = cls._old_agents
        cls.tmp.cleanup()

    def setUp(self) -> None:
        gateway.INTEGRATION_TOKEN = INT_TOKEN
        gateway.INTEGRATION_AGENTS = frozenset({"gshost"})
        self.gw.sessions.shutdown(reason="test")
        self.gw.users.reset()
        self.gw.users.add("root", "root-jelszo-1", role=gateway.ROLE_ADMIN)
        self.gw.users.add("admin", "admin-jelszo-1")
        self.gw.users.add("bob", "bob-jelszo-1")
        self.gw.rules.reset()
        self.gw.groups.reset()
        self.gw.settings.reset()
        self.gw.fail2ban.reset()
        self.gw.certs.reset()
        self.gw.tunnel_sync_times.clear()
        self.gw.tunnels = FakeTunnelManager()
        server._INTEGRATION_AUTH_AUDIT._hits.clear()

    def seed(self, agents) -> None:
        self.gw.settings.commit({"tunnels": tunnels(agents=agents)})

    def call(self, method: str, path: str, obj=None, auth=True,
             headers: dict | None = None, content_type: str = "application/json",
             source: str = "127.0.0.1"):
        import http.client

        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10, source_address=(source, 0)
        )
        values = dict(headers or {})
        if auth:
            values.setdefault("Authorization", f"Bearer {INT_TOKEN}")
        body = None
        if obj is not None:
            values["Content-Type"] = content_type
            body = json.dumps(obj)
        conn.request(method, path, body=body, headers=values)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        return response.status, dict(response.getheaders()), raw

    def audit_events(self) -> list[dict]:
        return self.gw.audit.read(limit=500)

    def admin_login(self) -> str:
        status, _, body = self.call(
            "GET", "/api/challenge", auth=False, source="127.0.0.5"
        )
        self.assertEqual(status, 200, body)
        challenge = json.loads(body)
        status, headers, body = self.call(
            "POST", "/api/login",
            {"user": "root", "pass": "root-jelszo-1",
             "captcha": _solve(challenge)},
            auth=False, source="127.0.0.5",
        )
        self.assertEqual(status, 200, body)
        return headers["Set-Cookie"].split(";", 1)[0]

    def admin_post(self, path: str, obj: dict, cookie: str):
        return self.call(
            "POST", path, obj, auth=False,
            headers={"Cookie": cookie}, source="127.0.0.5",
        )

    def admin_get(self, path: str, cookie: str):
        return self.call(
            "GET", path, auth=False,
            headers={"Cookie": cookie}, source="127.0.0.5",
        )

    # -- health / authentication -------------------------------------------

    def test_health_bearer_and_disabled(self) -> None:
        status, _, body = self.call("GET", "/api/integration/health", auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["code"], "unauthorized")
        status, _, body = self.call(
            "GET", "/api/integration/health",
            headers={"Authorization": "Bearer wrong"},
        )
        self.assertEqual(status, 401)
        status, _, body = self.call("GET", "/api/integration/health")
        self.assertEqual(status, 200, body)
        self.assertEqual(
            json.loads(body),
            {"ok": True, "version": gateway.APP_VERSION, "agents": ["gshost"]},
        )
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", ""):
            status, _, body = self.call("GET", "/api/integration/health")
            self.assertEqual(status, 503)
            self.assertEqual(json.loads(body)["code"], "integration_disabled")

    def test_missing_token_does_not_modify_and_is_audited(self) -> None:
        self.seed([agent()])
        before = self.gw.settings.snapshot()
        payload = {
            "agent_id": "gshost", "id": "srv-1", "label": "FiveM",
            "target_host": "panel", "mappings": [mapping("tcp", "30120", "30120")],
        }
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service", payload, auth=False
        )
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["code"], "unauthorized")
        self.assertEqual(self.gw.settings.snapshot(), before)
        events = [row["event"] for row in self.audit_events()]
        self.assertIn("integration_auth_failed", events)
        self.assertNotIn(INT_TOKEN, json.dumps(self.audit_events()))

    def test_bad_json_and_unknown_endpoint(self) -> None:
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service",
            content_type="text/plain",
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["code"], "bad_request")
        status, _, _ = self.call("PUT", "/api/integration/nope", {})
        self.assertEqual(status, 404)
        status, _, _ = self.call("DELETE", "/api/integration/nope", {})
        self.assertEqual(status, 404)

    # -- tunnel service upsert / delete -------------------------------------

    def test_tunnel_service_upsert_and_idempotent_delete(self) -> None:
        self.seed([agent()])
        payload = {
            "agent_id": "gshost",
            "id": "srv-2",
            "label": "FiveM szerver",
            "target_host": "panel-srv-2",
            "enabled": True,
            "public": False,
            "domain": "",
            "mappings": [
                {"proto": "both", "listen": "30120", "target": "30120"},
                {"proto": "tcp", "listen": "40120", "target": "40120"},
            ],
        }
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service", payload
        )
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertTrue(result["ok"])
        self.assertEqual(result["agent_id"], "gshost")
        self.assertEqual(result["service_id"], "srv-2")
        self.assertEqual(result["service"]["id"], "srv-2")
        self.assertEqual(result["service"]["label"], "FiveM szerver")
        self.assertEqual(result["service"]["target_host"], "panel-srv-2")
        self.assertEqual(result["service"]["domain"], "")
        self.assertEqual(len(result["service"]["ports"]), 2)
        self.assertEqual(len(self.gw.tunnels.reconciled), 1)
        saved = self.gw.settings.snapshot()["tunnels"]["agents"][0]["services"]
        self.assertEqual([item["id"] for item in saved], ["srv-2"])

        # Upsert updates the existing service and refreshes a service rule.
        self.call("PUT", "/api/integration/rule", {
            "id": "gshost-srv-2",
            "label": "FiveM szerver (gshost)",
            "service_refs": ["gshost/srv-2"],
            "default_ttl": 3600,
            "max_ttl": 86400,
            "users": ["admin"],
        })
        payload["label"] = "FiveM szerver 2"
        payload["mappings"] = [
            {"proto": "both", "listen": "30121", "target": "30120"},
        ]
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service", payload
        )
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result["service"]["label"], "FiveM szerver 2")
        self.assertEqual(result["service"]["mappings"], [
            {"proto": "both", "listen": "30121", "target": "30120"},
        ])
        self.assertEqual(len(self.gw.tunnels.reconciled), 2)
        saved = self.gw.settings.snapshot()["tunnels"]["agents"][0]["services"]
        self.assertEqual(len(saved), 1)
        rule = self.gw.rules.get("gshost-srv-2")
        self.assertEqual(rule.service_tcp, (30121,))
        self.assertEqual(rule.service_udp, (30121,))

        # Missing service: idempotent success.
        status, _, body = self.call(
            "DELETE", "/api/integration/tunnel-service",
            {"agent_id": "gshost", "id": "missing"},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": False})

        # Rule references the service: 409 referenced.
        status, _, body = self.call(
            "DELETE", "/api/integration/tunnel-service",
            {"agent_id": "gshost", "id": "srv-2"},
        )
        self.assertEqual(status, 409, body)
        error = json.loads(body)
        self.assertFalse(error["ok"])
        self.assertEqual(error["code"], "referenced")
        self.assertIn("FiveM szerver (gshost)", error["error"])
        self.assertIn("gshost-srv-2", error["error"])
        self.assertEqual(error["rules"], ["gshost-srv-2"])

        status, _, body = self.call(
            "DELETE", "/api/integration/rule", {"id": "gshost-srv-2"}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": True})

        status, _, body = self.call(
            "DELETE", "/api/integration/tunnel-service",
            {"agent_id": "gshost", "id": "srv-2"},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": True})
        status, _, body = self.call(
            "DELETE", "/api/integration/tunnel-service",
            {"agent_id": "gshost", "id": "srv-2"},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": False})

        events = [row["event"] for row in self.audit_events()]
        self.assertIn("integration_tunnel_service_created", events)
        self.assertIn("integration_tunnel_service_updated", events)
        self.assertIn("integration_tunnel_service_deleted", events)
        self.assertIn("integration_rule_created", events)
        self.assertIn("integration_rule_deleted", events)
        self.assertNotIn(INT_TOKEN, json.dumps(self.audit_events()))

    def test_tunnel_service_validation_and_scope(self) -> None:
        self.seed([
            agent(),
            agent("other", address="10.77.0.3", services=[
                service("x", mappings=[mapping("tcp", "30130", "30130")]),
            ]),
        ])
        base = {
            "agent_id": "gshost", "id": "srv-1", "label": "FiveM",
            "target_host": "panel",
            "mappings": [mapping("tcp", "30120", "30120")],
        }
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service",
            {**base, "agent_id": "other"},
        )
        self.assertEqual(status, 404, body)
        self.assertEqual(json.loads(body)["code"], "unknown_agent")
        with mock.patch.object(
            gateway, "INTEGRATION_AGENTS", frozenset({"gshost", "ghost"})
        ):
            status, _, body = self.call(
                "PUT", "/api/integration/tunnel-service",
                {**base, "agent_id": "ghost"},
            )
            self.assertEqual(status, 404, body)
            self.assertEqual(json.loads(body)["code"], "unknown_agent")

        # Reserved listen port -> existing validator error, 400.
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service",
            {**base, "id": "ssh", "mappings": [mapping("tcp", "22", "22")]},
        )
        self.assertEqual(status, 400, body)
        error = json.loads(body)
        self.assertEqual(error["code"], "validation_error")
        self.assertEqual(error["field"], "listen_port")
        self.assertIn("reserved", error["error"])

        # A listen port collision is a 400 with the existing message.
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service", base
        )
        self.assertEqual(status, 200, body)
        status, _, body = self.call(
            "PUT", "/api/integration/tunnel-service",
            {**base, "id": "srv-2"},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("30120", json.loads(body)["error"])

    # -- rules --------------------------------------------------------------

    def test_rule_upsert_users_groups_and_scope(self) -> None:
        self.seed([
            agent(services=[service(
                "srv-2",
                mappings=[mapping("both", "30120", "30120")],
            )]),
            agent("other", address="10.77.0.3", services=[
                service("x", mappings=[mapping("tcp", "30130", "30130")]),
            ]),
        ])
        payload = {
            "id": "gshost-srv-2",
            "label": "FiveM szerver (gshost)",
            "description": "gshost #2",
            "service_refs": ["gshost/srv-2"],
            "default_ttl": 3600,
            "max_ttl": 86400,
            "users": ["admin"],
        }
        status, _, body = self.call("PUT", "/api/integration/rule", payload)
        self.assertEqual(status, 200, body)
        rule = json.loads(body)["rule"]
        self.assertEqual(rule["id"], "gshost-srv-2")
        self.assertEqual(rule["label"], "FiveM szerver (gshost)")
        self.assertEqual(rule["service_refs"], ["gshost/srv-2"])
        self.assertEqual(rule["default_ttl"], 3600)
        self.assertEqual(rule["max_ttl"], 86400)
        self.assertEqual(rule["users"], ["admin"])
        self.assertIn("gshost-srv-2", self.gw.users.record("admin").rules)
        self.assertNotIn("gshost-srv-2", self.gw.users.record("bob").rules)

        # users present: replaces the direct assignment; groups present works.
        status, _, body = self.call("PUT", "/api/integration/rule", {
            **payload, "users": ["bob"], "groups": [],
        })
        self.assertEqual(status, 200, body)
        self.assertNotIn("gshost-srv-2", self.gw.users.record("admin").rules)
        self.assertIn("gshost-srv-2", self.gw.users.record("bob").rules)
        self.assertEqual(json.loads(body)["rule"]["users"], ["bob"])

        # users absent: leave the assignment untouched.
        status, _, body = self.call("PUT", "/api/integration/rule", {
            "id": "gshost-srv-2",
            "label": "FiveM szerver 2",
            "service_refs": ["gshost/srv-2"],
        })
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["rule"]["label"], "FiveM szerver 2")
        self.assertIn("gshost-srv-2", self.gw.users.record("bob").rules)
        self.assertEqual(json.loads(body)["rule"]["users"], ["bob"])

        # Unknown user -> 400 code unknown_user, no change.
        status, _, body = self.call("PUT", "/api/integration/rule", {
            "id": "new-rule", "label": "Nope",
            "service_refs": ["gshost/srv-2"], "users": ["nobody"],
        })
        self.assertEqual(status, 400, body)
        self.assertEqual(json.loads(body)["code"], "unknown_user")
        self.assertIsNone(self.gw.rules.get("new-rule"))

        # Unknown service -> existing validation error, 400.
        status, _, body = self.call("PUT", "/api/integration/rule", {
            "id": "new-rule", "label": "Nope",
            "service_refs": ["gshost/missing"],
        })
        self.assertEqual(status, 400, body)
        self.assertEqual(json.loads(body)["code"], "validation_error")
        self.assertIn("unknown or disabled service", json.loads(body)["error"])

        # A reference to another agent's service is outside the token scope.
        status, _, body = self.call("PUT", "/api/integration/rule", {
            "id": "other-rule", "label": "Other",
            "service_refs": ["other/x"],
        })
        self.assertEqual(status, 403, body)
        self.assertEqual(json.loads(body)["code"], "forbidden_service")

        # An existing rule belonging to another agent cannot be changed/deleted.
        other = self.gw.rules.create("other-rule", {
            "label": "Other", "service_refs": ["other/x"],
            "default_ttl": 60, "max_ttl": 3600,
        })
        self.assertEqual(other.id, "other-rule")
        status, _, body = self.call("PUT", "/api/integration/rule", {
            "id": "other-rule", "label": "Hijack",
            "service_refs": ["gshost/srv-2"],
        })
        self.assertEqual(status, 403, body)
        self.assertEqual(json.loads(body)["code"], "forbidden_rule")
        status, _, body = self.call(
            "DELETE", "/api/integration/rule", {"id": "other-rule"}
        )
        self.assertEqual(status, 403, body)
        self.assertEqual(json.loads(body)["code"], "forbidden_rule")
        self.assertEqual(self.gw.rules.get("other-rule").label, "Other")

        events = [row["event"] for row in self.audit_events()]
        self.assertIn("integration_rule_created", events)
        self.assertIn("integration_rule_updated", events)

    def test_rule_delete_cleans_assignments_and_is_idempotent(self) -> None:
        self.seed([agent(services=[service("srv-2")])])
        self.call("PUT", "/api/integration/rule", {
            "id": "gshost-srv-2",
            "label": "FiveM szerver (gshost)",
            "service_refs": ["gshost/srv-2"],
            "users": ["admin", "bob"],
        })
        self.assertIn("gshost-srv-2", self.gw.users.record("admin").rules)
        self.assertIn("gshost-srv-2", self.gw.users.record("bob").rules)
        status, _, body = self.call(
            "DELETE", "/api/integration/rule", {"id": "gshost-srv-2"}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": True})
        self.assertIsNone(self.gw.rules.get("gshost-srv-2"))
        self.assertNotIn("gshost-srv-2", self.gw.users.record("admin").rules)
        self.assertNotIn("gshost-srv-2", self.gw.users.record("bob").rules)
        status, _, body = self.call(
            "DELETE", "/api/integration/rule", {"id": "gshost-srv-2"}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body), {"ok": True, "deleted": False})
        events = [row["event"] for row in self.audit_events()]
        self.assertIn("integration_rule_deleted", events)

    def test_repeated_rule_put_does_not_revoke_existing_sessions(self) -> None:
        self.seed([agent(services=[service("srv-2")])])
        payload = {
            "id": "gshost-srv-2",
            "label": "FiveM szerver (gshost)",
            "description": "gshost #2",
            "service_refs": ["gshost/srv-2"],
            "default_ttl": 3600,
            "max_ttl": 86400,
            "users": ["admin"],
        }
        status, _, body = self.call("PUT", "/api/integration/rule", payload)
        self.assertEqual(status, 200, body)
        calls = []
        real = self.gw.sessions.revoke_rules
        def spy(rule_ids, *args, **kwargs):
            calls.append(tuple(rule_ids))
            return real(rule_ids, *args, **kwargs)
        with mock.patch.object(self.gw.sessions, "revoke_rules", side_effect=spy):
            # Same content and same users: no revocation.
            status, _, body = self.call("PUT", "/api/integration/rule", payload)
            self.assertEqual(status, 200, body)
            self.assertEqual(calls, [])
            # Adding a share (users added only): no revocation either.
            status, _, body = self.call(
                "PUT", "/api/integration/rule", {**payload, "users": ["admin", "bob"]}
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(calls, [])
            # Removing a user from the assignment does tear down the rule's sessions.
            status, _, body = self.call(
                "PUT", "/api/integration/rule", {**payload, "users": ["admin"]}
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(calls, [("gshost-srv-2",)])
            # Changing the rule content revokes as before.
            status, _, body = self.call(
                "PUT", "/api/integration/rule",
                {**payload, "label": "FiveM szerver 2"},
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(calls, [("gshost-srv-2",), ("gshost-srv-2",)])

    def test_rule_out_of_scope_when_existing_rule_is_collection(self) -> None:
        self.seed([agent(services=[service("srv-2")])])
        self.call("PUT", "/api/integration/rule", {
            "id": "member", "label": "Member",
            "service_refs": ["gshost/srv-2"],
        })
        parent = self.gw.rules.create("collection", {
            "label": "Collection", "collection": True, "members": ["member"],
            "default_ttl": 60, "max_ttl": 3600,
        })
        self.assertEqual(parent.id, "collection")
        status, _, body = self.call("DELETE", "/api/integration/rule",
                                    {"id": "collection"})
        self.assertEqual(status, 403, body)
        self.assertEqual(json.loads(body)["code"], "forbidden_rule")

    # -- admin UI-managed integration settings -----------------------------

    def test_admin_token_generation_rotation_revocation_and_hash_auth(self) -> None:
        self.seed([agent()])
        cookie = self.admin_login()

        # Rotating the token returns the plaintext exactly once.
        status, headers, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        data = json.loads(body)
        token1 = data["token"]
        self.assertGreaterEqual(len(token1), 32)
        digest1 = hashlib.sha256(token1.encode("utf-8")).hexdigest()
        view = data["settings"]["integration"]
        self.assertTrue(view["has_token"])
        self.assertTrue(view["enabled"])
        self.assertEqual(view["agents"], ["gshost"])
        self.assertEqual(view["token_fingerprint"], digest1[:12])
        self.assertGreater(view["token_created"], 0)
        self.assertNotIn("token_hash", view)
        self.assertNotIn(token1, json.dumps(data["settings"]))
        self.assertNotIn(digest1, json.dumps(data["settings"]))

        # Stored settings hold only the hash, not the plaintext token.
        stored = self.gw.settings.snapshot()["integration"]
        self.assertEqual(stored["token_hash"], digest1)
        self.assertNotIn(token1, json.dumps(stored))
        events = [row["event"] for row in self.audit_events()]
        self.assertIn("admin_integration_token_rotated", events)
        audit_text = json.dumps(self.audit_events())
        self.assertNotIn(token1, audit_text)
        self.assertNotIn(digest1, audit_text)

        # Rotating the token activates the integration immediately.
        status, _, body = self.call(
            "GET", "/api/integration/health",
            headers={"Authorization": f"Bearer {token1}"},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["agents"], ["gshost"])

        # Explicitly enabling it again keeps it active; UI token wins over
        # the env fallback.
        with mock.patch.object(
            gateway, "INTEGRATION_TOKEN", "env-token-" + "e" * 32
        ), mock.patch.object(
            gateway, "INTEGRATION_AGENTS", frozenset({"other"})
        ):
            status, _, body = self.admin_post(
                "/api/admin/settings",
                {"action": "integration_settings", "enabled": True,
                 "agents": ["gshost"]},
                cookie,
            )
            self.assertEqual(status, 200, body)
            state = json.loads(body)
            self.assertTrue(state["settings"]["integration"]["enabled"])
            self.assertEqual(state["settings"]["integration"]["agents"], ["gshost"])
            self.assertNotIn(digest1, json.dumps(state))
            self.assertIn("admin_integration_updated",
                          [row["event"] for row in self.audit_events()])

            # UI token works; the env token and env agent are ignored.
            status, _, body = self.call(
                "GET", "/api/integration/health",
                headers={"Authorization": f"Bearer {token1}"},
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(json.loads(body)["agents"], ["gshost"])
            status, _, _ = self.call(
                "GET", "/api/integration/health",
                headers={"Authorization": "Bearer env-token-" + "e" * 32},
            )
            self.assertEqual(status, 401)
            status, _, body = self.call(
                "PUT", "/api/integration/tunnel-service",
                {
                    "agent_id": "gshost", "id": "srv-ui",
                    "label": "UI service", "target_host": "panel",
                    "enabled": True, "public": False, "domain": "",
                    "mappings": [mapping("tcp", "30200", "30200")],
                },
                headers={"Authorization": f"Bearer {token1}"},
            )
            self.assertEqual(status, 200, body)
            status, _, body = self.call(
                "PUT", "/api/integration/rule",
                {
                    "id": "rule-ui", "label": "UI rule",
                    "service_refs": ["gshost/srv-ui"],
                    "users": ["admin"],
                },
                headers={"Authorization": f"Bearer {token1}"},
            )
            self.assertEqual(status, 200, body)
            # The env agent "other" is outside the UI-selected scope.
            status, _, body = self.call(
                "PUT", "/api/integration/tunnel-service",
                {
                    "agent_id": "other", "id": "srv-x",
                    "label": "X", "target_host": "panel",
                    "mappings": [mapping("tcp", "30201", "30201")],
                },
                headers={"Authorization": f"Bearer {token1}"},
            )
            self.assertEqual(status, 404, body)
            self.assertEqual(json.loads(body)["code"], "unknown_agent")

            # Rotate: old token invalid, new token valid; the hash changes.
            status, _, body = self.admin_post(
                "/api/admin/settings",
                {"action": "integration_token_rotate"}, cookie,
            )
            self.assertEqual(status, 200, body)
            token2 = json.loads(body)["token"]
            self.assertNotEqual(token1, token2)
            digest2 = hashlib.sha256(token2.encode("utf-8")).hexdigest()
            self.assertEqual(
                self.gw.settings.snapshot()["integration"]["token_hash"],
                digest2,
            )
            status, _, _ = self.call(
                "GET", "/api/integration/health",
                headers={"Authorization": f"Bearer {token1}"},
            )
            self.assertEqual(status, 401)
            status, _, _ = self.call(
                "GET", "/api/integration/health",
                headers={"Authorization": f"Bearer {token2}"},
            )
            self.assertEqual(status, 200)

            # The GET admin state/settings endpoints never expose hash/token.
            for path in ("/api/admin/state", "/api/admin/settings"):
                status, _, body = self.admin_get(path, cookie)
                self.assertEqual(status, 200, body)
                text = json.dumps(json.loads(body))
                self.assertNotIn(token2, text)
                self.assertNotIn(digest2, text)
                self.assertNotIn("token_hash", text)

            # Revoke: token gone, integration disabled, env does not take over.
            status, _, body = self.admin_post(
                "/api/admin/settings",
                {"action": "integration_token_revoke"}, cookie,
            )
            self.assertEqual(status, 200, body)
            state = json.loads(body)
            self.assertFalse(state["settings"]["integration"]["has_token"])
            self.assertFalse(state["settings"]["integration"]["enabled"])
            self.assertNotIn("token", state)
            for token in (token1, token2, "env-token-" + "e" * 32):
                status, _, body = self.call(
                    "GET", "/api/integration/health",
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(status, 503, body)
                self.assertEqual(
                    json.loads(body)["code"], "integration_disabled"
                )
            stored = self.gw.settings.snapshot()["integration"]
            self.assertEqual(stored["token_hash"], "")
            self.assertTrue(stored["configured"])
            events = [row["event"] for row in self.audit_events()]
            self.assertIn("admin_integration_token_revoked", events)

    def test_integration_token_rotate_enables_and_provisions_gshost(self) -> None:
        self.seed([])
        cookie = self.admin_login()
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        data = json.loads(body)
        token1 = data["token"]
        view = data["settings"]["integration"]
        self.assertTrue(view["enabled"])
        self.assertEqual(view["agents"], ["gshost"])
        self.assertTrue(view["has_token"])
        state = data
        self.assertEqual(
            [row["id"] for row in state["tunnels"]["agents"]], ["gshost"]
        )
        self.assertEqual(state["tunnels"]["agents"][0]["enrollment"], "pending")
        stored = self.gw.settings.snapshot()
        self.assertTrue(stored["integration"]["enabled"])
        self.assertEqual(stored["integration"]["agents"], ["gshost"])
        self.assertEqual(
            stored["integration"]["token_hash"],
            hashlib.sha256(token1.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            stored["tunnels"]["agents"][0]["id"], "gshost"
        )
        without_token = {k: v for k, v in data.items() if k != "token"}
        self.assertNotIn("token_hash", json.dumps(without_token))
        self.assertNotIn(token1, json.dumps(without_token))
        rotated = [
            row for row in self.audit_events()
            if row["event"] == "admin_integration_token_rotated"
        ]
        self.assertTrue(rotated)
        self.assertEqual(rotated[-1].get("created_agents"), "gshost")
        self.assertEqual(rotated[-1].get("enabled"), True)

        # The generated token works immediately and ensure can issue the
        # agent config without any separate enable step.
        headers = {"Authorization": f"Bearer {token1}"}
        status, _, body = self.call(
            "GET", "/api/integration/health", headers=headers
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["agents"], ["gshost"])
        status, _, body = self.call(
            "POST", "/api/integration/agent/ensure",
            {"agent_id": "gshost", "label": "gshost"}, headers=headers,
        )
        self.assertEqual(status, 200, body)
        self.assertFalse(json.loads(body)["enrolled"])

        # Explicitly disabling is respected; rotating again turns it back on.
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": False,
             "agents": ["gshost"]},
            cookie,
        )
        self.assertEqual(status, 200, body)
        self.assertFalse(json.loads(body)["settings"]["integration"]["enabled"])
        status, _, _ = self.call(
            "GET", "/api/integration/health", headers=headers
        )
        self.assertEqual(status, 503)
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        token2 = json.loads(body)["token"]
        self.assertNotEqual(token1, token2)
        self.assertTrue(
            json.loads(body)["settings"]["integration"]["enabled"]
        )
        status, _, _ = self.call(
            "GET", "/api/integration/health",
            headers={"Authorization": f"Bearer {token1}"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self.call(
            "GET", "/api/integration/health",
            headers={"Authorization": f"Bearer {token2}"},
        )
        self.assertEqual(status, 200)

    def test_admin_integration_validation(self) -> None:
        cookie = self.admin_login()
        # Enabling without a token is refused even when a new agent ID is
        # supplied (the agent can be created, but the token is required).
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": True,
             "agents": ["gshost"]},
            cookie,
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(json.loads(body)["code"], "integration_no_token")

        self.seed([agent(), agent("other", address="10.77.0.3")])
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        token = json.loads(body)["token"]

        # Invalid agent IDs and invalid payloads are rejected.
        for bad in (["Bad ID"], ["UPPER"], ["-bad"], ["x" * 33]):
            status, _, body = self.admin_post(
                "/api/admin/settings",
                {"action": "integration_settings", "enabled": True,
                 "agents": bad},
                cookie,
            )
            self.assertEqual(status, 400, f"{bad}: {body}")
            self.assertEqual(json.loads(body)["code"], "integration_invalid")
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": "yes",
             "agents": ["gshost"]},
            cookie,
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(json.loads(body)["code"], "integration_invalid")

        # Disabled with an empty agent list is allowed.
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": False, "agents": []},
            cookie,
        )
        self.assertEqual(status, 200, body)
        self.assertTrue(self.gw.settings.snapshot()["integration"]["configured"])
        status, _, _ = self.call(
            "GET", "/api/integration/health",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(status, 503)

    def test_admin_integration_enables_without_agent_uses_gshost(self) -> None:
        self.seed([])
        cookie = self.admin_login()
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        token = json.loads(body)["token"]

        # No agents selected and the agents key omitted: the default gshost
        # agent is created and stored.
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": True},
            cookie,
        )
        self.assertEqual(status, 200, body)
        state = json.loads(body)
        self.assertEqual(
            state["settings"]["integration"]["agents"], ["gshost"]
        )
        self.assertTrue(state["settings"]["integration"]["enabled"])
        rows = state["tunnels"]["agents"]
        self.assertEqual([row["id"] for row in rows], ["gshost"])
        self.assertEqual(rows[0]["address"], "10.77.0.2")
        self.assertEqual(rows[0]["enrollment"], "pending")
        self.assertEqual(rows[0]["services"], [])
        text = json.dumps(state)
        self.assertNotIn(token, text)
        self.assertNotIn("token_hash", text)
        self.assertTrue(any(
            row.get("created_agents") == "gshost"
            for row in self.audit_events()
            if row["event"] == "admin_integration_token_rotated"
        ))

        # Explicit empty list behaves the same way.
        self.gw.settings.reset()
        self.seed([])
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": True, "agents": []},
            cookie,
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(
            json.loads(body)["settings"]["integration"]["agents"], ["gshost"]
        )

    def test_admin_integration_auto_creates_missing_agents(self) -> None:
        self.seed([])
        cookie = self.admin_login()
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_token_rotate"}, cookie,
        )
        self.assertEqual(status, 200, body)
        token = json.loads(body)["token"]

        # Rotating the token already provisioned the default gshost agent.
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": False,
             "agents": ["future_agent"]},
            cookie,
        )
        self.assertEqual(status, 200, body)
        state = json.loads(body)
        self.assertEqual(
            state["settings"]["integration"]["agents"], ["future_agent"]
        )
        self.assertEqual(
            [row["id"] for row in state["tunnels"]["agents"]], ["gshost"]
        )

        # Enabling creates the missing agents like tunnel_agent_add.
        status, _, body = self.admin_post(
            "/api/admin/settings",
            {"action": "integration_settings", "enabled": True,
             "agents": ["gshost", "future_agent"]},
            cookie,
        )
        self.assertEqual(status, 200, body)
        state = json.loads(body)
        self.assertEqual(
            state["settings"]["integration"]["agents"],
            ["gshost", "future_agent"],
        )
        rows = state["tunnels"]["agents"]
        self.assertEqual([row["id"] for row in rows],
                         ["gshost", "future_agent"])
        self.assertEqual([row["address"] for row in rows],
                         ["10.77.0.2", "10.77.0.3"])
        for row in rows:
            self.assertTrue(row["enabled"])
            self.assertEqual(row["services"], [])
            self.assertEqual(row["enrollment"], "pending")
        stored = self.gw.settings.snapshot()["tunnels"]
        self.assertTrue(stored["server_private_key"])
        self.assertTrue(stored["server_public_key"])
        for row in stored["agents"]:
            self.assertEqual(row["public_key"], None)
            self.assertTrue(row["enroll_token_hash"])
            self.assertGreater(row["enroll_expires"], int(time.time()))
            self.assertNotIn("private_key", row)
            self.assertNotIn("token", row)
        text = json.dumps(state)
        self.assertNotIn(token, text)
        self.assertNotIn(
            hashlib.sha256(token.encode()).hexdigest(), text
        )
        self.assertNotIn("token_hash", text)
        rows_audit = [
            row for row in self.audit_events()
            if row["event"] == "admin_integration_updated"
        ]
        self.assertTrue(any(
            row.get("created_agents") == "future_agent"
            for row in rows_audit
        ), rows_audit)

    def test_integration_agent_ensure_create_enroll_reenroll(self) -> None:
        self.seed([])
        env_token = "env-ensure-" + "q" * 32
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", env_token), \
                mock.patch.object(
                    gateway, "INTEGRATION_AGENTS", frozenset({"gshost"})
                ):
            headers = {"Authorization": f"Bearer {env_token}"}

            # Out-of-scope agent cannot be created.
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "other", "label": "Other"}, headers=headers,
            )
            self.assertEqual(status, 404, body)
            self.assertEqual(json.loads(body)["code"], "unknown_agent")
            self.assertEqual(
                self.gw.settings.snapshot()["tunnels"]["agents"], []
            )

            # Missing agent: created with pending enrollment and config.
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "gshost", "label": "gshost",
                 "reenroll": False},
                headers=headers,
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertTrue(result["ok"])
            self.assertEqual(result["agent_id"], "gshost")
            self.assertFalse(result["enrolled"])
            config = result["config"]
            self.assertEqual(config["format"], "dropjak-agent")
            self.assertEqual(config["version"], 2)
            self.assertEqual(config["agent"]["id"], "gshost")
            self.assertEqual(config["agent"]["label"], "gshost")
            self.assertEqual(config["agent"]["address"], "10.77.0.2")
            token1 = config["enroll"]["token"]
            self.assertGreaterEqual(len(token1), 32)
            self.assertEqual(result["config_sha256"], canonical_sha(config))
            hash1 = hashlib.sha256(token1.encode("utf-8")).hexdigest()
            stored_agent = self.gw.settings.snapshot()["tunnels"]["agents"][0]
            self.assertEqual(stored_agent["enroll_token_hash"], hash1)
            self.assertGreater(stored_agent["enroll_expires"], int(time.time()))
            self.assertIsNone(stored_agent["public_key"])
            raw_settings = Path(self.gw.settings.path).read_text(encoding="utf-8")
            self.assertNotIn(token1, raw_settings)
            audit1 = json.dumps(self.audit_events())
            self.assertIn("integration_agent_created",
                          [row["event"] for row in self.audit_events()])
            self.assertNotIn(token1, audit1)

            # Existing pending agent: a fresh enrollment token is issued.
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "gshost", "label": "gshost"}, headers=headers,
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertFalse(result["enrolled"])
            token2 = result["config"]["enroll"]["token"]
            self.assertNotEqual(token1, token2)
            stored_agent = self.gw.settings.snapshot()["tunnels"]["agents"][0]
            self.assertEqual(
                stored_agent["enroll_token_hash"],
                hashlib.sha256(token2.encode("utf-8")).hexdigest(),
            )
            self.assertIn("integration_agent_enroll_issued",
                          [row["event"] for row in self.audit_events()])

            # Mark the agent enrolled, as a successful enrollment would.
            snapshot = self.gw.settings.snapshot()
            snapshot.pop("error", None)
            row = next(
                item for item in snapshot["tunnels"]["agents"]
                if item["id"] == "gshost"
            )
            row.pop("enroll_token_hash", None)
            row.pop("enroll_expires", None)
            row["public_key"] = KEY_D
            row["preshared_key"] = KEY_C
            row["sync_token_hash"] = settings_store.token_hash("s" * 43)
            self.gw.settings.commit(snapshot)

            # Enrolled and no re-enroll: config-free answer, no change.
            before = self.gw.settings.snapshot()
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "gshost", "label": "gshost",
                 "reenroll": False},
                headers=headers,
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(
                json.loads(body),
                {"ok": True, "agent_id": "gshost", "enrolled": True},
            )
            self.assertEqual(self.gw.settings.snapshot(), before)

            # Re-enroll: drops the peer state and issues new config/token.
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "gshost", "label": "gshost",
                 "reenroll": True},
                headers=headers,
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertFalse(result["enrolled"])
            token3 = result["config"]["enroll"]["token"]
            self.assertNotIn(token3, (token1, token2))
            self.assertEqual(result["config_sha256"],
                             canonical_sha(result["config"]))
            stored_agent = self.gw.settings.snapshot()["tunnels"]["agents"][0]
            self.assertIsNone(stored_agent["public_key"])
            self.assertEqual(stored_agent["preshared_key"], "")
            self.assertEqual(stored_agent["sync_token_hash"], "")
            self.assertEqual(
                stored_agent["enroll_token_hash"],
                hashlib.sha256(token3.encode("utf-8")).hexdigest(),
            )
            audit_text = json.dumps(self.audit_events())
            self.assertIn("integration_agent_reenrolled",
                          [row["event"] for row in self.audit_events()])
            for secret in (token1, token2, token3, hash1):
                self.assertNotIn(secret, audit_text)

    def test_integration_agent_ensure_defaults_to_single_allowed(self) -> None:
        self.seed([])
        env_token = "env-default-" + "d" * 32
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", env_token), \
                mock.patch.object(
                    gateway, "INTEGRATION_AGENTS", frozenset({"gshost"})
                ):
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"label": "gshost"},
                headers={"Authorization": f"Bearer {env_token}"},
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertEqual(result["agent_id"], "gshost")
            self.assertFalse(result["enrolled"])
            self.assertEqual(result["config"]["agent"]["id"], "gshost")
            self.assertEqual(
                [row["id"] for row in
                 self.gw.settings.snapshot()["tunnels"]["agents"]],
                ["gshost"],
            )

            # With two allowed agents the missing ID is ambiguous.
            with mock.patch.object(
                gateway, "INTEGRATION_AGENTS", frozenset({"gshost", "other"})
            ):
                status, _, body = self.call(
                    "POST", "/api/integration/agent/ensure", {},
                    headers={"Authorization": f"Bearer {env_token}"},
                )
                self.assertEqual(status, 400, body)
                self.assertEqual(json.loads(body)["code"], "bad_request")

    def test_integration_agent_ensure_converts_legacy_agent(self) -> None:
        self.seed([agent("gshost", services=[service("srv-1")])])
        env_token = "env-legacy-" + "l" * 32
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", env_token), \
                mock.patch.object(
                    gateway, "INTEGRATION_AGENTS", frozenset({"gshost"})
                ):
            status, _, body = self.call(
                "POST", "/api/integration/agent/ensure",
                {"agent_id": "gshost", "label": "gshost"},
                headers={"Authorization": f"Bearer {env_token}"},
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertFalse(result["enrolled"])
            config = result["config"]
            self.assertEqual(config["version"], 2)
            self.assertNotIn("private_key", config["wireguard"])
            self.assertNotIn("token", config["sync"])
            self.assertTrue(config["enroll"]["token"])
            stored = self.gw.settings.snapshot()["tunnels"]["agents"][0]
            self.assertNotIn("private_key", stored)
            self.assertNotIn("token", stored)
            self.assertIsNone(stored["public_key"])
            self.assertEqual(stored["preshared_key"], "")
            self.assertEqual(stored["sync_token_hash"], "")
            self.assertTrue(stored["enroll_token_hash"])
            self.assertIn("integration_agent_enroll_issued",
                          [row["event"] for row in self.audit_events()])

    def test_integration_agent_source_and_errors(self) -> None:
        env_token = "env-source-" + "w" * 32
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", env_token), \
                mock.patch.object(
                    gateway, "INTEGRATION_AGENTS", frozenset({"gshost"})
                ):
            headers = {"Authorization": f"Bearer {env_token}"}
            status, _, _ = self.call(
                "GET", "/api/integration/agent/source"
            )
            self.assertEqual(status, 401)
            status, _, body = self.call(
                "GET", "/api/integration/agent/source", headers=headers
            )
            self.assertEqual(status, 200, body)
            result = json.loads(body)
            self.assertTrue(result["ok"])
            self.assertEqual(set(result["files"]), {"Dockerfile", "agent.py"})
            directory = server._tunnel_agent_bundle_dir()
            self.assertTrue(directory)
            for name in ("Dockerfile", "agent.py"):
                expected = (Path(directory) / name).read_text(encoding="utf-8")
                self.assertEqual(result["files"][name], expected)
            self.assertEqual(result["sha256"],
                             canonical_sha(result["files"]))

            with tempfile.TemporaryDirectory() as empty, mock.patch.object(
                server, "_tunnel_agent_bundle_dir", return_value=empty
            ):
                status, _, body = self.call(
                    "GET", "/api/integration/agent/source", headers=headers
                )
                self.assertEqual(status, 503, body)
                self.assertEqual(
                    json.loads(body)["code"], "agent_source_unavailable"
                )

    def test_env_fallback_when_ui_not_configured(self) -> None:
        self.seed([agent()])
        env_token = "env-fallback-" + "z" * 32
        with mock.patch.object(gateway, "INTEGRATION_TOKEN", env_token), \
                mock.patch.object(
                    gateway, "INTEGRATION_AGENTS", frozenset({"gshost"})
                ):
            status, _, body = self.call(
                "GET", "/api/integration/health",
                headers={"Authorization": f"Bearer {env_token}"},
            )
            self.assertEqual(status, 200, body)
            status, _, body = self.call(
                "PUT", "/api/integration/tunnel-service",
                {
                    "agent_id": "gshost", "id": "env-srv",
                    "label": "Env service", "target_host": "panel",
                    "enabled": True, "public": False, "domain": "",
                    "mappings": [mapping("tcp", "30300", "30300")],
                },
                headers={"Authorization": f"Bearer {env_token}"},
            )
            self.assertEqual(status, 200, body)
            cookie = self.admin_login()
            status, _, body = self.admin_get("/api/admin/state", cookie)
            self.assertEqual(status, 200, body)
            integration = json.loads(body)["settings"]["integration"]
            self.assertTrue(integration["env_fallback"])
            self.assertFalse(integration["configured"])
            self.assertFalse(integration["has_token"])


class IntegrationUiStaticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = (ROOT / "index.html").read_text(encoding="utf-8")

    def test_integration_section_wiring(self) -> None:
        src = self.source
        for needle in (
            "function renderIntegrationSection",
            "renderIntegrationSection(settings)",
            "action: 'integration_settings'",
            "action: 'integration_token_rotate'",
            "action: 'integration_token_revoke'",
            "id: 'integration-enabled'",
            "id: 'integration-token-reveal'",
            "integration_agent_created",
            "integration_agent_enroll_issued",
            "integration_agent_reenrolled",
            "integrationTokenReveal",
            "copyText(tokenText)",
            "delete data.token",
            "integration_token_rotate",
            "integration-agent-",
            "Ugrás a Proxy és alagutak fülre",
            "Ez a token csak most látható",
            "admin_integration_updated",
            "admin_integration_token_rotated",
            "admin_integration_token_revoked",
            "integrationStatusBadge",
            "Az integráció aktív",
            "Az integráció kikapcsolva",
            "A token generálása bekapcsolja az integrációt",
            "Integrációs token generálva; az integráció bekapcsolva.",
        ):
            self.assertIn(needle, src, needle)
        # No manual agent ID input is required: enabling without a selection
        # defaults to gshost on the server.
        self.assertNotIn("integration-new-agent", src)
        self.assertNotIn("integration_new_agent", src)
        self.assertNotIn("integration-new-agent", src)
        # The generated token is kept only in a JS variable, never in storage.
        self.assertNotIn("localStorage.setItem('integration", src)
        self.assertNotIn("sessionStorage.setItem('integration", src)
        # The admin UI sends the token actions through the settings endpoint.
        self.assertIn("async function rotateIntegrationToken", src)
        self.assertIn("async function revokeIntegrationToken", src)

    def test_integration_translations_present(self) -> None:
        i18n_start = self.source.index("const I18N = {")
        patterns_start = self.source.index("const I18N_PATTERNS")
        i18n = self.source[i18n_start:patterns_start]
        en = i18n[i18n.index("en: {"):i18n.index("de: {")]
        de = i18n[i18n.index("de: {"):]
        keys = [
            "Integráció",
            "Integrációs token",
            "Új token generálása",
            "Token visszavonása",
            "Engedélyezett ügynökök",
            "Integráció engedélyezése",
            "Friss integrációs token:",
            "Ez a token csak most látható. Másold ki, és itt add meg a külső szolgáltatásban; később már nem jeleníthető meg.",
            "Nincs még alagút-ügynök. Az integráció engedélyezésekor a Dropjak létrehozza a gshost ügynököt; a Proxy és alagutak fülön külön is létrehozhatsz egyet.",
            "A .env-ben beállított token aktív. Az itt mentett beállítások felülírják.",
            "Előbb válassz ki legalább egy alagút-ügynököt.",
            "Előbb generálj integrációs tokent.",
            "Ismeretlen alagút-ügynök.",
            "Érvénytelen integrációs beállítás.",
            "A token generálása bekapcsolja az integrációt, és szükség esetén létrehozza a gshost ügynököt.",
            "Az integráció aktív",
            "Az integráció kikapcsolva",
            "Integrációs token generálva; az integráció bekapcsolva.",
        ]
        for key in keys:
            self.assertIn(f"'{key}':", en, f"missing EN translation: {key}")
            self.assertIn(f"'{key}':", de, f"missing DE translation: {key}")


if __name__ == "__main__":
    unittest.main()
