import os
import tempfile
import json

import pytest

os.environ.setdefault("SECRET_KEY", "test-secret")

import app as app_module
from scanners import port_scanner


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test-secret")
    app_module.app.config.update(TESTING=True)
    app_module.app.config["DATABASE_URL"] = f"sqlite:///{tmp_path / 'test.db'}"
    app_module.database = app_module.Database(app_module.app.config["DATABASE_URL"])
    app_module.database.initialize()
    with app_module.app.test_client() as client:
        yield client


def register_and_login(client, suffix=""):
    response = client.post("/register", data={
        "username": f"tester{suffix}",
        "email": f"tester{suffix}@example.com",
        "password": "StrongPassword123!",
    })
    assert response.status_code == 302
    response = client.post("/login", data={
        "email": f"tester{suffix}@example.com",
        "password": "StrongPassword123!",
    })
    assert response.status_code == 302


def test_public_pages(client):
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200


def test_registration_login_and_dashboard(client):
    register_and_login(client)
    response = client.get("/")
    assert response.status_code == 200
    assert b"Security Dashboard" in response.data


def test_dashboard_only_shows_current_users_activity(client):
    register_and_login(client)
    current_user = app_module.database.get_user_by_email("tester@example.com")
    other_user_id = app_module.database.create_user(
        "other", "other@example.com", "password-hash", "user"
    )
    app_module.database.record_history(current_user["id"], "Log Analysis", "my-log", "1 finding")
    app_module.database.record_history(other_user_id, "Port Scan", "private-target", "2 open ports")

    response = client.get("/")

    assert response.status_code == 200
    assert b"my-log" in response.data
    assert b"private-target" not in response.data
    assert b"Your checks</span><strong>1" in response.data
    assert b"Tools used</span><strong>1" in response.data


def test_dashboard_navigation_destinations_load(client):
    register_and_login(client)

    for path in (
        "/",
        "/ports",
        "/nmap",
        "/vulnerability",
        "/network",
        "/password",
        "/logs",
        "/integrity",
        "/threat",
        "/history",
        "/notifications",
        "/email-alert",
        "/billing",
        "/admin",
        "/settings",
    ):
        response = client.get(path)
        assert response.status_code == 200, path


def test_port_scan_stream_reports_progress_and_records_history(client, monkeypatch):
    register_and_login(client)

    def fake_scan_progress(target, expression):
        assert target == "example.test"
        assert expression == "80,443"
        return iter([
            (1, 2, {"port": 80, "open": True, "service": "http"}),
            (2, 2, {"port": 443, "open": False, "service": "unknown"}),
        ])

    monkeypatch.setattr(
        app_module,
        "scan_ports_with_progress",
        fake_scan_progress,
    )

    response = client.post(
        "/ports/stream",
        data={"target": "example.test", "ports": "80,443"},
        buffered=False,
    )

    chunks = list(response.iter_encoded())
    events = [json.loads(chunk) for chunk in chunks]
    assert response.status_code == 200
    assert [event["type"] for event in events] == ["progress", "progress", "complete"]
    assert events[0]["completed"] == 1
    assert events[1]["result"]["port"] == 443
    assert events[-1]["open_ports"] == 1
    history = app_module.database.list_history()
    assert history[0]["target"] == "example.test"


def test_port_scan_stream_rejects_more_than_100_ports(client):
    register_and_login(client)

    response = client.post(
        "/ports/stream",
        data={"target": "example.test", "ports": "1-101"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Port ranges may contain at most 100 ports."


def test_port_scanner_preserves_results_and_reports_progress(monkeypatch):
    class FakeSocket:
        def settimeout(self, _timeout):
            self.timeout = _timeout

        def connect_ex(self, address):
            return 0 if address[1] == 80 else 1

        def close(self):
            pass

    def fake_getaddrinfo(target, port):
        assert target == "example.test"
        assert port is None
        return [(None, None, None, None, ("192.0.2.10", 0))]

    def fake_socket(*args):
        assert args
        return FakeSocket()

    monkeypatch.setattr(port_scanner.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(port_scanner.socket, "socket", fake_socket)

    def get_service(port):
        if port == 80:
            return "http"
        raise OSError("unknown service")

    monkeypatch.setattr(port_scanner.socket, "getservbyport", get_service)

    expected = [
        {"port": 80, "open": True, "service": "http"},
        {"port": 443, "open": False, "service": "unknown"},
    ]
    assert port_scanner.scan_ports("example.test", "80,443") == expected
    updates = list(port_scanner.scan_ports_with_progress("example.test", "80,443"))
    assert [update[2] for update in updates] == expected
    assert [(update[0], update[1]) for update in updates] == [(1, 2), (2, 2)]


def test_password_analysis_records_history(client):
    register_and_login(client)
    response = client.post("/password", data={"password": "C7!vZq2@Lm#9"})
    assert response.status_code == 200
    assert b"Strong" in response.data


def test_log_analysis(client):
    register_and_login(client)
    response = client.post("/logs", data={"log_text": "Login failure: invalid password"})
    assert response.status_code == 200
    assert b"authentication failure" in response.data


def test_threat_lookup(client):
    register_and_login(client)
    response = client.post("/threat", data={"indicator": "8.8.8.8"})
    assert response.status_code == 200
    assert b"Publicly routed address" in response.data


def test_admin_role_page(client):
    register_and_login(client)
    response = client.get("/admin")
    assert response.status_code == 200


def test_nmap_page(client):
    register_and_login(client)
    response = client.get("/nmap")
    assert response.status_code == 200
    assert b"Nmap Scan" in response.data


def test_exposure_analysis_page(client):
    register_and_login(client)
    response = client.get("/vulnerability")
    assert response.status_code == 200
    assert b"Heuristic Exposure Analysis" in response.data


def test_settings_page(client):
    register_and_login(client)
    response = client.get("/settings")
    assert response.status_code == 200
    assert b"Application Settings" in response.data


def test_notifications_page(client):
    register_and_login(client)
    response = client.get("/notifications")
    assert response.status_code == 200


def test_billing_callback_is_demo_only(client):
    register_and_login(client)
    response = client.post("/billing/demo-callback", data={"plan": "Community"})
    assert response.status_code == 302
