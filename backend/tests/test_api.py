"""End-to-end smoke test: boots the app in demo mode against a temp SQLite DB."""

import os
import time

import pytest


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    data = tmp_path_factory.mktemp("data")
    os.environ.update({
        "NV_SECRET_KEY": "test-secret-key-for-unit-tests-only-0123456789",
        "NV_DATA_DIR": str(data), "NV_DEMO_MODE": "true", "NV_ADMIN_PASSWORD": "pw-for-tests",
        "NV_SYSLOG_ENABLED": "false", "NV_POLL_INTERVAL": "5", "NV_STATIC_DIR": str(data / "nostatic"),
    })
    from app.config import get_settings

    get_settings.cache_clear()
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


def test_requires_auth(client):
    assert client.get("/api/devices").status_code == 401
    assert client.get("/api/health").json()["status"] == "ok"


def test_bad_login(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": "nope"})
    assert r.status_code == 401


def test_demo_end_to_end(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"})
    assert r.status_code == 200
    deadline = time.time() + 15
    while time.time() < deadline:
        devs = client.get("/api/devices").json()["devices"]
        if len(devs) >= 14 and all(d["status"] != "unknown" for d in devs if d["enabled"]):
            break
        time.sleep(0.5)
    assert len(devs) >= 14, "demo seed + UniFi child discovery"
    topo = client.get("/api/topology").json()
    assert any(e["kind"] == "wan" for e in topo["edges"])
    assert any(e["kind"] == "lldp" for e in topo["edges"])
    ov = client.get("/api/overview").json()
    assert ov["devices"]["total"] >= 14
    assert client.get("/api/logs", params={"limit": 5}).status_code == 200
    assert client.get("/api/logs/histogram", params={"range": "1h"}).status_code == 200


def test_device_crud_never_leaks_secrets(client):
    body = {"name": "test-snmp", "kind": "snmp", "role": "switch", "host": "192.0.2.10",
            "config": {"snmp_version": "2c"}, "secrets": {"community": "s3cr3t-community"}}
    r = client.post("/api/devices", json=body)
    assert r.status_code == 201, r.text
    dev_id = r.json()["id"]
    detail = client.get(f"/api/devices/{dev_id}").text
    assert "s3cr3t-community" not in detail
    # masked value on update keeps the original secret
    body["secrets"] = {"community": "••••••••"}
    assert client.put(f"/api/devices/{dev_id}", json=body).status_code == 200
    assert client.delete(f"/api/devices/{dev_id}").status_code == 204


def test_host_validation(client):
    r = client.post("/api/devices", json={"name": "x", "kind": "ping", "host": "http://evil/x"})
    assert r.status_code == 422


def test_new_feature_endpoints(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"}).status_code == 200
    clients = client.get("/api/clients").json()
    assert clients["counts"]["online"] > 0 and clients["clients"][0]["category"]
    mac = clients["clients"][0]["mac"]
    assert client.get(f"/api/clients/{mac}").json()["mac"] == mac
    wifi = client.get("/api/wifi").json()
    assert wifi["aps"] and wifi["ssids"] and wifi["summary"]["clients"] > 0
    dev = next(d for d in client.get("/api/devices").json()["devices"] if d["kind"] == "demo")
    h = client.get("/api/history/device", params={"device_id": dev["id"], "range": "30d"})
    assert h.status_code == 200 and h.json()["resolution"] == "hourly"
    assert client.get("/api/history/nope").status_code == 404
    assert client.get("/api/history/device", params={"range": "1h"}).status_code == 422
    st = client.get("/api/speedtest").json()
    assert st["engine"] == "demo" and st["settings"]["interval_min"] == 60
    r = client.put("/api/speedtest/settings", json={"interval_min": 240, "expected_down_mbps": 2000})
    assert r.json()["settings"]["interval_min"] == 240
def test_security_and_dhcp_endpoints(client):
    client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"})
    deadline = time.time() + 15
    while time.time() < deadline:
        dh = client.get("/api/dhcp").json()
        if dh["stats"]["total"] > 0:
            break
        time.sleep(0.5)
    assert dh["stats"]["total"] > 0, "demo DHCP leases were ingested"
    assert any(i["type"] == "duplicate_hostname" for i in dh["issues"])
    deadline = time.time() + 20  # log pipeline -> security -> single DB writer (commits every few seconds)
    while True:
        sec = client.get("/api/security/summary", params={"range": "1h"})
        assert sec.status_code == 200, sec.text
        body = sec.json()
        if (body["totals"]["block"] > 0 and body["top_sources"]) or time.time() > deadline:
            break
        time.sleep(0.5)
    assert body["totals"]["block"] > 0 and body["top_sources"]
    ip = body["top_sources"][0]["ip"]
    assert client.get(f"/api/security/ip/{ip}").status_code == 200
    assert client.get("/api/security/ip/not-an-ip").status_code == 422
    mac = dh["clients"][0]["mac"]
    assert client.post("/api/dhcp/known", json={"mac": mac, "known": True, "label": "mine"}).json()["updated"] >= 1


def test_settings_tuning_and_maintenance_api(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"}).status_code == 200
    s = client.get("/api/settings").json()
    assert s["fields"]["alert_cpu_pct"]["source"] == "default" and "high_cpu" in s["rules"]
    assert client.post("/api/settings/test-notification").status_code == 400  # nothing configured
    r = client.put("/api/settings", json={"values": {"alert_cpu_pct": 75, "notify_ntfy_url": "https://ntfy.example/secret-topic"}})
    assert r.status_code == 200 and "secret-topic" not in r.text
    assert r.json()["fields"]["alert_cpu_pct"] == {"value": 75, "default": 90, "source": "ui", "secret": False, "type": "float"}
    assert r.json()["channels"] == ["ntfy"]
    assert client.put("/api/settings", json={"values": {"retention_days_logs": 0}}).status_code == 422
    client.put("/api/settings", json={"values": {"alert_cpu_pct": None, "notify_ntfy_url": None}})

    dev = client.get("/api/devices").json()["devices"][0]["id"]
    t = client.put(f"/api/alert-tuning/{dev}", json={"muted_interfaces": ["eth9"], "thresholds": {"cpu": 99}}).json()
    assert t["muted_interfaces"] == ["eth9"] and t["thresholds"] == {"cpu": 99}
    assert client.put(f"/api/alert-tuning/{dev}", json={"disabled_rules": ["nope"]}).status_code == 422
    assert client.get("/api/alert-tuning/999999").status_code == 404

    now = time.time()
    w = client.post("/api/maintenance", json={"name": "fw upgrade", "kind": "once", "starts_at": now - 5, "ends_at": now + 300})
    assert w.status_code == 201 and w.json()["active"]
    rec = client.post("/api/maintenance", json={"kind": "weekly", "start_time": "03:00", "duration_min": 30,
                                                "weekdays": [6], "tz": "America/New_York", "device_id": dev})
    assert rec.status_code == 201 and rec.json()["next_start"]
    assert client.post("/api/maintenance", json={"kind": "weekly", "start_time": "25:00", "weekdays": [1]}).status_code == 422
    assert [x["id"] for x in client.get("/api/maintenance/active").json()["items"]] == [w.json()["id"]]
    for x in (w, rec):
        assert client.delete(f"/api/maintenance/{x.json()['id']}").status_code == 204
    assert client.get("/api/maintenance").json()["items"] == []
    client.put(f"/api/alert-tuning/{dev}", json={})


def test_services_endpoints(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"}).status_code == 200
    listing = client.get("/api/services").json()
    assert listing["summary"]["total"] >= 6 and {s["kind"] for s in listing["services"]} == {"http", "tcp", "dns", "tls"}
    assert len(listing["services"][0]["bars"]) == 90 and set(listing["services"][0]["uptime"]) == {"24h", "7d", "30d", "90d"}

    for bad in ({"name": "x", "kind": "http", "target": "file:///etc/passwd"},
                {"name": "x", "kind": "tcp", "target": "example.com"},  # no port
                {"name": "x", "kind": "http", "target": "https://example.com", "interval_s": 5},
                {"name": "x", "kind": "http", "target": "https://example.com", "interval_s": 10, "timeout_s": 10}):
        assert client.post("/api/services", json=bad).status_code == 422, bad

    body = {"name": "Jellyfin", "kind": "http", "target": "https://media.example.org/health",
            "config": {"keyword": "Healthy", "slow_ms": 800}}
    r = client.post("/api/services/test", json=body)
    assert r.status_code == 200 and "ok" in r.json()
    r = client.post("/api/services", json=body)
    assert r.status_code == 201, r.text
    created = r.json()
    sid = created["id"]
    assert created["config"]["keyword"] == "Healthy" and created["config"]["fail_threshold"] == 3
    checked = client.post(f"/api/services/{sid}/check").json()
    assert checked["state"]["last_ts"] is not None and checked["state"]["status"] != "pending"
    detail = client.get(f"/api/services/{sid}").json()
    assert detail["name"] == "Jellyfin" and isinstance(detail["incidents"], list)
    h = client.get("/api/history/service", params={"service_id": sid, "range": "24h"})
    assert h.status_code == 200 and h.json()["samples"] >= 1

    body.update(enabled=False, name="Jellyfin (paused)")
    upd = client.put(f"/api/services/{sid}", json=body).json()
    assert upd["name"] == "Jellyfin (paused)" and upd["state"]["status"] == "paused"
    assert client.get("/api/services/incidents", params={"service_id": sid}).json()["items"] == []
    assert client.delete(f"/api/services/{sid}").status_code == 204
    assert client.get(f"/api/services/{sid}").status_code == 404
    assert client.put("/api/services/99999", json=body).status_code == 404


def test_security_events_drilldown(client):
    client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"})
    time.sleep(1.5)
    r = client.get("/api/security/events", params={"category": ["block"], "range": "1h", "limit": 5})
    assert r.status_code == 200
    items = r.json()["items"]
    assert items and all(i["category"] == "block" for i in items)
    one = client.get("/api/security/events", params={"category": ["block"], "src": items[0]["src"], "range": "1h"}).json()["items"]
    assert one and all(i["src"] == items[0]["src"] for i in one)
    assert client.get("/api/security/events", params={"category": ["nope"]}).status_code == 422


def test_manual_internet_link(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"}).status_code == 200
    devs = client.get("/api/devices").json()["devices"]
    sw = next(d for d in devs if d["role"] == "switch")

    def inet_edge():
        edges = client.get("/api/topology").json()["edges"]
        return next((e for e in edges if {e["source"], e["target"]} == {str(sw["id"]), "internet"}), None)

    assert inet_edge() is None
    r = client.post("/api/links", json={"a_device_id": sw["id"], "a_port": "Port 1", "b_device_id": "internet", "label": "lab"})
    assert r.status_code == 201
    e = inet_edge()
    assert e and e["kind"] == "manual" and e["internet_link"] == sw["id"] and e["label"] == "lab"
    assert client.post("/api/links", json={"a_device_id": 999999, "b_device_id": "internet"}).status_code == 404
    assert client.delete(f"/api/links/internet/{sw['id']}").status_code == 204
    assert inet_edge() is None
    assert client.delete(f"/api/links/internet/{sw['id']}").status_code == 404


def test_ui_settings_apply_everywhere(client):
    from app.config import get_settings

    assert client.post("/api/auth/login", json={"username": "admin", "password": "pw-for-tests"}).status_code == 200
    fields = client.get("/api/settings").json()["fields"]
    assert fields["firewall_keep_raw_logs"]["type"] == "bool" and fields["geoip_license_key"]["type"] == "secret"
    assert get_settings().firewall_keep_raw_logs is True
    r = client.put("/api/settings", json={"values": {"firewall_keep_raw_logs": False, "sec_ignore_ips": "10.0.0.0/8,192.168.1.5",
                                                     "log_level": "warning", "geoip_license_key": "abc_mmk"}})
    assert r.status_code == 200, r.text
    s = get_settings()  # the same object every module reads: no restart, no per-feature wiring
    assert s.firewall_keep_raw_logs is False and s.sec_ignore_ips == "10.0.0.0/8, 192.168.1.5" and s.log_level == "WARNING"
    assert s.geoip_license_key == "abc_mmk" and "abc_mmk" not in r.text
    assert client.put("/api/settings", json={"values": {"sec_ignore_ips": "not-an-ip"}}).status_code >= 400
    r = client.put("/api/settings", json={"values": {"firewall_keep_raw_logs": None, "sec_ignore_ips": None, "log_level": None,
                                                     "geoip_license_key": None}})
    assert r.status_code == 200
    assert s.firewall_keep_raw_logs is True and s.sec_ignore_ips == "" and r.json()["fields"]["log_level"]["source"] != "ui"
