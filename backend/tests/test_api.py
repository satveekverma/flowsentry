from fastapi.testclient import TestClient
from backend.app.main import app

client = TestClient(app)


def test_health_check():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_analyze_and_list_flows():
    payload = {
        "src_ip": "10.0.0.25",
        "dst_ip": "10.0.0.5",
        "src_port": 51234,
        "dst_port": 443,
        "protocol": "tcp",
        "src_bytes": 95000,
        "dst_bytes": 0,
        "pkt_rate": 5000,
    }
    analyze_resp = client.post("/api/v1/flows/analyze", json=payload)
    assert analyze_resp.status_code == 200
    body = analyze_resp.json()
    assert "alert" in body
    assert "severity" in body
    assert "attack_category" in body
    assert "confidence" in body
    assert "anomaly_score" in body

    list_resp = client.get("/api/v1/flows?limit=5")
    assert list_resp.status_code == 200
    assert isinstance(list_resp.json(), list)
    assert len(list_resp.json()) >= 1

    stats_resp = client.get("/api/v1/flows/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_flows"] >= 1
    assert "severity_counts" in stats
