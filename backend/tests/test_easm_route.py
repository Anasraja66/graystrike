from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.main import app


def _register_or_login(client: TestClient) -> dict[str, str]:
    email = "easm-owner@example.co.uk"
    password = "StrongPassword123!"
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "EASM Owner",
            "org_name": "EASM Verify Org",
        },
    )
    if reg.status_code == 201:
        token = reg.json()["access_token"]
    else:
        login = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": password},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_easm_discover_blocks_private_targets_and_returns_discovery_payload():
    with TestClient(app) as client:
        headers = _register_or_login(client)

        blocked = client.post(
            "/api/v1/easm/discover",
            json={"target": "http://127.0.0.1:8001"},
            headers=headers,
        )
        assert blocked.status_code == 400

        fake_surface = {
            "apex_domain": "example.co.uk",
            "total_assets_found": 1,
            "shadow_assets_count": 0,
            "takeover_risks_count": 0,
            "assets": [{"hostname": "example.co.uk", "is_alive": True}],
            "summary": {
                "discovered_subdomains": 1,
                "takeover_vulnerabilities": 0,
                "shadow_environments": 0,
                "status": "HEALTHY",
            },
        }
        with patch(
            "app.api.v1.easm.EASMService.discover_attack_surface",
            new=AsyncMock(return_value=fake_surface),
        ):
            ok = client.post(
                "/api/v1/easm/discover",
                json={"target": "https://example.co.uk"},
                headers=headers,
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["apex_domain"] == "example.co.uk"
            assert body["total_assets_found"] == 1
