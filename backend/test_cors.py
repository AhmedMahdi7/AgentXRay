
from fastapi.testclient import TestClient

from main import create_app, allowed_origins

app = create_app(recover_jobs=False)


def test_cors_allowed_origin():
    with TestClient(app) as client:
        origin = allowed_origins[0]

        response = client.get(
            "/health",
            headers={"Origin": origin}
        )

        assert response.status_code == 200
        assert response.headers[
            "access-control-allow-origin"
        ] == origin


def test_cors_disallowed_origin():
    with TestClient(app) as client:
        response = client.get(
            "/health",
            headers={"Origin": "https://untrusted.example"}
        )

        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers


def test_cors_preflight_allowed():
    with TestClient(app) as client:
        origin = allowed_origins[0]

        response = client.options(
            "/analysis-jobs",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type"
            }
        )

        assert response.status_code == 200
        assert response.headers[
            "access-control-allow-origin"
        ] == origin


def test_cors_preflight_disallowed():
    with TestClient(app) as client:
        response = client.options(
            "/analysis-jobs",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "POST"
            }
        )

        assert response.status_code == 400
        assert "access-control-allow-origin" not in response.headers
