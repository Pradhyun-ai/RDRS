from fastapi.responses import FileResponse, RedirectResponse

from app.api import server


def test_dashboard_home_returns_index_file(tmp_path, monkeypatch):
    # Create a temporary dashboard.
    index_file = tmp_path / "index.html"
    index_file.write_text("<html>RDRS Dashboard</html>")

    monkeypatch.setattr(server, "DASHBOARD_DIR", tmp_path)

    response = server.dashboard_home()

    assert isinstance(response, FileResponse)
    assert response.path == index_file


def test_dashboard_home_handles_missing_index(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "DASHBOARD_DIR", tmp_path)

    response = server.dashboard_home()

    assert response == {
        "application": "RDRS",
        "message": "Dashboard HTML file not found."
    }


def test_dashboard_redirect():
    response = server.dashboard_redirect()

    assert isinstance(response, RedirectResponse)
    assert response.status_code == 307
    assert response.headers["location"] == "/dashboard/"