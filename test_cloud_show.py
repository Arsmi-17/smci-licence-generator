"""The cloud-show routes.

Two things are worth testing here and nothing else is. First, the asset route
must not serve files from outside its own folder - it is the only route in
this app that takes a path from the caller. Second, the calibration route
must always answer, because a deployed licence-generator has no SMCI
config.json to read and a designer with no calibration cannot work at all.

Run with:  py -3.13 -m pytest test_cloud_show.py -q
"""
import json
import os

import pytest
from fastapi.testclient import TestClient

import app


@pytest.fixture
def client():
    return TestClient(app.app)


class TestThePage:

    def test_the_page_is_served(self, client):
        resp = client.get("/cloud-show")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]

    def test_it_is_never_cached_so_a_deploy_is_seen_at_once(self, client):
        resp = client.get("/cloud-show")
        assert resp.headers["cache-control"] == "no-store"

    def test_the_existing_template_editor_is_untouched(self, client):
        assert client.get("/template").status_code == 200


class TestTheAssetRoute:

    def test_a_real_asset_is_served(self, client):
        resp = client.get("/cloud-show/default-calibration.json")
        assert resp.status_code == 200

    def test_a_nested_asset_is_served(self, client):
        resp = client.get("/cloud-show/shared/show/timing.js")
        assert resp.status_code == 200
        assert "timeMove" in resp.text

    def test_a_missing_asset_is_a_404_not_a_crash(self, client):
        assert client.get("/cloud-show/nope.js").status_code == 404

    @pytest.mark.parametrize("path", [
        "../app.py",
        "../../smci/config/json/config.json",
        "shared/../../app.py",
        "....//app.py",
    ])
    def test_it_refuses_to_leave_its_own_folder(self, client, path):
        resp = client.get("/cloud-show/" + path)
        assert resp.status_code == 404
        assert "SUPABASE" not in resp.text


class TestCalibration:

    def test_it_answers_even_with_no_smci_config_anywhere(self, client, monkeypatch):
        monkeypatch.setattr(app, "SMCI_CONFIG_PATH", "/nowhere/config.json")
        resp = client.get("/api/cloud-show/calibration")
        assert resp.status_code == 200
        body = resp.json()
        assert body["verified"] is False
        assert body["source"] == "default"
        assert body["movement_samples"]

    def test_a_local_smci_install_is_preferred_and_marked_verified(
            self, client, monkeypatch, tmp_path):
        config = tmp_path / "config.json"
        config.write_text(json.dumps({"template_simulation_speed_test": {
            "movement_velocity": 150000, "movement_distance": 1.0,
            "movement_duration": 7.842, "movement_accel": 75000,
            "movement_decel": 75000,
            "movement_samples": [{"distance": 1.0, "duration": 7.842,
                                  "velocity": 150000, "accel": 75000,
                                  "decel": 75000}]}}), encoding="utf-8")
        monkeypatch.setattr(app, "SMCI_CONFIG_PATH", str(config))
        body = client.get("/api/cloud-show/calibration").json()
        assert body["verified"] is True
        assert body["source"] == "smci"
        assert body["movement_samples"][0]["duration"] == 7.842

    def test_a_config_with_no_usable_samples_falls_back_to_the_default(
            self, client, monkeypatch, tmp_path):
        config = tmp_path / "config.json"
        config.write_text(json.dumps(
            {"template_simulation_speed_test": {"movement_samples": []}}),
            encoding="utf-8")
        monkeypatch.setattr(app, "SMCI_CONFIG_PATH", str(config))
        body = client.get("/api/cloud-show/calibration").json()
        assert body["verified"] is False
        assert body["source"] == "default"

    def test_a_corrupt_config_falls_back_rather_than_erroring(
            self, client, monkeypatch, tmp_path):
        config = tmp_path / "config.json"
        config.write_text("{ not json", encoding="utf-8")
        monkeypatch.setattr(app, "SMCI_CONFIG_PATH", str(config))
        resp = client.get("/api/cloud-show/calibration")
        assert resp.status_code == 200
        assert resp.json()["source"] == "default"

    def test_the_default_says_when_it_was_measured(self, client, monkeypatch):
        monkeypatch.setattr(app, "SMCI_CONFIG_PATH", "/nowhere/config.json")
        body = client.get("/api/cloud-show/calibration").json()
        assert body["captured_at"]
        assert body["rig_name"]

    def test_it_is_never_cached(self, client):
        resp = client.get("/api/cloud-show/calibration")
        assert resp.headers["cache-control"] == "no-store"
