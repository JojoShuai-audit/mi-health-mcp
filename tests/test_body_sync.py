import json
from datetime import datetime, timedelta, timezone

import pytest

from mi_health.sync.service import SyncService
from mi_health.xiaomi.client import MiFitnessCloudAdapter

CST = timezone(timedelta(hours=8))


def ts(y, m, d, h=12, mi=0, s=0):
    return int(datetime(y, m, d, h, mi, s, tzinfo=CST).timestamp())


def item(t, **value):
    return {"time": t, "zone_offset": 28800, "value": json.dumps(value)}


def make_adapter(items, quarantine=()):
    a = MiFitnessCloudAdapter(user_id="u1", pass_token="t", region="cn")
    a._connected = True
    a.body_quarantine_dates = frozenset(quarantine)

    async def fake_fetch(key, start, end, region=None):
        return items

    a._fetch_key = fake_fetch
    a.is_connected = lambda: True
    return a


async def collect(a):
    return [r async for r in a.iter_body_measurements("2026-11-01", "2026-11-30")]


@pytest.mark.asyncio
async def test_zero_bmi_and_optional_fields_become_null():
    a = make_adapter(
        [item(ts(2026, 11, 15), weight=70.5, bmi=0.0, body_fat_rate=0, muscle_rate=-1,
              moisture_rate=150, bone_mass="x", visceral_fat=0, basal_metabolism=None)]
    )
    rows = await collect(a)
    assert len(rows) == 1
    r = rows[0]
    assert r.weight_kg == 70.5
    assert r.bmi is None and r.body_fat_pct is None and r.muscle_mass_kg is None
    assert r.water_pct is None and r.bone_mass_kg is None
    assert r.visceral_fat_score is None and r.basal_metabolism_kcal is None
    assert a.skipped_records == []


@pytest.mark.asyncio
async def test_valid_fields_preserved():
    a = make_adapter([item(ts(2026, 11, 15), weight=70.5, bmi=22.1, body_fat_rate=18.2, visceral_fat=7)])
    (r,) = await collect(a)
    assert (r.bmi, r.body_fat_pct, r.visceral_fat_score) == (22.1, 18.2, 7)


@pytest.mark.asyncio
async def test_malformed_record_isolated_and_others_continue():
    items = [
        item(ts(2026, 11, 10), weight=0),  # invalid required weight
        {"time": ts(2026, 11, 11), "zone_offset": 28800, "value": "{not json"},
        item(ts(2026, 11, 12), bmi=20),  # weight missing
        item(ts(2026, 11, 15), weight=70.0, bmi=0.0),
    ]
    a = make_adapter(items)
    rows = await collect(a)
    assert [r.weight_kg for r in rows] == [70.0]
    assert len(a.skipped_records) == 3
    dumped = json.dumps(a.skipped_records)
    assert "70" not in dumped and "not json" not in dumped  # no values leaked


@pytest.mark.asyncio
async def test_quarantined_date_excluded_entire_day():
    items = [
        item(ts(2026, 11, 28, 13, 13, 8), weight=60, bmi=20),
        item(ts(2026, 11, 28, 9, 0, 0), weight=71, bmi=22),
        item(ts(2026, 11, 27, 23, 59, 59), weight=72, bmi=22),
        item(ts(2026, 11, 29, 0, 0, 0), weight=73, bmi=22),
    ]
    a = make_adapter(items, quarantine={"2026-11-28"})
    rows = await collect(a)
    assert sorted(r.weight_kg for r in rows) == [72, 73]
    assert {s["reason"] for s in a.skipped_records} == {"quarantined_date"}
    assert len(a.skipped_records) == 2


@pytest.mark.asyncio
async def test_sync_service_persists_and_records_skips(ctx, monkeypatch):
    settings, db, store = ctx
    items = [
        item(ts(2026, 11, 15), weight=70.5, bmi=0.0),
        item(ts(2026, 11, 16), weight=0),
    ]

    class Fake(MiFitnessCloudAdapter):
        async def connect(self):
            return True

        async def close(self):
            return None

        async def _fetch_key(self, key, start, end, region=None):
            return items if start == "2026-11-12" else []

        def is_connected(self):
            return True

    svc = SyncService(db, store, settings)
    monkeypatch.setattr(svc, "_client", lambda creds: _wrap(Fake, creds, settings))
    res = await svc.sync_type("body_measurements", "2026-11-12", "2026-11-18")
    assert res["status"] == "ok" and res["records"] == 1 and res["skipped"] == 1
    rows = db.query_body("u1", "2026-11-01", "2026-11-30")
    assert len(rows) == 1 and rows[0]["bmi"] is None and rows[0]["weight_kg"] == 70.5
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM skipped_records").fetchone()[0] == 1


def _wrap(cls, creds, settings):
    c = cls(user_id=creds.user_id, pass_token=creds.pass_token, region=creds.region)
    c.body_quarantine_dates = frozenset(settings.body_quarantine_dates)
    return c
