from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.inventory.models import (
    InventoryAsset, InventoryAssetType, InventoryEndpointState, InventoryExternalBinding,
    InventoryExternalBindingStatus as Status, InventoryNetctlBinding, InventoryObservation,
    InventoryObservationSource, InventoryPCDetails,
)
from app.workstations.models import SourceSnapshot
from tests.test_inventory_web import _client


@pytest.mark.parametrize(('case', 'expected'), [
    ('fresh', 'fresh'), ('partial', 'incomplete'), ('stale', 'stale'),
    ('unavailable', 'unavailable'), ('foreign', 'binding_conflict'),
    ('ambiguous', 'binding_conflict'), ('missing', 'binding_missing'), ('crossed_record', 'missing_observation'),
])
def test_detail_reads_only_exact_saved_windows_observations(tmp_path, monkeypatch, case, expected):
    from app.db import get_sessionmaker
    client, _ = _client(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    collected_at = now - timedelta(days=1) if case == 'stale' else now - timedelta(minutes=1)
    asset_id, device_id, binding_id, snapshot_id = (str(uuid4()) for _ in range(4))
    key = f'inventory:{asset_id}'
    with get_sessionmaker()() as db:
        db.add(InventoryAsset(id=asset_id, asset_type=InventoryAssetType.PC,
                              assigned_person_name='Never return this in source projection'))
        db.flush()
        db.add(InventoryPCDetails(asset_id=asset_id, os_name='Windows', os_version='10'))
        db.add(InventoryNetctlBinding(asset_id=asset_id, network_key='mac:02:00:00:00:00:01',
                                       status=Status.CONFIRMED, created_by='fixture', observed_at=now))
        db.add(SourceSnapshot(source='reconciliation', generation='fixture', batch_id=str(uuid4()),
            observed_at=now, data_json={'devices': [{
                'device_key': key, 'inventory_asset_id': asset_id,
                'identity_state': 'ambiguous' if case == 'ambiguous' else 'observed',
                'endpoint': {'state': 'confirmed', 'device_id': str(uuid4()) if case == 'foreign' else device_id},
            }]}))
        if case != 'missing':
            db.add(InventoryExternalBinding(id=binding_id, asset_id=asset_id,
                external_id=device_id, status=Status.CONFIRMED, binding_method='mac_exact',
                confidence=100, created_by='fixture'))
            db.flush()
            db.add(InventoryEndpointState(binding_id=binding_id, asset_id=asset_id, endpoint_device_id=device_id,
                inventory_snapshot_id=snapshot_id, last_checked_at=now,
                unavailable_since=now if case == 'unavailable' else None, safe_context_json={
                    'profile_status': {'inventory_v1': 'available'},
                    'profile_collected_at': {'inventory_v1': collected_at.isoformat()},
                    'profile_checked_at': {'inventory_v1': now.isoformat()},
                }))
            db.add(InventoryObservation(asset_id=asset_id, binding_id=binding_id,
                source=InventoryObservationSource.ENDPOINT,
                endpoint_device_id=str(uuid4()) if case == 'crossed_record' else device_id,
                profile='inventory_v1', snapshot_id=snapshot_id, collected_at=collected_at,
                data_json={'os_family': 'windows', 'os_name': 'Windows', 'os_version': '10.0.19045.0',
                    'os_build': '19045' if case == 'partial' else '19045.6456',
                    'os_edition': None if case == 'partial' else 'Professional',
                    'current_user': 'must never leak', 'ip': 'must never leak'}))
        db.commit()
    response = client.get('/api/v1/workstations/devices/' + key)
    assert response.status_code == 200, response.text
    result = response.json()['data']['windows_source']
    assert result['endpoint']['status'] == expected
    assert result['manual']['os_version'] == '10'
    assert result['netctl']['confirmed_links'] == 1
    assert result['independent']['status'] == 'unavailable'
    assert 'must never leak' not in str(result) and 'Never return this' not in str(result)
    if case in {'fresh', 'partial', 'stale', 'unavailable'}:
        assert result['endpoint']['collected_at'] == collected_at.isoformat()
        assert result['endpoint']['snapshot_id'] == snapshot_id
        assert result['endpoint']['device_id'] == device_id
    else:
        assert 'os_build' not in result['endpoint']
    if case == 'partial':
        assert result['endpoint']['missing_exact_fields'] == ['os_edition', 'full_build']
