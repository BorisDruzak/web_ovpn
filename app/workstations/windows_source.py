"""Read-only source provenance for an exact inventory PC binding."""

from datetime import datetime, timedelta, timezone
import re
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from ..inventory.endpoint import SOURCE, endpoint_profile_freshness
from ..inventory.models import (
    InventoryAsset, InventoryAssetType, InventoryEndpointState, InventoryExternalBinding,
    InventoryExternalBindingStatus as Status, InventoryNetctlBinding, InventoryObservation,
    InventoryObservationSource, InventoryPCDetails,
)
from ..inventory.network_freshness import MAX_AGE as NETCTL_MAX_AGE


def _uuid(value):
    try:
        return str(UUID(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def _utc(value):
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _timestamp(value):
    value = _utc(value)
    return value.isoformat() if value is not None else None


def _text(value):
    return value if isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable() else None


def _endpoint(db, asset_id, card, now):
    if card.get('identity_state') == 'ambiguous':
        return {'status': 'binding_conflict'}
    bindings = db.scalars(select(InventoryExternalBinding).where(
        InventoryExternalBinding.asset_id == asset_id,
        InventoryExternalBinding.source == SOURCE,
        InventoryExternalBinding.status == Status.CONFIRMED,
        InventoryExternalBinding.ended_at.is_(None),
    ).limit(2)).all()
    if not bindings:
        return {'status': 'binding_missing'}
    if len(bindings) != 1 or not (device_id := _uuid(bindings[0].external_id)):
        return {'status': 'binding_conflict'}
    binding = bindings[0]
    reconciled = card.get('endpoint')
    if isinstance(reconciled, dict) and reconciled.get('state') == 'confirmed' and _uuid(reconciled.get('device_id')) != device_id:
        return {'status': 'binding_conflict'}
    result = {
        'status': 'missing_observation',
        'origin': 'endpoint_platform',
        'profile': 'inventory_v1',
        'device_id': device_id,
        'binding_id': binding.id,
        'binding_method': binding.binding_method,
        'binding_verified_at': _timestamp(binding.last_verified_at),
    }
    cached = db.get(InventoryEndpointState, binding.id)
    if cached is None:
        return result
    if (cached.asset_id, cached.endpoint_device_id) != (asset_id, device_id):
        return {'status': 'binding_conflict'}
    freshness = endpoint_profile_freshness(cached, now).get('inventory_v1', {}) if isinstance(cached.safe_context_json, dict) else {}
    result.update({key: freshness.get(key) for key in ('last_checked_at', 'last_success_at')})
    if not cached.inventory_snapshot_id:
        return result
    observation = db.scalar(select(InventoryObservation).where(
        InventoryObservation.asset_id == asset_id,
        InventoryObservation.binding_id == binding.id,
        InventoryObservation.endpoint_device_id == device_id,
        InventoryObservation.source == InventoryObservationSource.ENDPOINT,
        InventoryObservation.profile == 'inventory_v1',
        InventoryObservation.snapshot_id == cached.inventory_snapshot_id,
    ).order_by(InventoryObservation.collected_at.desc(), InventoryObservation.observed_at.desc(),
               InventoryObservation.id.desc()).limit(1))
    if observation is None or not isinstance(observation.data_json, dict):
        return result
    os = observation.data_json
    edition, build = _text(os.get('os_edition')), _text(os.get('os_build'))
    missing = []
    if not edition or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', edition):
        missing.append('os_edition')
    if not build or not re.fullmatch(r'[0-9]{4,6}\.[0-9]{1,8}', build):
        missing.append('full_build')
    status = freshness.get('status', 'stale')
    collected_at = _timestamp(observation.collected_at)
    if status == 'fresh':
        if collected_at is None or collected_at != freshness.get('collected_at'):
            status = 'stale'
        elif os.get('os_family') != 'windows':
            status = 'non_windows_or_unknown'
        elif missing:
            status = 'incomplete'
    return {**result, 'status': status, 'snapshot_id': observation.snapshot_id,
        'os_name': _text(os.get('os_name')), 'os_version': _text(os.get('os_version')),
        'os_edition': edition, 'os_build': build, 'missing_exact_fields': missing,
        'collected_at': collected_at, 'cached_at': _timestamp(observation.observed_at)}


def windows_source_status(db, device_key, card, *, now=None):
    """Describe stored facts without triggering collection or endorsing a Windows profile."""
    now = now or datetime.now(timezone.utc)
    try:
        # A savepoint keeps the optional projection isolated, and pins one
        # physical SQLite view across the binding, snapshot and observations.
        with db.begin_nested():
            return _source_projection(db, device_key, card, now)
    except SQLAlchemyError:
        return {'status': 'source_projection_unavailable'}


def _source_projection(db, device_key, card, now):
    result = {
        'endpoint': {'status': 'inventory_card_missing'},
        'manual': {'status': 'missing'},
        'netctl': {'status': 'missing'},
        'independent': {'status': 'unavailable', 'reason': 'no_independent_windows_observation'},
    }
    asset_id = _uuid(card.get('inventory_asset_id'))
    if not asset_id or (device_key.startswith('inventory:') and device_key != f'inventory:{asset_id}'):
        return result
    if card.get('identity_state') == 'ambiguous' and device_key != f'inventory:{asset_id}':
        result['endpoint'] = {'status': 'binding_conflict'}
        return result
    asset = db.get(InventoryAsset, asset_id)
    if asset is None or asset.deleted_at is not None or asset.asset_type != InventoryAssetType.PC:
        return result
    result['inventory_asset_id'] = asset_id
    result['endpoint'] = _endpoint(db, asset_id, card, now)
    details = db.get(InventoryPCDetails, asset_id)
    if details and (details.os_name or details.os_version):
        result['manual'] = {'status': 'recorded', 'origin': 'inventory_card',
            'os_name': _text(details.os_name), 'os_version': _text(details.os_version),
            'card_verified_at': _timestamp(asset.last_verified_at)}
    count, last_seen = db.execute(select(func.count(), func.max(InventoryNetctlBinding.observed_at)).where(
        InventoryNetctlBinding.asset_id == asset_id,
        InventoryNetctlBinding.status == Status.CONFIRMED,
        InventoryNetctlBinding.ended_at.is_(None),
    )).one()
    if count:
        last_seen = _utc(last_seen)
        status = 'missing_observation' if last_seen is None else (
            'fresh' if timedelta(0) <= now - last_seen <= NETCTL_MAX_AGE else 'stale')
        result['netctl'] = {'status': status, 'origin': 'netctl', 'confirmed_links': count,
                            'observed_at': _timestamp(last_seen)}
    return result
