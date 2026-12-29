from copy import deepcopy

import pytest

from app.infrastructure_monitoring import apply_monitoring, audit, observed_router


def test_mac_requires_unique_fresh_address_and_matching_identity():
    host = {"ip": "192.0.2.1", "hostname": "test"}
    macs = {"a": [host]}
    assert observed_router("Test", {"a"}, macs, {host["ip"]: {"a"}}) == host
    assert not observed_router("other", {"a"}, macs, {host["ip"]: {"a"}})
    assert not observed_router("test", {"a"}, macs, {host["ip"]: {"a", "b"}})
    assert not observed_router("test", {"a"}, macs, {})


def inventory():
    graph = dict(snapshotAt="test", links=[], nodes=[
        dict(id="server", name="host", kind="Виртуальная машина", vmid=9, aliases=["old"]),
        dict(id="other", name="another", kind="Сервер"),
    ])
    spec = dict(nodes=[dict(id="service", name="Example", kind="Сервис")],
                links=[["server", "service"]],
                objects=[dict(id="server", name="host", kind="Виртуальная машина", vmid=9,
                              hostid="121", label="Host 9", sources=["host"]),
                         dict(id="service", label="Example", independent=True)],
                rules=[["121", "11", "service", "Check"]],
                titles=[], interfaces=[], events=[])
    return graph, spec


def test_catalog_and_inventory_audit():
    graph, spec = inventory()
    baseline = deepcopy(spec)
    apply_monitoring(graph, spec)
    assert graph["monitoringAudit"] == dict(matched=1, expected=1, issues=[])
    assert spec == baseline
    assert graph["nodes"][0]["aliases"] == ["old", "Host 9"]
    assert graph["links"][0]["b"] == "service"
    assert graph["monitoring"]["rules"] == [["121", "11", "Example", "Check"]]
    report = audit(graph, [{"id": 122}, {"id": 122}])
    assert report["unmatched"] == report["duplicates"] == ["122"]
    assert report["absent"] == ["121"]
    with pytest.raises(ValueError):
        audit(graph, [{"id": "test"}])


@pytest.mark.parametrize("reason", ["missing", "vmid", "alias", "duplicate", "changed"])
def test_conflicts_excluded(reason):
    graph, spec = inventory()
    if reason == "missing":
        graph["nodes"].pop(0)
    elif reason == "vmid":
        graph["nodes"][0]["vmid"] = 99
    elif reason == "alias":
        graph["nodes"][1]["aliases"] = ["HOST 9"]
    elif reason == "changed":
        graph["nodes"][0]["name"] = "replacement"
    else:
        spec["objects"].append(dict(id="other", hostid="121", label="another"))
    apply_monitoring(graph, spec)
    assert graph["monitoringAudit"]["issues"]
    assert not graph["monitoring"]["hosts"]
    assert not graph["monitoring"]["rules"]


def test_new_guest_must_not_shadow_existing_guest():
    g, spec = inventory()
    spec["nodes"][0]["vmid"] = 9
    apply_monitoring(g, spec)
    assert not g["links"]
    assert "node:service" in g["monitoringAudit"]["issues"]
    assert not g["monitoring"]["rules"]


def test_catalog_is_optional():
    g, _ = inventory()
    expected = deepcopy(g)
    apply_monitoring(g, None)
    assert g == expected

def test_separate_guest_and_collision_report():
    graph, spec = inventory()
    spec["nodes"][0].update(vmid=12, kind="Виртуальная машина")
    spec["links"] = [["server", "service", "Размещение ВМ"]]
    spec["objects"][0]["display"] = "Example host"
    spec["objects"][1].update(hostid="122", sources=["host"])
    apply_monitoring(graph, spec)
    assert graph["nodes"][-1]["pveHost"] == "server"
    assert graph["monitoring"]["separate"] == ["Example"]
    assert "host" not in graph["monitoring"]["sources"]
    assert graph["monitoringAudit"]["issues"] == ["source:service"]


def test_overflow_and_duplicate_trigger_keys():
    graph, spec = inventory()
    spec["rules"] *= 2
    apply_monitoring(graph, spec)
    assert not graph["monitoring"]["rules"]
    graph, spec = inventory()
    graph["nodes"][0]["aliases"] = [str(n) for n in range(8)]
    apply_monitoring(graph, spec)
    assert "aliases:server" in graph["monitoringAudit"]["issues"]
    assert graph["links"] == []
