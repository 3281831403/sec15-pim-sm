"""Public smoke tests for the PIM-SM join exercise."""

from __future__ import annotations

import pytest

from pimsm import (
    MODES,
    POLICIES,
    STAGES,
    TREES,
    build_entry,
    check_assert,
    parse_topology,
    profile,
    rpf_neighbor,
    run_join,
)

RP = "10.0.0.4"
ROUTERS = [
    {"router": "r1", "address": "10.0.0.1"},
    {"router": "r2", "address": "10.0.0.2"},
    {"router": "r3", "address": "10.0.0.3"},
    {"router": "r4", "address": RP},
]
LINKS = [
    {"from": "r1", "to": "r2", "cost": 5},
    {"from": "r1", "to": "r3", "cost": 5},
    {"from": "r1", "to": "r4", "cost": 9},
    {"from": "r2", "to": "r4", "cost": 1},
    {"from": "r3", "to": "r4", "cost": 1},
]


def topology(routers=None, links=None, rp=RP, domain="pim.lab.example"):
    return {
        "domain": domain,
        "rp": rp,
        "routers": list(ROUTERS if routers is None else routers),
        "links": list(LINKS if links is None else links),
    }


def join(group="239.1.1.1", source="", downstream=("r3",), switchover=False, router="r1"):
    return {
        "router": router,
        "group": group,
        "source": source,
        "downstream": list(downstream),
        "switchover": switchover,
    }


def pair(address, other=RP):
    return topology(
        routers=[{"router": "r1", "address": address}, {"router": "r4", "address": other}],
        links=[{"from": "r1", "to": "r4", "cost": 3}],
    )


def test_topology_bounds_and_addresses():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["modes"] == list(MODES)
    assert prof["trees"] == list(TREES)
    assert prof["ssm_first_octet"] == 232 and prof["asm_first_octet"] == 239
    state = parse_topology(topology())
    assert state["rp"] == RP and state["order"] == ["r1", "r2", "r3", "r4"]
    assert state["by_address"]["10.0.0.3"] == "r3"
    for bad in (
        topology(rp="10.0.0.9"),
        pair("10.0.0.1", "10.0.0.1"),
        pair("10.0.00.1"),
        pair("10.0.0"),
        pair("10.0.0.256"),
        topology(links=[{"from": "r1", "to": "r2", "cost": 0}]),
        topology(links=[{"from": "r1", "to": "r1", "cost": 3}]),
        topology(links=[{"from": "r1", "to": "r9", "cost": 3}]),
        topology(links=[{"from": "r1", "to": "r2", "cost": 5},
                        {"from": "r1", "to": "r2", "cost": 6}]),
        dict(topology(), extra=1),
        topology(domain="PIM.lab.example"),
    ):
        with pytest.raises(ValueError):
            parse_topology(bad)


def test_rpf_prefers_lowest_cost_then_lowest_address():
    state = parse_topology(topology())
    first = rpf_neighbor(state, "r1", RP)
    assert first["neighbor"] == "r2" and first["address"] == "10.0.0.2"
    assert first["cost"] == 6
    assert rpf_neighbor(state, "r2", RP) == {"neighbor": "r4", "address": RP, "cost": 1}
    assert rpf_neighbor(state, "r4", RP) == {"neighbor": "", "address": "", "cost": 0}
    toward_source = rpf_neighbor(state, "r1", "10.0.0.3")
    assert toward_source["neighbor"] == "r3" and toward_source["cost"] == 5
    with pytest.raises(ValueError):
        rpf_neighbor(state, "r1", "10.0.0.9")
    with pytest.raises(ValueError):
        rpf_neighbor(state, "r9", RP)


def test_entry_keeps_group_family_and_tree_choice():
    state = parse_topology(topology())
    shared = build_entry(state, join())
    assert shared["fault"] == "" and shared["mode"] == "asm"
    assert shared["tree"] == "rpt" and shared["rpf"] == "r2" and shared["rpf_cost"] == 6
    assert shared["oil"] == ["r3"] and shared["source"] == ""
    sourced = build_entry(state, join(group="232.1.1.1", source="10.0.0.3", switchover=True,
                                     downstream=("r2",)))
    assert sourced["fault"] == "" and sourced["mode"] == "ssm" and sourced["tree"] == "spt"
    assert sourced["rpf"] == "r3" and sourced["rpf_cost"] == 5
    rpt = build_entry(state, join(group="232.1.1.1", source="10.0.0.3", switchover=False))
    assert rpt["tree"] == "rpt" and rpt["rpf"] == "r2"
    assert build_entry(state, join(group="239.2.2.2", source="10.0.0.3"))["fault"] == "scope"
    with pytest.raises(ValueError):
        build_entry(state, join(group="233.1.1.1"))
    with pytest.raises(ValueError):
        build_entry(state, join(group="239.1.1.1", downstream=("r1",)))
    with pytest.raises(ValueError):
        build_entry(state, join(group="239.1.1.1", downstream=("r9",)))


def test_policy_decides_shared_tree_acceptance():
    document = topology()
    strict = run_join(document, join(group="232.1.1.1", source="10.0.0.3", switchover=False))
    assert strict["state"] == "rejected" and strict["stage"] == "join"
    assert strict["reason"] == "spt_required" and strict["stages"] == list(STAGES[:4])
    loose = run_join(
        document, join(group="232.1.1.1", source="10.0.0.3", switchover=False), policy="loose"
    )
    assert loose["state"] == "joined" and loose["reason"] == "rpt_kept"
    assert loose["tree"] == "rpt" and loose["policy"] == "loose"
    plain = run_join(document, join())
    assert plain["state"] == "joined" and plain["tree"] == "rpt" and plain["mode"] == "asm"
    with pytest.raises(ValueError):
        run_join(document, join(), policy="open")


def test_assert_ranks_preference_then_metric_then_address():
    state = parse_topology(topology())
    preferred = check_assert(state, {
        "group": "239.1.1.1",
        "claimants": [
            {"router": "r2", "metric": 10, "preference": 200},
            {"router": "r3", "metric": 1, "preference": 100},
        ],
    })
    assert preferred["winner"] == "r2" and preferred["preference"] == 200
    tied = check_assert(state, {
        "group": "239.1.1.1",
        "claimants": [
            {"router": "r2", "metric": 7, "preference": 50},
            {"router": "r3", "metric": 7, "preference": 50},
        ],
    })
    assert tied["winner"] == "r3" and tied["losers"] == ["r2"]
    assert tied["address"] == "10.0.0.3"
    looped = run_join(topology(), join(downstream=("r2",)))
    assert looped["state"] == "rejected" and looped["stage"] == "assert"
    assert looped["reason"] == "split_horizon" and looped["stages"] == list(STAGES)
    assert looped["router"] == "" and looped["group"] == "" and looped["oil"] == []
    assert looped["rpf"] == "" and looped["rpf_cost"] == 0 and looped["policy"] == ""
    with pytest.raises(ValueError):
        check_assert(state, {"group": "239.1.1.1", "claimants": [{"router": "r2", "metric": 1,
                                                                  "preference": 1}]})
    with pytest.raises(ValueError):
        check_assert(state, {"group": "239.1.1.1", "claimants": [
            {"router": "r2", "metric": 1, "preference": 1},
            {"router": "r2", "metric": 2, "preference": 2},
        ]})