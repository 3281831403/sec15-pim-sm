"""PIM-SM join processing with RPF checks and assert winner selection."""

from __future__ import annotations

import heapq

ERROR = "invalid pim join"
STAGES = ("topology", "scope", "rpf", "join", "assert")
POLICIES = ("strict", "loose")
DEFAULT_POLICY = "strict"
MODES = ("asm", "ssm")
TREES = ("rpt", "spt")
MAX_ROUTERS = 16
MAX_LINKS = 32
MAX_COST = 100
MAX_DOWNSTREAM = 8
MAX_NAME = 16
MAX_DOMAIN = 253
MAX_DOMAIN_LABELS = 4
MAX_METRIC = 100
MAX_PREFERENCE = 255
SSM_FIRST = 232
ASM_FIRST = 239
INF = 10 ** 6
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if text[0] == "-" or text[-1] == "-":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _domain(value):
    text = _text(value, MAX_DOMAIN)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_DOMAIN_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _ipv4(value, unicast=True):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    first = int(parts[0])
    if unicast and not 1 <= first <= 223:
        raise ValueError(ERROR)
    if not unicast and not 224 <= first <= 239:
        raise ValueError(ERROR)
    return value


def _ip_int(value):
    total = 0
    for part in value.split("."):
        total = total * 256 + int(part)
    return total


def _group_class(group):
    first = int(group.split(".")[0])
    if first == SSM_FIRST:
        return "ssm"
    if first == ASM_FIRST:
        return "asm"
    raise ValueError(ERROR)


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the group ranges."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "modes": list(MODES),
        "trees": list(TREES),
        "max_routers": MAX_ROUTERS,
        "max_cost": MAX_COST,
        "max_downstream": MAX_DOWNSTREAM,
        "ssm_first_octet": SSM_FIRST,
        "asm_first_octet": ASM_FIRST,
    }


def parse_topology(document):
    """Validate one PIM topology document and freeze routers and links."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"domain", "rp", "routers", "links"}:
        raise ValueError(ERROR)
    domain = _domain(document["domain"])
    rp = _ipv4(document["rp"])
    routers = document["routers"]
    if not isinstance(routers, list) or not 1 <= len(routers) <= MAX_ROUTERS:
        raise ValueError(ERROR)
    table = {}
    order = []
    addresses = {}
    for entry in routers:
        if not isinstance(entry, dict) or set(entry) != {"router", "address"}:
            raise ValueError(ERROR)
        name = _name(entry["router"])
        address = _ipv4(entry["address"])
        if name in table:
            raise ValueError(ERROR)
        if address in addresses:
            raise ValueError(ERROR)
        table[name] = {"address": address}
        addresses[address] = name
        order.append(name)
    if rp not in addresses:
        raise ValueError(ERROR)
    links = document["links"]
    if not isinstance(links, list) or not 1 <= len(links) <= MAX_LINKS:
        raise ValueError(ERROR)
    frozen = []
    seen = set()
    for link in links:
        if not isinstance(link, dict) or set(link) != {"from", "to", "cost"}:
            raise ValueError(ERROR)
        head = _name(link["from"])
        tail = _name(link["to"])
        if head not in table or tail not in table or head == tail:
            raise ValueError(ERROR)
        if (head, tail) in seen:
            raise ValueError(ERROR)
        seen.add((head, tail))
        frozen.append({"from": head, "to": tail, "cost": _count(link["cost"], 1, MAX_COST)})
    return {
        "domain": domain,
        "rp": rp,
        "routers": {name: dict(table[name]) for name in order},
        "order": list(order),
        "links": list(frozen),
        "by_address": dict(addresses),
    }


def _adjacency(state):
    table = {name: [] for name in state["order"]}
    for link in state["links"]:
        table[link["from"]].append((link["to"], link["cost"]))
        table[link["to"]].append((link["from"], link["cost"]))
    return table


def _distances(state, destination):
    adjacency = _adjacency(state)
    distance = {name: INF for name in state["order"]}
    distance[destination] = 0
    queue = [(0, destination)]
    while queue:
        cost, node = heapq.heappop(queue)
        if cost > distance[node]:
            continue
        for peer, step in adjacency[node]:
            total = cost + step
            if total < distance[peer]:
                distance[peer] = total
                heapq.heappush(queue, (total, peer))
    return distance


def rpf_neighbor(state, router, destination):
    """Pick the reverse-path neighbour toward one address on the shortest cost."""
    if not isinstance(state, dict) or router not in state.get("routers", {}):
        raise ValueError(ERROR)
    address = _ipv4(destination)
    if address not in state["by_address"]:
        raise ValueError(ERROR)
    target = state["by_address"][address]
    if router == target:
        return {"neighbor": "", "address": "", "cost": 0}
    distance = _distances(state, target)
    best = None
    for peer, step in _adjacency(state)[router]:
        if distance[peer] >= INF:
            continue
        candidate = (distance[peer] + step, _ip_int(state["routers"][peer]["address"]), peer)
        if best is None or candidate < best:
            best = candidate
    if best is None:
        raise ValueError(ERROR)
    return {
        "neighbor": best[2],
        "address": state["routers"][best[2]]["address"],
        "cost": best[0],
    }


def build_entry(state, request):
    """Build the (*,G) or (S,G) entry implied by one join request."""
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"router", "group", "source", "downstream", "switchover"}:
        raise ValueError(ERROR)
    router = _name(request["router"])
    if router not in state["routers"]:
        raise ValueError(ERROR)
    group = _ipv4(request["group"], unicast=False)
    group_family = _group_class(group)
    source = request["source"]
    if not isinstance(source, str):
        raise ValueError(ERROR)
    if source:
        source = _ipv4(source)
    downstream = request["downstream"]
    if not isinstance(downstream, list) or len(downstream) > MAX_DOWNSTREAM:
        raise ValueError(ERROR)
    oil = [_name(item) for item in downstream]
    if len(set(oil)) != len(oil) or router in oil:
        raise ValueError(ERROR)
    for item in oil:
        if item not in state["routers"]:
            raise ValueError(ERROR)
    switchover = request["switchover"]
    if not isinstance(switchover, bool):
        raise ValueError(ERROR)
    mode = "ssm" if source else "asm"
    result = {
        "fault": "",
        "router": router,
        "group": group,
        "source": source,
        "mode": mode,
        "tree": "rpt",
        "rpf": "",
        "rpf_address": "",
        "rpf_cost": 0,
        "oil": list(oil),
    }
    if (source and group_family != "ssm") or (not source and group_family != "asm"):
        return dict(result, fault="scope")
    if source and source not in state["by_address"]:
        return dict(result, fault="rpf")
    try:
        to_rp = rpf_neighbor(state, router, state["rp"])
        to_source = rpf_neighbor(state, router, source) if source else None
    except (ValueError, TypeError):
        return dict(result, fault="rpf")
    tree = "spt" if (source and switchover) else "rpt"
    result["tree"] = tree
    active = to_source if tree == "spt" else to_rp
    if active is None:
        return dict(result, fault="rpf")
    result["rpf"] = active["neighbor"]
    result["rpf_address"] = active["address"]
    result["rpf_cost"] = active["cost"]
    if active["neighbor"] and active["neighbor"] in oil:
        return dict(result, fault="assert")
    return result


def check_assert(state, request):
    """Pick the assert winner among routers claiming one (S,G) on a link."""
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"group", "claimants"}:
        raise ValueError(ERROR)
    group = _ipv4(request["group"], unicast=False)
    _group_class(group)
    claimants = request["claimants"]
    if not isinstance(claimants, list) or not 2 <= len(claimants) <= 4:
        raise ValueError(ERROR)
    ranked = []
    seen = set()
    for entry in claimants:
        if not isinstance(entry, dict) or set(entry) != {"router", "metric", "preference"}:
            raise ValueError(ERROR)
        router = _name(entry["router"])
        if router not in state["routers"] or router in seen:
            raise ValueError(ERROR)
        seen.add(router)
        metric = _count(entry["metric"], 0, MAX_METRIC)
        preference = _count(entry["preference"], 0, MAX_PREFERENCE)
        address = state["routers"][router]["address"]
        key = (-preference, metric, -_ip_int(address))
        ranked.append(key + (router,))
    ranked.sort()
    winner = ranked[0]
    return {
        "winner": winner[3],
        "losers": [item[3] for item in ranked[1:]],
        "preference": -winner[0],
        "metric": winner[1],
        "address": state["routers"][winner[3]]["address"],
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "router": "",
        "group": "",
        "source": "",
        "mode": "",
        "tree": "",
        "rpf": "",
        "rpf_address": "",
        "rpf_cost": 0,
        "oil": [],
        "policy": "",
    }


def run_join(document, request, policy=DEFAULT_POLICY):
    """Walk topology, scope, rpf, join and assert for one join request."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_topology(document)
    except (ValueError, TypeError):
        return _reject("topology", "topology_document")
    info = build_entry(state, request)
    if info["fault"] == "scope":
        return _reject("scope", "group_scope")
    if info["fault"] == "rpf":
        return _reject("rpf", "rpf_unreachable")
    if policy == "strict" and info["mode"] == "ssm" and info["tree"] == "rpt":
        return _reject("join", "spt_required")
    if info["fault"] == "assert":
        return _reject("assert", "split_horizon")
    return {
        "state": "joined",
        "stage": "assert",
        "reason": "rpt_kept"
        if policy == "loose" and info["mode"] == "ssm" and info["tree"] == "rpt"
        else "",
        "stages": list(STAGES),
        "router": info["router"],
        "group": info["group"],
        "source": info["source"],
        "mode": info["mode"],
        "tree": info["tree"],
        "rpf": info["rpf"],
        "rpf_address": info["rpf_address"],
        "rpf_cost": info["rpf_cost"],
        "oil": list(info["oil"]),
        "policy": policy,
    }