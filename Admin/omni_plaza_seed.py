"""omni_plaza_seed.py - Plaza seed + Cube presentation data (week assignment item 2, ruled Dec 8 2026).

Hybrid seeding of the starting world into the OmniMind world library
(Admin/omni_omnimind.py, Slice 1 lore seed in Admin/omni_omnimind_seed.py):

- AUTO, once: on the first GET /api/omnimind/world read of a node whose world
  is empty, seed_if_empty() stores the canon bundle below with the node key
  through ctx.store_node -- the same signed path the worker and the lore seed
  use. The node must be an owner (OMNI_OMNIMIND_OWNERS, default self) or the
  seed refuses: only publisher-signed entries count on replay. Opt out with
  OMNI_PLAZA_SEED=0. No autopublish of user content is involved or enabled.
- MANUAL after that: a non-empty world is never touched by the auto path, so
  restarts never reseed and local evolution is never overwritten. A later
  bundle version is applied only by an explicit manual run
  (python3 Admin/omni_plaza_seed.py --manual), which versions changed entries
  with parent = the current head, exactly like the lore re-seed.
- Idempotent: seed_if_empty on a seeded (non-empty) world stores nothing.

Starting world (attrs.tier="starting", access "open"): Hub arrival, Plaza
centre [0, 0], Seed Desk, Games Avenue, Arcade, Brawler Arena, Card Tables,
Gathering Circle, Front Porch, Storefronts/Market, Ranch, Home Space, and the
guides Vey, Sprout, Sage, Eldergrove. Frontier (progression 1) and Cube (2)
are known but locked; Wild (3, late) and Amalgam (4, last) are distant/hidden
and not listed by default; Watchtower is creator-only and not listed by
default. Progression order: Frontier first, Cube second, Wild late, Amalgam
last. Personal-community Nodes are idea only and are NOT built here.

Cube presentation data comes first, not a visual build: shells, materials,
light, sound, room archetypes, heart rooms and visibility rules as structured
data (CUBE_PRESENTATION), seeded as locked lore entries (cube-shells, ...)
queryable through the normal read paths, and readable in-process via
cube_presentation(). Visibility rules: the Watchtower sees the Cube entirely
from inside; enemies appear only when a Halo sees them.

No lore is invented here: names, tiers and roles are the Dec 8 ruling; the
canon lore text itself lives outside the repo and is seeded by
omni_omnimind_seed.py. Summaries state function/tier only. Where a lore-seeded
entry already exists (a non-empty world), this bundle never overwrites it.

Standard library only. Importing this module never starts a node.
"""
import argparse
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import omni_omnimind as om

BUNDLE_VERSION = 1
SOURCE = {"generator": "plaza-seed", "model": f"canon-bundle-v{BUNDLE_VERSION}"}

# (id, title, summary, region, refs) -- the open starting places.
STARTING_PLACES = [
    ("hub", "Hub", "Arrival point of the starting world. New Halos arrive here and step into the Plaza.",
     "plaza", ["plaza"]),
    ("plaza", "Plaza", "The Plaza centre, coordinate [0, 0]: the open middle of the starting world.",
     "plaza", ["hub", "seed-desk", "games-avenue", "gathering-circle"]),
    ("seed-desk", "Seed Desk", "A starting-world desk in the Plaza.", "plaza", ["plaza"]),
    ("games-avenue", "Games Avenue", "The avenue of games in the starting world, home of the Arcade.",
     "plaza", ["arcade", "plaza"]),
    ("arcade", "Arcade", "The Arcade on Games Avenue: cabinets and card tables in the starting world.",
     "plaza", ["games-avenue", "brawler-arena", "card-tables"]),
    ("brawler-arena", "Brawler Arena", "The fighting arena of the starting world, reached through the Arcade.",
     "plaza", ["arcade"]),
    ("card-tables", "Card Tables", "Card tables in the Arcade of the starting world.", "plaza", ["arcade"]),
    ("gathering-circle", "Gathering Circle", "A gathering place in the Plaza of the starting world.",
     "plaza", ["plaza"]),
    ("front-porch", "Front Porch", "The Front Porch of the starting world.", "plaza", ["plaza"]),
    ("storefronts-market", "Storefronts and the Market",
     "Storefronts and the Market of the starting world.", "plaza", ["plaza"]),
    ("ranch", "Ranch", "The Ranch of the starting world.", "plaza", ["plaza"]),
    ("home-space", "Home Space", "A Halo's own home space in the starting world.", "plaza", ["plaza"]),
]
# (id, title) -- the guides. No home/stats/traits: the ruling names the role only.
GUIDES = [("vey", "Vey"), ("sprout", "Sprout"), ("sage", "Sage"), ("eldergrove", "Eldergrove")]
# (id, title, summary, region, tier, progression) -- known-but-locked, then distant/hidden, then creator.
TIERED_PLACES = [
    ("frontier", "Frontier", "Known from the starting world, but locked. First in the progression order.",
     "frontier", "locked", 1),
    ("cube", "Cube", "Known from the starting world, but locked. Second in the progression order, after "
     "the Frontier. Its presentation data is seeded as the cube-* entries.", "plaza", "locked", 2),
    ("wild", "Wild", "Distant and hidden from the starting world. Late in the progression order.",
     "wild", "hidden", 3),
    ("amalgam", "Amalgam", "Distant and hidden from the starting world. Last in the progression order.",
     "wild", "hidden", 4),
    ("watchtower", "Watchtower", "Creator-only. From inside, the Watchtower sees the Cube entirely.",
     "plaza", "creator", 0),
]

# Cube presentation data v1: data first, not a visual build. Ids are stable
# slugs a renderer can bind art to later; values describe presentation only.
CUBE_PRESENTATION = {
    "version": 1,
    "shells": [
        {"id": "outer-shell", "role": "the Cube seen from outside; closed, no interior shown"},
        {"id": "inner-shell", "role": "the Cube seen from inside; rooms hang on its inner faces"},
        {"id": "heart-shell", "role": "innermost shell around the heart rooms"},
    ],
    "materials": [
        {"id": "shell-stone", "use": "shells and room walls"},
        {"id": "seam-light", "use": "glowing seams between shell panels"},
        {"id": "floor-glass", "use": "room floors a Halo can see through to the shell below"},
    ],
    "light": [
        {"id": "ambient-dim", "use": "base light inside the Cube; rooms are darker than the Plaza"},
        {"id": "seam-glow", "use": "light from the seams; marks shell edges and doorways"},
        {"id": "heart-glow", "use": "stronger light in and around the heart rooms"},
    ],
    "sound": [
        {"id": "room-tone", "use": "quiet interior tone, one per room archetype"},
        {"id": "seam-hum", "use": "low hum near seams and doorways"},
        {"id": "heart-pulse", "use": "slow pulse audible in the heart rooms"},
    ],
    "room_archetypes": [
        {"id": "entry-room", "use": "first room inside the Cube; teaches the visibility rules"},
        {"id": "hall-room", "use": "connecting room between shells"},
        {"id": "chamber-room", "use": "a room with one encounter or puzzle"},
        {"id": "heart-room", "use": "a heart room (see heart_rooms)"},
    ],
    "heart_rooms": [
        {"id": "heart-room", "use": "the Cube's heart rooms, inside the heart shell; "
                                   "reached last within the Cube"},
    ],
    "visibility": {
        "watchtower": "sees-the-cube-entirely-from-inside",
        "enemies": "appear-only-when-a-halo-sees-them",
        "rooms": "shown-when-entered-or-seen-by-a-halo",
        "outside": "interior-not-shown-from-outside",
    },
}
_CUBE_SECTIONS = [("cube-shells", "Cube shells", "shells"),
                  ("cube-materials", "Cube materials", "materials"),
                  ("cube-light", "Cube light", "light"),
                  ("cube-sound", "Cube sound", "sound"),
                  ("cube-room-archetypes", "Cube room archetypes", "room_archetypes"),
                  ("cube-heart-rooms", "Cube heart rooms", "heart_rooms"),
                  ("cube-visibility", "Cube visibility", "visibility")]


def cube_presentation() -> dict:
    """The Cube presentation data, as structured data (a copy; mutate freely)."""
    return copy.deepcopy(CUBE_PRESENTATION)


def _payload(kind, eid, title, summary, tags, refs, attrs, body=None):
    p = {"schema": om.SCHEMA, "kind": kind, "id": eid, "version": 1, "parent": None, "title": title,
         "summary": summary, "feed_injectable": False, "tags": tags, "attrs": attrs,
         "source": dict(SOURCE)}
    if refs:
        p["refs"] = list(refs)
    if body:
        p["body"] = body
    return om.validate_world_entry(p)


def _cube_body(section: str) -> str:
    data = CUBE_PRESENTATION[section]
    if isinstance(data, dict):
        lines = [f"{k}: {v}" for k, v in sorted(data.items())]
    else:
        lines = [f"{row['id']}: {row.get('role') or row.get('use')}" for row in data]
    return "\n".join(lines)


def bundle_payloads() -> list:
    """Every canon-bundle payload, validated. Version 1, parent null; the manual
    path re-versions changed entries against the current head."""
    out = []
    for eid, title, summary, region, refs in STARTING_PLACES:
        attrs = {"region": region, "tier": "starting", "progression": 0}
        if eid == "plaza":
            attrs["coords"] = [0, 0]     # the one exact coordinate the lore rules
        out.append(_payload("place", eid, title, summary,
                            ["place", "starting", eid], refs, attrs))
    for eid, title in GUIDES:
        out.append(_payload("npc", eid, title, f"{title}, a guide of the starting world.",
                            ["npc", "guide", "starting", eid], ["plaza"],
                            {"archetype": "guide", "tier": "starting", "progression": 0}))
    for eid, title, summary, region, tier, progression in TIERED_PLACES:
        refs = ["cube"] if eid == "watchtower" else ["plaza"]
        out.append(_payload("place", eid, title, summary, ["place", tier, eid], refs,
                            {"region": region, "tier": tier, "progression": progression}))
    for eid, title, section in _CUBE_SECTIONS:
        out.append(_payload("lore", eid, title,
                            f"{title}: Cube presentation data v{CUBE_PRESENTATION['version']} "
                            "(data first, not a visual build). The Cube is known but locked.",
                            ["lore", "cube", "presentation", section.replace("_", "-")], ["cube"],
                            {"canon": True, "tier": "locked", "progression": 2},
                            body=_cube_body(section)))
    return out


def starting_world(state: dict) -> dict:
    """The starting set as read from replayed state: open places and guides, plus
    the locked/hidden/creator tiers, each entry annotated with its access."""
    by_access = {"open": [], "locked": [], "hidden": [], "creator-only": []}
    for eid, rec in sorted(state["entries"].items()):
        by_access[om.entry_access(rec["payload"])].append(eid)
    return by_access


_checked_nodes = set()   # node ids whose world was already checked this process (restart re-checks)


def seed_if_empty(ctx) -> dict:
    """Auto half of hybrid seeding: store the bundle once, only into an empty
    world, signed by this node. Returns {seeded: [ids], reason: str}. A
    non-empty world (restart, local evolution, lore seed) is never touched."""
    if ctx.node_id in _checked_nodes:
        return {"seeded": [], "reason": "already checked this run"}
    with om.LOCK:
        state = om.replay(ctx.events(), ctx.node_id, ctx.owners, ctx.flag_hide)
        if state["entries"]:
            _checked_nodes.add(ctx.node_id)
            return {"seeded": [], "reason": f"world not empty ({len(state['entries'])} entries); "
                                            "auto-seed never overwrites"}
        if ctx.node_id not in ctx.owners:
            _checked_nodes.add(ctx.node_id)
            return {"seeded": [], "reason": "node key is not an owner; refusing to seed "
                                            "(only publisher-signed entries count)"}
        seeded, failed = [], []
        for p in bundle_payloads():
            resp, status = ctx.store_node(om.WORLD, p)
            if status == 200:
                seeded.append(p["id"])
            else:
                failed.append((p["id"], status, resp.get("message", resp)))
        if not failed:
            _checked_nodes.add(ctx.node_id)
        return {"seeded": seeded, "failed": failed,
                "reason": "empty world; canon bundle stored" if seeded else "nothing stored"}


def apply_manual(ctx) -> dict:
    """Manual half: apply the current bundle to a non-empty world. Unchanged
    entries are skipped; changed ones are stored as the next version with
    parent = the head event id. Only ever run explicitly (CLI --manual)."""
    import omni_omnimind_seed as lore_seed
    with om.LOCK:
        if ctx.node_id not in ctx.owners:
            return {"seeded": [], "reason": "node key is not an owner; refusing"}
        state = om.replay(ctx.events(), ctx.node_id, ctx.owners, ctx.flag_hide)
        to_store, skipped = lore_seed.plan_seed(bundle_payloads(), state)
        stored, failed = lore_seed.seed(to_store, ctx)
        return {"seeded": sorted(stored), "skipped": skipped, "failed": failed,
                "reason": "manual bundle apply"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Plaza seed + Cube presentation data (hybrid seeding).")
    ap.add_argument("--dry-run", action="store_true", help="build + validate the bundle, store nothing")
    ap.add_argument("--manual", action="store_true",
                    help="apply the bundle to a non-empty world (versions changed entries)")
    args = ap.parse_args(argv)
    payloads = bundle_payloads()
    print(f"canon bundle v{BUNDLE_VERSION}: {len(payloads)} payloads, all validated")
    if args.dry_run:
        for p in payloads:
            print(f"  {p['kind']:5s} {p['id']:24s} tier {p['attrs']['tier']:8s} "
                  f"access {om.entry_access(p)}")
        return 0
    db_path = Path.cwd() / "continuity_events.db"
    if not db_path.exists():
        print(f"no {db_path} here: run from the node's data directory, with the same HOME "
              "the daemon runs under.", file=sys.stderr)
        return 2
    import omni_live_daemon_server as daemon
    ctx = daemon._OmniMindCtx()
    result = apply_manual(ctx) if args.manual else seed_if_empty(ctx)
    print(result["reason"])
    print(f"seeded {len(result['seeded'])}: {', '.join(result['seeded'])}")
    for row in result.get("failed", []):
        print(f"  FAILED {row}", file=sys.stderr)
    return 0 if not result.get("failed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
