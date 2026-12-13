"""Plaza seed + Cube presentation data (Admin/omni_plaza_seed.py, hybrid seeding).

Proof points: (1) a fresh empty node reaches the starting world on its first
world read; (2) restart / second run does not reseed or overwrite local
evolution; (3) locked (Frontier, Cube) and hidden (Wild, Amalgam) tiers are
not exposed as open, and Watchtower is creator-only and unlisted by default;
(4) read paths show the starting set. Plus Cube presentation data validation
and the manual later-version path.

Run: python3 -m unittest tests.test_plaza_seed
"""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daemon_harness import ADMIN  # noqa: E402,F401  (puts Admin/ on sys.path)

import omni_omnimind as om  # noqa: E402
import omni_plaza_seed as plaza  # noqa: E402

NODE = "f" * 64
STARTING_PLACES = {"hub", "plaza", "seed-desk", "games-avenue", "arcade", "brawler-arena",
                   "card-tables", "gathering-circle", "front-porch", "storefronts-market",
                   "ranch", "home-space"}
GUIDES = {"vey", "sprout", "sage", "eldergrove"}


class FakeCtx:
    """In-memory node: store_node signs as the node and appends to the event log."""

    def __init__(self, events=None, owners=None, plaza_seed=True):
        self.node_id = NODE
        self.owners = {NODE} if owners is None else owners
        self.role, self.autopublish, self.llm_url, self.gpu = "mini", False, "", False
        self.flag_hide, self.cas_dir, self.plaza_seed = 3, None, plaza_seed
        self._events = events if events is not None else []
        self.stores = 0

    def events(self):
        return list(self._events)

    def now_ms(self):
        return 1_800_000_000_000 + len(self._events)

    def store_node(self, action, payload):
        self.stores += 1
        eid = "0x" + hashlib.sha256(json.dumps(
            [action, payload, len(self._events)], sort_keys=True).encode()).hexdigest()
        self._events.append({"event_id": eid, "action": action, "author_pubkey": NODE,
                             "ts": self.now_ms(), "payload": copy.deepcopy(payload)})
        return {"event_id": eid}, 200


def fresh_ctx(**kw):
    plaza._checked_nodes.clear()          # a fresh process / restart re-checks once
    return FakeCtx(**kw)


class Bundle(unittest.TestCase):
    def test_bundle_validates_and_tiers(self):
        payloads = plaza.bundle_payloads()
        self.assertEqual(len(payloads), 28)
        by_id = {p["id"]: p for p in payloads}
        for p in payloads:
            om.validate_world_entry(p)
            self.assertEqual(om.safety_pass(om.WORLD, p)["hits"], [], p["id"])
            self.assertEqual(p["source"], {"generator": "plaza-seed", "model": "canon-bundle-v1"})
            self.assertFalse(p["feed_injectable"])
        self.assertEqual({i for i, p in by_id.items() if p["attrs"]["tier"] == "starting"},
                         STARTING_PLACES | GUIDES)
        self.assertEqual(by_id["plaza"]["attrs"]["coords"], [0, 0])
        for g in GUIDES:
            self.assertEqual(by_id[g]["kind"], "npc")
            self.assertEqual(by_id[g]["attrs"]["archetype"], "guide")
        # Progression: Frontier first, Cube second, Wild late, Amalgam last.
        order = [by_id[i]["attrs"]["progression"] for i in ("frontier", "cube", "wild", "amalgam")]
        self.assertEqual(order, [1, 2, 3, 4])
        self.assertEqual(by_id["frontier"]["attrs"]["tier"], "locked")
        self.assertEqual(by_id["cube"]["attrs"]["tier"], "locked")
        self.assertEqual(by_id["wild"]["attrs"]["tier"], "hidden")
        self.assertEqual(by_id["amalgam"]["attrs"]["tier"], "hidden")
        self.assertEqual(by_id["watchtower"]["attrs"]["tier"], "creator")

    def test_cube_presentation_data(self):
        data = plaza.cube_presentation()
        for section in ("shells", "materials", "light", "sound", "room_archetypes", "heart_rooms"):
            self.assertTrue(data[section], section)
            for row in data[section]:
                self.assertRegex(row["id"], r"^[a-z0-9][a-z0-9_-]*$")
        self.assertEqual(data["visibility"]["watchtower"], "sees-the-cube-entirely-from-inside")
        self.assertEqual(data["visibility"]["enemies"], "appear-only-when-a-halo-sees-them")
        data["shells"].clear()
        self.assertTrue(plaza.cube_presentation()["shells"])   # accessor returns a copy


class HybridSeeding(unittest.TestCase):
    def test_fresh_empty_node_reaches_starting_world(self):   # proof 1 + 4
        ctx = fresh_ctx()
        plaza.seed_if_empty(ctx)   # the daemon's first-world-read hook (_omnimind_maybe_plaza_seed)
        resp, code = om.get_world(ctx, "limit=200")
        self.assertEqual(code, 200, resp)
        self.assertEqual(resp["entries_total"], 28)
        listed = {e["id"]: e for e in resp["entries"]}
        for eid in STARTING_PLACES | GUIDES:
            self.assertIn(eid, listed)
            self.assertEqual(listed[eid]["access"], "open", eid)
            self.assertEqual(listed[eid]["attrs"]["tier"], "starting", eid)
        # Read paths: item read + kind/tag filters show the starting set.
        resp, code = om.get_world_item(ctx, "plaza", "")
        self.assertEqual(code, 200, resp)
        self.assertEqual(resp["entry"]["entry"]["attrs"]["coords"], [0, 0])
        resp, _ = om.get_world(ctx, "kind=npc&limit=200")
        self.assertEqual({e["id"] for e in resp["entries"]}, GUIDES)
        state = om.replay(ctx.events(), NODE, {NODE})
        world = plaza.starting_world(state)
        self.assertEqual(set(world["open"]), STARTING_PLACES | GUIDES)

    def test_restart_does_not_reseed_or_overwrite(self):     # proof 2
        ctx = fresh_ctx()
        first = plaza.seed_if_empty(ctx)
        self.assertEqual(len(first["seeded"]), 28)
        # Local evolution: plaza v2 with a changed summary.
        state = om.replay(ctx.events(), NODE, {NODE})
        head = state["entries"]["plaza"]
        evolved = dict(head["payload"], version=2, parent=head["event_id"],
                       summary="Locally evolved plaza summary.")
        ctx.store_node(om.WORLD, evolved)
        stores_before = ctx.stores
        # Restart: fresh ctx over the same log, checked-set cleared.
        ctx2 = fresh_ctx(events=ctx.events())
        result = plaza.seed_if_empty(ctx2)
        self.assertEqual(result["seeded"], [])
        self.assertIn("never overwrites", result["reason"])
        resp, code = om.get_world(ctx2, "limit=200")
        self.assertEqual(code, 200, resp)
        self.assertEqual(ctx2.stores, 0)                     # the read stored nothing
        plaza_view = next(e for e in resp["entries"] if e["id"] == "plaza")
        self.assertEqual(plaza_view["summary"], "Locally evolved plaza summary.")
        self.assertEqual(plaza_view["version"], 2)
        self.assertEqual(stores_before, 29)

    def test_locked_hidden_creator_not_exposed_as_open(self):  # proof 3
        ctx = fresh_ctx()
        plaza.seed_if_empty(ctx)
        resp, _ = om.get_world(ctx, "limit=200")
        listed = {e["id"]: e for e in resp["entries"]}
        for eid in ("frontier", "cube"):                     # known but locked: listed, not open
            self.assertEqual(listed[eid]["access"], "locked", eid)
        for eid in ("wild", "amalgam", "watchtower"):        # hidden / creator-only: unlisted
            self.assertNotIn(eid, listed)
        resp, _ = om.get_world(ctx, "limit=200&include_hidden=1")
        listed = {e["id"]: e for e in resp["entries"]}
        self.assertEqual(listed["wild"]["access"], "hidden")
        self.assertEqual(listed["amalgam"]["access"], "hidden")
        self.assertEqual(listed["watchtower"]["access"], "creator-only")
        # Search does not surface hidden/creator tiers by default either.
        resp, _ = om.get_world(ctx, "q=wild")
        self.assertNotIn("wild", {e["id"] for e in resp["entries"]})
        resp, _ = om.get_world_item(ctx, "watchtower", "")
        self.assertEqual(resp["entry"]["access"], "creator-only")
        state = om.replay(ctx.events(), NODE, {NODE})
        world = plaza.starting_world(state)
        self.assertTrue({"frontier", "cube"} <= set(world["locked"]))
        self.assertEqual(set(world["hidden"]), {"wild", "amalgam"})
        self.assertEqual(world["creator-only"], ["watchtower"])

    def test_cube_entries_seeded_locked_with_visibility_rules(self):
        ctx = fresh_ctx()
        plaza.seed_if_empty(ctx)
        for eid in ("cube-shells", "cube-materials", "cube-light", "cube-sound",
                    "cube-room-archetypes", "cube-heart-rooms", "cube-visibility"):
            resp, code = om.get_world_item(ctx, eid, "")
            self.assertEqual(code, 200, resp)
            self.assertEqual(resp["entry"]["access"], "locked", eid)
            self.assertIn("cube", resp["entry"]["entry"]["refs"])
        resp, _ = om.get_world_item(ctx, "cube-visibility", "")
        body = resp["entry"]["entry"]["body"]
        self.assertIn("watchtower: sees-the-cube-entirely-from-inside", body)
        self.assertIn("enemies: appear-only-when-a-halo-sees-them", body)

    def test_manual_apply_versions_changed_only(self):
        ctx = fresh_ctx()
        plaza.seed_if_empty(ctx)
        result = plaza.apply_manual(ctx)                     # unchanged bundle: no-op
        self.assertEqual(result["seeded"], [])
        self.assertEqual(len(result["skipped"]), 28)
        # Local change, then an explicit manual apply re-versions just that entry.
        state = om.replay(ctx.events(), NODE, {NODE})
        head = state["entries"]["ranch"]
        ctx.store_node(om.WORLD, dict(head["payload"], version=2, parent=head["event_id"],
                                      summary="Changed locally."))
        result = plaza.apply_manual(ctx)
        self.assertEqual(result["seeded"], ["ranch"])
        state = om.replay(ctx.events(), NODE, {NODE})
        self.assertEqual(state["entries"]["ranch"]["version"], 3)
        self.assertNotEqual(state["entries"]["ranch"]["payload"]["summary"], "Changed locally.")

    def test_non_owner_refuses_and_opt_out(self):
        ctx = fresh_ctx(owners={"e" * 64})
        result = plaza.seed_if_empty(ctx)
        self.assertEqual(result["seeded"], [])
        self.assertIn("not an owner", result["reason"])
        self.assertEqual(ctx.stores, 0)
        ctx = fresh_ctx(plaza_seed=False)   # daemon hook checks this flag and never calls the seed
        resp, code = om.get_world(ctx, "")
        self.assertEqual((code, resp["entries_total"]), (200, 0))
        self.assertEqual(ctx.stores, 0)

    def test_legacy_entry_without_tier_stays_open(self):
        legacy = {"schema": 1, "kind": "place", "id": "old-place", "version": 1, "parent": None,
                  "title": "Old Place", "summary": "Seeded before tiers existed.",
                  "feed_injectable": False, "attrs": {"region": "plaza"}}
        ctx = fresh_ctx(events=[{"event_id": "0x" + "1" * 64, "action": om.WORLD,
                                 "author_pubkey": NODE, "ts": 1, "payload": legacy}])
        resp, code = om.get_world(ctx, "limit=200")
        self.assertEqual(code, 200, resp)
        self.assertEqual(resp["entries_total"], 1)           # non-empty: no auto-seed on top
        self.assertEqual(resp["entries"][0]["access"], "open")


if __name__ == "__main__":
    unittest.main()
