"""omni_omnimind_seed.py - seed the OmniMind world library from omnimind-lore.md.

Reads the canon lore file (~/workspace/omniverse-lore/omnimind-lore.md, or the
path given on the command line) and turns each lore section into an
omnimind_world_entry v1 payload, validated by omni_omnimind.validate_world_entry.

Seeding is a local import, not a bypass: the script runs on the node, imports
the daemon module the way the tests do, and stores each payload with the node
key through _OmniMindCtx.store_node -- the same path the worker uses to publish
proposals and checkpoints. No signature check is bypassed, the publishers rule
is unchanged, and autopublish is never touched: the node is an owner by
default (OMNI_OMNIMIND_OWNERS=self), so its own signed entries count on
replay. The script refuses to run when this node's key is not an owner.

Run from the node's data directory, with the same HOME the daemon runs under
(the node key lives in ~/.omniverse/node_ed25519.key and the event log in
./continuity_events.db):

    python3 Admin/omni_omnimind_seed.py ~/workspace/omniverse-lore/omnimind-lore.md
    python3 Admin/omni_omnimind_seed.py --dry-run <lore file>   # build + validate, store nothing

Re-seeding after the lore file changes: entries whose text is unchanged are
skipped; an entry whose lore text changed is stored as a new version (version
= head + 1, parent = the head event id), so the history stays hash-linked.
See Admin/docs/OMNIMIND_WORLD.md ("Seeding the world from lore").

Rules (from the assignment; the lore file is the only source of new text):
- kind: place / npc / lore per the PLACES and NPCS tables below; anything else
  seeds as lore. A new place or npc in the lore file needs a row in the
  matching table, or it seeds as lore and the run output says so.
- id: slug from the section title (ID_OVERRIDES for the short names the
  assignment uses: plaza, cube, vey, ...).
- title: the section heading, minus the "(CANON, ...)" / "(REWRITTEN, ...)"
  stamp and minus the " -- what it is, and how it became" tail. Never
  invented; always the lore's own words.
- summary: the lore's own first lines, accumulated until at least 200 chars,
  cut cleanly at 500 (sentence boundary preferred, word boundary otherwise).
- body: the lore section verbatim (paragraphs joined with blank lines). If a
  section ever runs past the 4000-char limit, whole paragraphs are kept up to
  the limit; if that would keep less than half the section, the entry is left
  out and reported instead of being forced.
- tags: the kind, the title words, and the place region. At most 12 slugs.
- refs: the other entries this section names, per the REFS table (built from
  the lore's own sentences; "the Plaza" is left out everywhere because every
  entry is set in the Plaza and a ref from everything to it is noise).
- place attrs: region (plaza by default; frontier / wild where the lore puts
  the place there), coords only where the lore rules an exact coordinate --
  today that is only the Plaza centre [0, 0]. Rings are not coordinates; the
  ring a place stands on lives in its body text, never in coords.
- lore attrs: canon true. No era: the lore names none, so none is given.
- npc attrs: home only where the lore says the NPC lives in / is of a place
  ("lives there", "is the Cube's X", "boss of the Arena"). No stats, no
  difficulty, no invented traits.
- Every payload: schema 1, version 1, parent null, feed_injectable false,
  source {generator: "omnimind-lore-seed", model: "omnimind-lore.md"}.
- The open "places still to be given a history" list is never seeded as canon.

Standard library only at import time. The daemon module is imported lazily,
inside main(), so importing this file never starts a node.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import omni_omnimind as om

GENERATOR = "omnimind-lore-seed"
MODEL = "omnimind-lore.md"
SOURCE = {"generator": GENERATOR, "model": MODEL}

BODY_MAX = 4000
SUMMARY_MAX = 500
SUMMARY_MIN = 200

# --- Seed tables (derived from omnimind-lore.md; update them when the lore grows) -------------------
PLACES = {
    "plaza", "arcade", "ranch", "frontier-gardens", "lpe", "kickback", "cube", "omnistudio",
    "omnicast", "mesh-monitor", "storefronts-market", "omni-node", "idle-plaza", "seed-desk",
    "brawler-arena", "discord", "houses-of-the-signs", "board", "games-avenue", "frontier",
    "amalgam", "wild", "rings", "hub", "twelve-avenues", "home-space", "workshop", "watchtower",
    "training-grounds", "front-porch", "broadcast", "gathering-circle", "card-tables", "grand-market",
}
NPCS = {
    "vey", "ophiuchus", "usher", "trap-master", "nyx", "mannequin", "doppelganger", "changeling",
    "double", "sprout", "sage", "eldergrove",
}
# Short ids the assignment uses, where the plain title slug would be longer.
ID_OVERRIDES = {
    "The First Teacher — Vey": "vey",
    "Nyx, the Last Ghost": "nyx",
    "Sage, the Second Teacher": "sage",
    "Eldergrove, the First Garden": "eldergrove",
    "The Storefronts and the Market": "storefronts-market",
    "Spades and Janken": "spades-janken",
    "Amalgam, the Land of Roaming Wonder": "amalgam",
    "Events — days and nights in the Plaza": "events",
    "Maker's Faire": "makers-faire",
}
# Region per place id; every other place is in the Plaza ("plaza").
REGIONS = {"frontier": "frontier", "amalgam": "wild", "wild": "wild"}
# Coords only where the lore rules an exact coordinate. Rings are not coordinates.
COORDS = {"plaza": [0, 0]}
# NPC home, only where the lore says the NPC lives in / is of the place.
HOMES = {
    "usher": "cube", "trap-master": "cube", "mannequin": "cube", "doppelganger": "cube",
    "changeling": "cube", "double": "cube", "ophiuchus": "brawler-arena",
}
# Refs per entry id: the other entries the lore section names. "plaza" is left
# out everywhere (every entry is set in the Plaza); generic mentions that are
# not the entry itself are left out too ("a long roam" is not the Long Roam,
# "they ranch" is a verb, "the Frontier grows the way the Cube grows" is a
# comparison, "a flat board" is not the Board, "became a market" is generic).
REFS = {
    "first-roam": ["ranch", "vey"],
    "vey": ["ranch"],
    "plaza": ["arcade", "board", "frontier-gardens", "games-avenue", "omnimind", "ranch", "rings",
              "twelve-avenues"],
    "how-halos-and-echoes-travel": [],
    "arcade": ["card-tables", "games-avenue", "omnimind", "ranch", "spades-janken"],
    "ranch": ["arcade", "frontier-gardens", "games-avenue", "seed-desk", "vey"],
    "frontier-gardens": ["arcade", "eldergrove", "frontier", "ranch", "wild"],
    "lpe": ["arcade", "entry-night", "ranch", "vey"],
    "kickback": ["arcade", "front-porch", "ranch"],
    "cube": ["kickback", "trap-master", "usher"],
    "omnistudio": ["arcade", "cube", "ranch"],
    "omnicast": ["arcade", "broadcast", "cube", "entry-night", "kickback", "ranch", "seed-desk"],
    "mesh-monitor": ["cube", "watchtower"],
    "spades-janken": ["arcade", "card-tables"],
    "storefronts-market": ["cube", "kickback", "market-day", "omnistudio", "ranch", "seed-desk"],
    "omni-node": [],
    "idle-plaza": ["cube", "ranch"],
    "seed-desk": ["arcade", "board", "omnimind", "ranch", "rings"],
    "brawler-arena": ["arcade"],
    "ophiuchus": ["brawler-arena"],
    "usher": ["cube", "lpe"],
    "trap-master": ["cube", "omnistudio", "usher"],
    "nyx": ["trap-master", "vey"],
    "mannequin": ["cube"],
    "doppelganger": ["cube", "mannequin", "nyx"],
    "changeling": ["cube", "doppelganger", "lpe", "mannequin"],
    "double": ["changeling", "cube", "doppelganger", "mannequin"],
    "sprout": ["frontier", "frontier-gardens"],
    "sage": ["lesson-day", "lpe", "vey"],
    "eldergrove": ["frontier-gardens", "garden-bloom", "ranch"],
    "discord": ["arcade"],
    "houses-of-the-signs": ["cube", "omnimind", "ranch", "seed-desk"],
    "board": ["arcade", "ranch", "seed-desk"],
    "games-avenue": ["arcade", "frontier", "ranch", "seed-desk", "twelve-avenues"],
    "frontier": ["ranch", "rings", "seed-desk", "wild"],
    "amalgam": ["frontier", "seed-desk", "wild"],
    "wild": ["amalgam", "frontier", "seed-desk"],
    "rings": ["arcade", "frontier", "games-avenue", "ranch", "seed-desk", "wild"],
    "hub": ["arcade", "discord", "frontier", "ranch", "seed-desk"],
    "omnimind": ["amalgam", "board", "cube", "seed-desk", "vey", "wild"],
    "twelve-avenues": ["games-avenue", "gathering-circle", "hub", "lpe"],
    "home-space": ["lpe", "ranch", "vey", "wild"],
    "workshop": ["omnistudio", "wild"],
    "watchtower": ["grand-market", "lpe", "mesh-monitor"],
    "training-grounds": [],
    "front-porch": ["kickback", "wild"],
    "broadcast": ["arcade", "frontier", "lesson-day", "omnicast", "ranch", "tournament", "wild"],
    "gathering-circle": ["arcade"],
    "card-tables": ["arcade", "grand-market", "lpe", "spades-janken"],
    "events": [],
    "plaza-festival": ["arcade", "grand-market"],
    "grand-market": ["arcade", "cube", "ranch", "wild"],
    "lesson-day": ["sage", "vey"],
    "tournament": ["brawler-arena", "wild"],
    "garden-bloom": ["eldergrove", "frontier", "frontier-gardens"],
    "entry-night": ["arcade", "hub", "lpe", "wild"],
    "build-off": ["cube", "omnistudio"],
    "market-day": ["grand-market"],
    "long-roam": ["frontier", "wild"],
    "rescue-run": [],
    "defense-night": ["cube", "wild"],
    "makers-faire": ["grand-market", "omnistudio"],
}
# Headings that are not entries and are never seeded.
SKIP_HEADINGS = ("RULED:", "Places still to be given a history")

_TAG_STOP = {"the", "a", "an", "of", "and", "to", "in", "is", "it", "its", "for", "on"}
_TITLE_TAIL = re.compile(
    r"\s+—\s+(what it is|what they are|who (he|she|it) is|the opening of the Omniverse story)"
    r"(, and how (it|they|he|she) became)?\s*$")
_STAMP = re.compile(r"\s*\((CANON|REWRITTEN)[^)]*\)\s*$")


class SeedError(Exception):
    pass


def parse_lore_sections(text: str) -> list:
    """[(heading, [paragraph, ...])] for every H2 section. Preamble before the
    first H2 (the H1 title and the Status paragraph) is ignored. Lines inside
    a paragraph are joined with a space (the lore file is one line per
    paragraph, so this is a no-op there and a reflow if a paragraph wraps)."""
    sections, heading, blocks, current = [], None, [], []

    def flush_block():
        nonlocal current
        if current:
            blocks.append(" ".join(current))
            current = []

    def flush_section():
        nonlocal heading, blocks
        if heading is not None:
            flush_block()
            sections.append((heading, [b for b in blocks if b.strip()]))
        heading, blocks = None, []

    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("## "):
            flush_section()
            heading = line[3:].strip()
        elif line.startswith("# "):
            flush_section()
        elif line == "":
            flush_block()
        elif heading is not None:
            current.append(line)
    flush_section()
    return sections


def clean_title(heading: str) -> str:
    """The lore's own heading, minus the canon stamp and the 'what it is, and
    how it became' tail."""
    return _TITLE_TAIL.sub("", _STAMP.sub("", heading)).strip()


def entry_id(title: str) -> str:
    if title in ID_OVERRIDES:
        return ID_OVERRIDES[title]
    base = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    base = re.sub(r"^the-", "", base)
    return base or "entry"


def entry_kind(eid: str) -> str:
    if eid in PLACES:
        return "place"
    if eid in NPCS:
        return "npc"
    return "lore"


def entry_tags(kind: str, title: str, region: str = None) -> list:
    words = [w for w in re.split(r"[^a-z0-9]+", title.lower()) if w and w not in _TAG_STOP]
    tags = []
    for t in [kind] + words + ([region] if region else []):
        if t not in tags:
            tags.append(t)
    return tags[:12]


def build_summary(paragraphs: list) -> str:
    """The lore's own first lines: accumulate paragraphs until at least
    SUMMARY_MIN chars, then cut cleanly at SUMMARY_MAX (sentence boundary
    preferred, word boundary otherwise)."""
    text = ""
    for p in paragraphs:
        text = (text + " " + p).strip() if text else p
        if len(text) >= SUMMARY_MIN:
            break
    if len(text) <= SUMMARY_MAX:
        return text
    cut = text[:SUMMARY_MAX]
    for sep in (". ", "! ", "? "):
        i = cut.rfind(sep)
        if i >= 0:
            return cut[:i + 1].strip()
    return cut[:cut.rfind(" ")].strip()


def build_body(paragraphs: list) -> tuple:
    """(body, cut_note). The section verbatim; whole paragraphs are kept up to
    BODY_MAX, and the entry is left out when that would keep less than half."""
    body = "\n\n".join(paragraphs)
    if len(body) <= BODY_MAX:
        return body, None
    kept, total = [], 0
    for p in paragraphs:
        add = len(p) + (2 if kept else 0)
        if total + add > BODY_MAX:
            break
        kept.append(p)
        total += add
    kept_body = "\n\n".join(kept)
    if not kept or len(kept_body) * 2 < len(body):
        return None, (f"body is {len(body)} chars, over the {BODY_MAX} limit; keeping whole "
                      f"paragraphs would lose more than half, so the entry is left out")
    return kept_body, f"body cut from {len(body)} to {len(kept_body)} chars at a paragraph boundary"


def build_payload(heading: str, paragraphs: list) -> tuple:
    """(payload, skip_reason). None payload means: leave this entry out."""
    title = clean_title(heading)
    eid = entry_id(title)
    kind = entry_kind(eid)
    paragraphs = [p.strip() for p in paragraphs if p.strip()]   # the validator refuses surrounding spaces
    body, note = build_body(paragraphs)
    if body is None:
        return None, note
    summary = build_summary(paragraphs)
    region = REGIONS.get(eid, "plaza") if kind == "place" else None
    payload = {"schema": om.SCHEMA, "kind": kind, "id": eid, "version": 1, "parent": None,
               "title": title, "summary": summary, "body": body, "feed_injectable": False,
               "tags": entry_tags(kind, title, region), "source": dict(SOURCE)}
    refs = REFS.get(eid, [])
    if refs:
        payload["refs"] = list(refs)
    attrs = {}
    if kind == "lore":
        attrs["canon"] = True
    elif kind == "place":
        attrs["region"] = region
        if eid in COORDS:
            attrs["coords"] = list(COORDS[eid])
    elif kind == "npc" and eid in HOMES:
        attrs["home"] = HOMES[eid]
    if attrs:
        payload["attrs"] = attrs
    try:
        om.validate_world_entry(payload)
    except ValueError as e:
        return None, f"validator refused it: {e}"
    return payload, note


def build_payloads(text: str) -> tuple:
    """(payloads, skipped). skipped is [(heading-or-id, reason)]. Sections in
    SKIP_HEADINGS are not entries and are not reported as skipped."""
    payloads, skipped = [], []
    for heading, paragraphs in parse_lore_sections(text):
        if any(heading.startswith(s) for s in SKIP_HEADINGS):
            continue
        if not paragraphs:
            skipped.append((heading, "empty section (no lore text)"))
            continue
        payload, note = build_payload(heading, paragraphs)
        if payload is None:
            skipped.append((heading, note))
        else:
            payloads.append(payload)
            if note:
                skipped.append((payload["id"], "seeded, but note: " + note))
    return payloads, skipped


def _content_of(payload: dict) -> dict:
    """Everything about an entry except its version link, so a re-seed can tell
    'same text' from 'changed text' whatever version the head is on."""
    return {k: payload[k] for k in ("kind", "title", "summary", "body", "tags", "refs", "attrs",
                                    "source", "feed_injectable") if k in payload}


def plan_seed(payloads: list, state: dict) -> tuple:
    """(to_store, skipped). Unchanged entries are skipped; changed ones come
    back as the next version with parent = the head event id."""
    to_store, skipped = [], []
    for p in payloads:
        head = state["entries"].get(p["id"])
        if head is None:
            to_store.append(p)
            continue
        if head["kind"] != p["kind"]:
            skipped.append((p["id"], f"kind changed ({head['kind']} -> {p['kind']}); not re-seeded"))
            continue
        if _content_of(head["payload"]) == _content_of(p):
            skipped.append((p["id"], "unchanged"))
            continue
        to_store.append(dict(p, version=head["version"] + 1, parent=head["event_id"]))
    return to_store, skipped


def seed(to_store: list, ctx) -> tuple:
    """Stores each payload with the node key through the daemon's own
    store_node path. Returns ({id: event_id}, [(id, reason)])."""
    stored, failed = {}, []
    for p in to_store:
        resp, status = ctx.store_node(om.WORLD, p)
        if status != 200:
            failed.append((p["id"], f"store failed ({status}): {resp.get('message', resp)}"))
            continue
        stored[p["id"]] = resp["event_id"]
    return stored, failed


def _print_report(payloads, skipped, stored, failed, state):
    root, count = om.world_root(state)
    print(f"seeded {len(stored)} entries, {len(skipped)} skipped, {len(failed)} failed")
    print(f"world entries now: {count}, world_root: {root}")
    for eid in sorted(stored):
        print(f"  stored {eid} -> {stored[eid]}")
    for eid, why in skipped:
        print(f"  skipped {eid}: {why}")
    for eid, why in failed:
        print(f"  FAILED {eid}: {why}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Seed the OmniMind world library from omnimind-lore.md.")
    ap.add_argument("lore", help="path to omnimind-lore.md")
    ap.add_argument("--dry-run", action="store_true", help="build + validate, store nothing")
    ap.add_argument("--limit", type=int, default=0, help="seed at most N entries (smoke tests)")
    args = ap.parse_args(argv)

    try:
        text = Path(args.lore).read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read lore file {args.lore}: {e}", file=sys.stderr)
        return 2
    payloads, skipped = build_payloads(text)
    if args.limit:
        payloads = payloads[:args.limit]
    print(f"lore file: {args.lore}")
    print(f"built {len(payloads)} payloads, {len(skipped)} skipped at build time")
    for heading, why in skipped:
        print(f"  build-skipped {heading}: {why}")
    warnings = []
    for p in payloads:
        hits = om.safety_pass(om.WORLD, p)["hits"]
        if hits:
            warnings.append((p["id"], hits))
    for eid, hits in warnings:
        print(f"  safety warning {eid}: {', '.join(hits)} (canon lore text; reported, not blocked)")
    if args.dry_run:
        for p in payloads:
            print(f"  {p['kind']:5s} {p['id']:22s} title {len(p['title'])} summary {len(p['summary'])} "
                  f"body {len(p['body'])} tags {len(p['tags'])} refs {len(p.get('refs', []))}")
        return 0 if payloads else 1

    # Lazy daemon import: this module stays importable (and stdlib-only) without
    # a node, and importing the server must happen where the node's data lives.
    db_path = Path.cwd() / "continuity_events.db"
    if not db_path.exists():
        print(f"no {db_path} here: run from the node's data directory (the directory the "
              "daemon runs in), with the same HOME the daemon runs under.", file=sys.stderr)
        return 2
    import omni_live_daemon_server as daemon

    ctx = daemon._OmniMindCtx()
    if ctx.node_id not in ctx.owners:
        print(f"this node's key {ctx.node_id[:12]}... is not an owner (OMNI_OMNIMIND_OWNERS); "
              "refusing to seed: only owner-signed entries count on replay.", file=sys.stderr)
        return 2
    state = om.replay(ctx.events(), ctx.node_id, ctx.owners)
    to_store, plan_skipped = plan_seed(payloads, state)
    stored, failed = seed(to_store, ctx)
    state = om.replay(ctx.events(), ctx.node_id, ctx.owners)
    missing = [eid for eid in stored if eid not in state["entries"]]
    if missing:
        print(f"stored but not counted on replay (not a publisher?): {', '.join(missing)}", file=sys.stderr)
        return 1
    _print_report(payloads, skipped + plan_skipped, stored, failed, state)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
