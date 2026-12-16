#!/usr/bin/env python3
"""
Convert a Sysinternals AD Explorer snapshot (.dat) into a SQLite database.

Creates:
  users       one row per user object      (one column per attribute present)
  computers   one row per computer object  (one column per attribute present)
  attributes  schema info for every attribute stored in the snapshot
  snapshot    header info (server, snapshot time, object counts)

Value handling
  * single-valued attribute -> stored as-is (TEXT / INTEGER / BLOB)
  * multi-valued attribute  -> stored as a JSON array (binary items as hex)
  * objectSid / *GUID       -> converted to readable strings
  * UTC time attributes     -> ISO 8601 strings
  * FILETIME attributes (lastLogon, pwdLastSet, ...) keep the raw integer and
    get an extra "<name>_dt" column with the ISO 8601 date

Pure standard library, no dependencies.

Usage:
  python adexplorer_to_sqlite.py snapshot.dat -o ad.sqlite
  
Author:
  Mohammad Kadkhodaei.
  https://github.com/mohammadkad/adexplorer_to_sqlite
  2026/12/16
"""

import argparse
import datetime as dt
import json
import logging
import mmap
import os
import sqlite3
import struct
import sys
import uuid

OBJECTS_START = 0x43E  # first object directly follows the header

# ADSTYPE_* constants
DN_STRING, CASE_EXACT_STRING, CASE_IGNORE_STRING, PRINTABLE_STRING, NUMERIC_STRING = 1, 2, 3, 4, 5
BOOLEAN, INTEGER, OCTET_STRING, UTC_TIME, LARGE_INTEGER = 6, 7, 8, 9, 10
OBJECT_CLASS, NT_SECURITY_DESCRIPTOR = 12, 25
STRING_TYPES = {DN_STRING, CASE_EXACT_STRING, CASE_IGNORE_STRING,
                PRINTABLE_STRING, NUMERIC_STRING, OBJECT_CLASS}

# Attributes holding Windows FILETIME (100 ns ticks since 1601-01-01)
FILETIME_ATTRS = {
    "lastlogon", "lastlogontimestamp", "pwdlastset", "accountexpires",
    "badpasswordtime", "lockouttime", "lastlogoff",
}
EPOCH_1601 = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)


# --------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------
def utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", "replace").split("\x00")[0]


def read_wstr(mm, pos: int) -> str:
    """Read a NUL-terminated UTF-16LE string starting at pos."""
    end = pos
    while True:
        end = mm.find(b"\x00\x00", end)
        if end == -1:
            end = len(mm)
            break
        if (end - pos) % 2 == 0:
            break
        end += 1
    return mm[pos:end].decode("utf-16-le", "replace")


def sid_to_str(b: bytes):
    try:
        rev, count = b[0], b[1]
        auth = int.from_bytes(b[2:8], "big")
        subs = struct.unpack_from("<%dI" % count, b, 8)
        return "S-%d-%d" % (rev, auth) + "".join("-%d" % s for s in subs)
    except Exception:
        return None


def filetime_to_iso(v: int):
    if v in (0, 0x7FFFFFFFFFFFFFFF) or v < 0:
        return None
    try:
        return (EPOCH_1601 + dt.timedelta(microseconds=v // 10)).isoformat()
    except OverflowError:
        return None


# --------------------------------------------------------------------------
# Snapshot parser
# --------------------------------------------------------------------------
class Prop:
    __slots__ = ("name", "ads_type", "dn")

    def __init__(self, name, ads_type, dn):
        self.name, self.ads_type, self.dn = name, ads_type, dn


class Snapshot:
    def __init__(self, path):
        self.fh = open(path, "rb")
        self.mm = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)
        self._parse_header()
        self._parse_properties()
        self.prop_index = {p.name.lower(): i for i, p in enumerate(self.props)}

    def close(self):
        self.mm.close()
        self.fh.close()

    # -- header ------------------------------------------------------------
    def _parse_header(self):
        mm = self.mm
        if len(mm) < OBJECTS_START:
            raise ValueError("File too small to be an AD Explorer snapshot")
        self.signature = bytes(mm[0:10]).split(b"\x00")[0]
        (self.filetime,) = struct.unpack_from("<Q", mm, 14)
        self.description = utf16(mm[22:542])
        self.server = utf16(mm[542:1062])
        self.num_objects, self.num_attributes = struct.unpack_from("<II", mm, 1062)
        self.metadata_offset, self.treeview_offset = struct.unpack_from("<QQ", mm, 1070)
        if self.metadata_offset >= len(mm):
            raise ValueError("Invalid metadata offset - not a valid snapshot (or unsupported version)")
        logging.info("Signature=%r server=%r objects=%d attributes=%d",
                     self.signature, self.server, self.num_objects, self.num_attributes)

    # -- attribute table ---------------------------------------------------
    def _parse_properties(self):
        mm = self.mm
        off = self.metadata_offset
        (n,) = struct.unpack_from("<I", mm, off)
        off += 4
        self.props = []
        for _ in range(n):
            (ln,) = struct.unpack_from("<I", mm, off)
            off += 4
            name = utf16(mm[off:off + ln])
            off += ln
            _unk, ads, len_dn = struct.unpack_from("<iII", mm, off)
            off += 12
            dn = utf16(mm[off:off + len_dn])
            off += len_dn
            off += 16 + 16 + 4  # schemaIDGUID, attributeSecurityGUID, blob
            self.props.append(Prop(name, ads, dn))
        logging.info("Parsed %d attribute definitions", len(self.props))

    # -- objects -----------------------------------------------------------
    def object_offsets(self):
        pos = OBJECTS_START
        mm = self.mm
        for _ in range(self.num_objects):
            (size,) = struct.unpack_from("<I", mm, pos)
            yield pos
            pos += size

    def mapping_table(self, pos):
        """Return [(attrIndex, attrOffset), ...] for the object at pos."""
        _size, tsize = struct.unpack_from("<II", self.mm, pos)
        flat = struct.unpack_from("<" + "Ii" * tsize, self.mm, pos + 8)
        return list(zip(flat[0::2], flat[1::2]))

    def read_values(self, obj_pos, prop, attr_off):
        """Read the (possibly multi-valued) attribute stored at obj_pos+attr_off."""
        mm = self.mm
        base = obj_pos + attr_off
        (n,) = struct.unpack_from("<I", mm, base)
        p = base + 4
        t = prop.ads_type
        lname = prop.name.lower()
        out = []

        if t in STRING_TYPES:
            offs = struct.unpack_from("<%di" % n, mm, p)
            out = [read_wstr(mm, base + o) for o in offs]

        elif t == OCTET_STRING:
            lens = struct.unpack_from("<%dI" % n, mm, p)
            p += 4 * n
            for ln in lens:
                raw = bytes(mm[p:p + ln])
                p += ln
                val = raw
                if len(raw) == 16 and lname.endswith("guid"):
                    val = str(uuid.UUID(bytes_le=raw))
                elif lname in ("objectsid", "securityidentifier", "sidhistory"):
                    val = sid_to_str(raw) or raw
                out.append(val)

        elif t == BOOLEAN:
            out = [bool(v) for v in struct.unpack_from("<%dI" % n, mm, p)]

        elif t == INTEGER:
            out = list(struct.unpack_from("<%dI" % n, mm, p))

        elif t == LARGE_INTEGER:
            out = list(struct.unpack_from("<%dq" % n, mm, p))

        elif t == UTC_TIME:
            for _ in range(n):
                y, mo, _dow, d, h, mi, s, ms = struct.unpack_from("<8H", mm, p)
                p += 16
                try:
                    out.append(dt.datetime(y, mo, d, h, mi, s, ms * 1000,
                                           tzinfo=dt.timezone.utc).isoformat())
                except ValueError:
                    out.append(None)

        elif t == NT_SECURITY_DESCRIPTOR:
            for _ in range(n):
                (ln,) = struct.unpack_from("<I", mm, p)
                p += 4
                out.append(bytes(mm[p:p + ln]))
                p += ln

        else:
            logging.warning("Unhandled adsType %d for attribute %s", t, prop.name)
        return out

    def object_classes(self, obj_pos, table):
        idx = self.prop_index.get("objectclass")
        if idx is None:
            return []
        for a_idx, a_off in table:
            if a_idx == idx:
                return [v.lower() for v in self.read_values(obj_pos, self.props[idx], a_off)]
        return []


# --------------------------------------------------------------------------
# SQLite writing
# --------------------------------------------------------------------------
def classify(classes):
    if "computer" in classes:
        return "computers"
    if "user" in classes:
        return "users"
    return None


def to_db_value(values):
    if not values:
        return None
    if len(values) == 1:
        v = values[0]
        return int(v) if isinstance(v, bool) else v
    return json.dumps([v.hex() if isinstance(v, bytes) else v for v in values],
                      ensure_ascii=False)


def qid(name):
    return '"' + name.replace('"', '""') + '"'


def sql_type(ads):
    if ads in (BOOLEAN, INTEGER, LARGE_INTEGER):
        return "INTEGER"
    if ads in STRING_TYPES or ads == UTC_TIME:
        return "TEXT"
    return "BLOB"


def convert(dat_path, db_path, skip_sd=False):
    snap = Snapshot(dat_path)
    try:
        # ---- pass 1: find which attributes occur for each object kind -----
        used = {"users": set(), "computers": set()}
        counts = {"users": 0, "computers": 0}
        sd_idx = {i for i, p in enumerate(snap.props) if p.ads_type == NT_SECURITY_DESCRIPTOR}
        for pos in snap.object_offsets():
            table = snap.mapping_table(pos)
            kind = classify(snap.object_classes(pos, table))
            if kind:
                counts[kind] += 1
                used[kind].update(a for a, _ in table if not (skip_sd and a in sd_idx))
        logging.info("Found %d users and %d computers", counts["users"], counts["computers"])

        # ---- create database ---------------------------------------------
        if os.path.exists(db_path):
            os.remove(db_path)
        db = sqlite3.connect(db_path)
        db.execute("PRAGMA journal_mode=OFF")
        db.execute("PRAGMA synchronous=OFF")

        db.execute("CREATE TABLE snapshot (key TEXT PRIMARY KEY, value TEXT)")
        ft = filetime_to_iso(snap.filetime)
        db.executemany("INSERT INTO snapshot VALUES (?,?)", [
            ("source_file", os.path.basename(dat_path)),
            ("server", snap.server),
            ("description", snap.description),
            ("snapshot_time", ft),
            ("total_objects", str(snap.num_objects)),
            ("users", str(counts["users"])),
            ("computers", str(counts["computers"])),
        ])

        db.execute("CREATE TABLE attributes (name TEXT PRIMARY KEY, ads_type INTEGER, dn TEXT)")
        db.executemany("INSERT INTO attributes VALUES (?,?,?)",
                       [(p.name, p.ads_type, p.dn) for p in snap.props])

        columns = {}  # kind -> {attr_index: column_name}; plus derived columns
        derived = {}  # kind -> {attr_index: column_name_dt}
        for kind in ("users", "computers"):
            cols, der = {}, {}
            for a in sorted(used[kind], key=lambda i: snap.props[i].name.lower()):
                p = snap.props[a]
                cols[a] = p.name
                if p.name.lower() in FILETIME_ATTRS:
                    der[a] = p.name + "_dt"
            columns[kind], derived[kind] = cols, der

            ddl = ["_id INTEGER PRIMARY KEY AUTOINCREMENT"]
            ddl += [f"{qid(c)} {sql_type(snap.props[a].ads_type)}" for a, c in cols.items()]
            ddl += [f"{qid(c)} TEXT" for c in der.values()]
            if len(ddl) > 1990:
                logging.warning("%s has %d columns; SQLite's default limit is 2000", kind, len(ddl))
            db.execute(f"CREATE TABLE {kind} ({', '.join(ddl)})")

        # ---- pass 2: write rows -------------------------------------------
        batches = {"users": [], "computers": []}
        inserts = {}
        for kind in batches:
            names = list(columns[kind].values()) + list(derived[kind].values())
            inserts[kind] = (
                f"INSERT INTO {kind} ({', '.join(qid(n) for n in names)}) "
                f"VALUES ({', '.join('?' * len(names))})"
            )

        def flush(kind):
            if batches[kind]:
                db.executemany(inserts[kind], batches[kind])
                batches[kind].clear()

        for pos in snap.object_offsets():
            table = snap.mapping_table(pos)
            kind = classify(snap.object_classes(pos, table))
            if not kind:
                continue
            cols, der = columns[kind], derived[kind]
            raw = {}
            for a_idx, a_off in table:
                if a_idx in cols:
                    raw[a_idx] = snap.read_values(pos, snap.props[a_idx], a_off)
            row = [to_db_value(raw.get(a)) for a in cols]
            for a in der:
                vals = raw.get(a) or []
                row.append(json.dumps([filetime_to_iso(v) for v in vals])
                           if len(vals) > 1 else (filetime_to_iso(vals[0]) if vals else None))
            batches[kind].append(row)
            if len(batches[kind]) >= 1000:
                flush(kind)

        for kind in batches:
            flush(kind)

        # handy index
        for kind in ("users", "computers"):
            for cand in ("distinguishedName", "sAMAccountName"):
                if cand in columns[kind].values():
                    db.execute(f"CREATE INDEX idx_{kind}_{cand} ON {kind} ({qid(cand)})")
        db.commit()
        db.close()
        return counts
    finally:
        snap.close()


def main():
    ap = argparse.ArgumentParser(description="AD Explorer snapshot (.dat) -> SQLite")
    ap.add_argument("snapshot", help="path to the .dat file")
    ap.add_argument("-o", "--output", default="adexplorer.sqlite", help="output SQLite file")
    ap.add_argument("--skip-security-descriptors", action="store_true",
                    help="omit nTSecurityDescriptor blobs (makes the DB much smaller)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    try:
        counts = convert(args.snapshot, args.output, args.skip_security_descriptors)
    except (OSError, ValueError, struct.error) as e:
        sys.exit(f"Error: {e}")
    print(f"Done: {counts['users']} users, {counts['computers']} computers -> {args.output}")


if __name__ == "__main__":
    main()
