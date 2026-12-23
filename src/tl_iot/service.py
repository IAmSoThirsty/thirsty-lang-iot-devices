"""Bounded simulator host: loopback HTTP, local identities and atomic SQLite effects."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import json
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import uuid

HERE = Path(__file__).resolve().parent
POLICY = HERE / "device.tarl"
PROGRAM = HERE / "device.thirsty"
DEVICES = ("sensor-a", "sensor-b")
IDENTITIES = (*DEVICES, "operator", "observer")
WRITES = ("connect", "reading", "config")
READS = ("settings", "peer", "monitor")
MAX_BODY = 2048
DEADLINE = 25
TOKEN = re.compile(r"[A-Za-z0-9_-]{24,96}\Z")
DENIALS = {
    "authentication_required": 401, "lease_required": 401, "role_required": 403,
    "scope_denied": 403, "invalid_payload": 400, "sequence_conflict": 409,
    "revision_conflict": 409, "unknown_operation": 404,
}
DB_MAGIC = 0x544C494F
SCHEMA = """
CREATE TABLE IF NOT EXISTS device(
    name TEXT PRIMARY KEY, last_seq INTEGER NOT NULL DEFAULT 0,
    sampling_sec INTEGER NOT NULL DEFAULT 30, revision INTEGER NOT NULL DEFAULT 0,
    lease_hash TEXT, epoch TEXT
);
CREATE TABLE IF NOT EXISTS reading(
    device TEXT NOT NULL REFERENCES device(name), seq INTEGER NOT NULL,
    temperature_milli_c INTEGER NOT NULL, humidity_bp INTEGER NOT NULL,
    PRIMARY KEY(device,seq)
);
CREATE TABLE IF NOT EXISTS audit(
    id TEXT PRIMARY KEY, operation TEXT NOT NULL, actor TEXT NOT NULL,
    resource TEXT NOT NULL, payload_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
    adapter_sha256 TEXT NOT NULL, created_utc TEXT NOT NULL
);
"""


class Refused(Exception):
    """Fixed error code; do not echo input, diagnostics or credentials."""


def now():
    return datetime.now(timezone.utc)


def iso(stamp):
    return stamp.isoformat()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False).encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def bad_constant(_):
    raise ValueError("nonfinite")


def decode(value):
    return json.loads(value.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)


def registration():
    return {"schema":"HAP-1","adapter_id":"tl-iot-local","adapter_version":"0.1.0",
            "host_profile":"linux-loopback-simulation","owner":"Thirsty's Projects LLC",
            "adapter_sha256":digest(Path(__file__).read_bytes()),
            "declared_capabilities":[
                {"capability_id":op,"action":op,"resource_selector":"iot:synthetic/[fixture device]",
                 "input_schema_ref":"contracts/iot.md#requests","output_schema_ref":"contracts/host-adapter.schema.json#/$defs/receipt",
                 "max_bytes":MAX_BODY,"timeout_ms":DEADLINE * 1000,"effect_class":"write" if op in WRITES else "read"}
                for op in (*WRITES,*READS)]}


class Guest:
    def __init__(self):
        self.exe = shutil.which("thirsty")
        if self.exe is None:
            raise Refused("runtime_unavailable")
        version = self.exec(["--version"])
        if version.returncode or version.stderr or version.stdout != b"Thirsty-Lang 0.9.25\n":
            raise Refused("runtime_version_mismatch")

    def exec(self, args, data=b""):
        try:
            env = {k:v for k,v in os.environ.items() if not k.startswith("TL_IOT_")}
            return subprocess.run([self.exe,*args], input=data, capture_output=True, timeout=DEADLINE, check=False, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Refused("runtime_unavailable") from exc

    def gate(self, wire):
        try:
            raw = encoded(wire) + b"\n"
            run = self.exec(["run","--policy",str(POLICY),"--authority","synthetic-loopback",
                             "--max-stdin-bytes","4096","--max-stdout-bytes","1024",
                             "--max-steps","12000",str(PROGRAM)],raw)
            if run.returncode or run.stderr or len(run.stdout) > 1024:
                raise ValueError
            value = decode(run.stdout)
            if type(value) is not dict or set(value) != {"verdict","reason"}:
                raise ValueError
            verdict, reason = value["verdict"], value["reason"]
            if type(reason) is not str:
                raise ValueError
            if (verdict == "ALLOW" and reason == wire["operation"]) or (verdict == "DENY" and reason in DENIALS):
                return verdict,reason
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise Refused("runtime_denial_or_failure") from exc
        raise Refused("runtime_denial_or_failure")


class Store:
    def __init__(self, db):
        db = Path(db)
        if db.is_symlink():
            raise Refused("invalid_database_path")
        self.db = sqlite3.connect(db, isolation_level=None, timeout=2.0)
        self.db.row_factory = sqlite3.Row
        try:
            stamp = self.db.execute("PRAGMA application_id").fetchone()[0]
            tables = self.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            if stamp != DB_MAGIC and (stamp != 0 or tables):
                raise Refused("unrelated_database")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            self.db.execute(f"PRAGMA application_id={DB_MAGIC}")
            self.db.executemany("INSERT OR IGNORE INTO device(name) VALUES(?)",[(d,) for d in DEVICES])
            self.db.commit()
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def device(self, device):
        return self.db.execute("SELECT * FROM device WHERE name=?",(device,)).fetchone()

    def latest(self, device):
        value = self.db.execute(
            "SELECT device,seq,temperature_milli_c,humidity_bp FROM reading WHERE device=? ORDER BY seq DESC LIMIT 1",
            (device,)).fetchone()
        return dict(value) if value else None


class App:
    def __init__(self, db, credentials):
        if (set(credentials) != set(IDENTITIES) or
                any(type(x) is not str or TOKEN.fullmatch(x) is None for x in credentials.values())
                or len(set(credentials.values())) != len(IDENTITIES)):
            raise Refused("invalid_local_credentials")
        self.credentials = {k:digest(v.encode()) for k,v in credentials.items()}
        self.epoch = secrets.token_urlsafe(24)
        self.guest = Guest()
        self.store = Store(db)

    def close(self):
        self.store.close()

    def call(self, op, actor, token, lease, payload):
        raw_actor = actor
        actor = actor if actor in IDENTITIES else "unknown"
        token_hash = digest(token.encode())
        auth = hmac.compare_digest(self.credentials.get(actor,"0"*64),token_hash) and raw_actor == actor and actor != "unknown"
        target = actor
        if op in ("config","peer") and type(payload) is dict and payload.get("device") in DEVICES:
            target = payload["device"]
        if op == "monitor":
            target = "overview"
        start = now()
        deadline = time.monotonic() + DEADLINE
        request = {"request_id":str(uuid.uuid4()),"adapter_id":"tl-iot-local","capability_id":op,"action":op,
                   "canonical_resource":f"iot:synthetic/{target}","authority_ref":f"local:{actor}",
                   "corpus_id":"TL0925-C1","adapter_sha256":registration()["adapter_sha256"],
                   "input_sha256":digest(encoded({"operation":op,"actor":actor,"payload":payload})),
                   "policy_sha256":digest(POLICY.read_bytes()),"deadline_utc":iso(start+timedelta(seconds=DEADLINE))}
        db = self.store.db

        def response(code, verdict, why, effect, result=None, audit=None):
            proof = {k:v for k,v in request.items() if k not in ("corpus_id","deadline_utc")}
            proof.update(schema="HAP-1", verdict=verdict, reason_code=why, decided_at_utc=iso(now()),
                         effect_state=effect, audit_ref=audit)
            if result is not None and "lease" not in result:
                proof["output_sha256"] = digest(encoded(result))
            return code,{"result":result, "receipt":proof}

        allowed = False
        try:
            db.execute("BEGIN IMMEDIATE")
            row = self.store.device(actor)
            target_row = self.store.device(target)
            lease_valid = (row is not None and row["epoch"] == self.epoch and row["lease_hash"] is not None
                           and hmac.compare_digest(row["lease_hash"], digest(lease.encode())))
            verdict, why = self.guest.gate({"operation":op, "actor":actor, "payload":payload, "authenticated":auth,
                                            "lease_valid":lease_valid, "next_seq":row["last_seq"]+1 if row else 0,
                                            "revision":target_row["revision"] if target_row else -1})
            if verdict == "DENY":
                db.rollback()
                return response(DENIALS[why],"DENY",why,"NOT_EXECUTED")
            if time.monotonic() >= deadline:
                db.rollback()
                return response(503,"DENY","deadline_elapsed","NOT_EXECUTED")
            allowed = True
            audit = None
            if op in WRITES:
                audit = request["request_id"]
                # Record in the same transaction before the named effect.
                db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)",
                           (audit,op,actor,target,request["input_sha256"],request["policy_sha256"],
                            request["adapter_sha256"],iso(now())))
            result = self.apply(op, actor, payload, row, target_row)
            db.commit()
            return response(200,"ALLOW",why,"COMMITTED",result,audit)
        except Refused:
            db.rollback()
            return response(503,"DENY","runtime_unavailable","NOT_EXECUTED")
        except sqlite3.Error:
            db.rollback()
            if allowed:
                return response(503,"ALLOW","storage_rolled_back","FAILED")
            return response(503,"DENY","storage_unavailable","NOT_EXECUTED")

    def apply(self, op, actor, payload, row, target_row):
        db = self.store.db
        if op == "connect":
            lease = secrets.token_urlsafe(24)
            db.execute("UPDATE device SET lease_hash=?, epoch=? WHERE name=?",(digest(lease.encode()),self.epoch,actor))
            return {"device":actor,"lease":lease,"next_seq":row["last_seq"]+1}
        if op == "reading":
            s = payload["seq"]
            db.execute("INSERT INTO reading VALUES(?,?,?,?)",
                       (actor,s,payload["temperature_milli_c"],payload["humidity_bp"]))
            db.execute("UPDATE device SET last_seq=? WHERE name=?",(s,actor))
            db.execute("DELETE FROM reading WHERE device=? AND seq<=?",(actor,s-256))
            return {"device":actor,"seq":s}
        if op == "config":
            nextrev = target_row["revision"]+1
            db.execute("UPDATE device SET sampling_sec=?, revision=? WHERE name=?",
                       (payload["sampling_sec"],nextrev,payload["device"]))
            return {"device":payload["device"],"sampling_sec":payload["sampling_sec"],"revision":nextrev}
        if op == "settings":
            return {"device":actor,"sampling_sec":row["sampling_sec"],"revision":row["revision"]}
        if op == "peer":
            return {"device":payload["device"],"latest":self.store.latest(payload["device"])}
        if op == "monitor":
            return {"devices":[{"device":d,"sampling_sec":self.store.device(d)["sampling_sec"],
                                "latest":self.store.latest(d)} for d in DEVICES]}
        raise Refused("unknown_operation")


class Handler(BaseHTTPRequestHandler):
    server_version = "TL-IoT"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        # Do not log user-supplied targets, credentials or bodies.
        pass

    def setup(self):
        self.request.settimeout(3.0)
        super().setup()

    def reply(self, code, obj):
        body = encoded(obj)
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (OSError, TimeoutError):
            pass

    def single(self, name, default=None):
        values = self.headers.get_all(name)
        if values is None:
            return default
        if len(values) != 1:
            raise ValueError
        return values[0]

    def do_POST(self):
        try:
            op = self.path[4:] if self.path.startswith("/v1/") else ""
            if op not in (*WRITES,*READS):
                self.reply(404,{"error":"unknown_route"})
                return
            if self.single("Host") != f"127.0.0.1:{self.server.server_port}" or self.headers.get("Origin") is not None:
                self.reply(403,{"error":"local_client_required"})
                return
            if (self.single("Content-Type") != "application/json" or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get("Expect") is not None):
                raise ValueError
            size = self.single("Content-Length","0")
            if re.fullmatch(r"[0-9]{1,5}",size) is None or int(size) < 2:
                raise ValueError
            if int(size) > MAX_BODY:
                self.reply(413,{"error":"payload_too_large"})
                return
            data = self.rfile.read(int(size))
            if len(data) != int(size):
                raise ValueError
            payload = decode(data)
            actor = self.single("X-Fixture-Identity","")
            bearer = self.single("Authorization","")
            lease = self.single("X-Fixture-Lease","")
            token = bearer[7:] if bearer.startswith("Bearer ") else ""
            if len(actor) > 64 or len(token) > 96 or len(lease) > 96:
                raise ValueError
        except (ValueError, UnicodeError, RecursionError, TimeoutError):
            self.reply(400,{"error":"invalid_wire_request"})
            return
        status, result = self.server.app.call(op,actor,token,lease,payload)
        self.reply(status,result)


def server(port, app):
    # No user-controlled address or external service support.
    accepted = HTTPServer(("127.0.0.1",port),Handler)
    accepted.app = app
    return accepted
