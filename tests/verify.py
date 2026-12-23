"""Local integration suites; no physical, cloud or remote executable targets."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import jsonschema
from tl_iot import cli, service

ROOT = Path(__file__).resolve().parents[1]
APP = ([str(Path(sys.executable).parent / "tl-iot")] if os.environ.get("IOT_INSTALLED")
       else [sys.executable, "-m", "tl_iot.cli"])
SCHEMA = json.loads((ROOT/"contracts/host-adapter.schema.json").read_text())


def validate(which, value):
    jsonschema.Draft202012Validator({**SCHEMA,"$ref":"#/$defs/"+which}).validate(value)


def sql(db, stmt):
    with sqlite3.connect(db) as s:
        return s.execute(stmt).fetchall()


class Verify(unittest.TestCase):
    @contextmanager
    def room(self):
        tokens = cli.fixture_credentials()
        with TemporaryDirectory() as tmp:
            db = Path(tmp,"room.sqlite3")
            with cli.fixture_server(db,tokens) as port:
                yield port,db,tokens

    def call(self, port, ids, actor, op, payload=None, status=200, **kwargs):
        token = kwargs.pop("token",ids[actor])
        code,value = cli.request(port,op,actor,token,payload,**kwargs)
        self.assertEqual(code,status,value)
        if "receipt" in value:
            validate("receipt",value["receipt"])
        return value

    def entry(self, *args, data=b"", env=None, status=0):
        proc = subprocess.run([*APP,*args],input=data,capture_output=True,check=False,env=env,timeout=210)
        self.assertEqual(proc.returncode,status,proc.stderr + proc.stdout)
        self.assertEqual(proc.stderr,b"")
        return json.loads(proc.stdout)

    def test_01_demo(self):
        outcome = self.entry("demo")
        self.assertEqual(outcome["status"],"PASS")
        self.assertEqual(outcome["logical_elapsed_sec"],15)
        self.assertEqual(outcome["old_session_status"],401)
        self.assertEqual(outcome["peer"]["latest"]["seq"],1)
        self.assertEqual([x["latest"]["seq"] for x in outcome["monitor"]["devices"]],[2,1])
        self.assertNotIn("lease\"",json.dumps(outcome))

    def test_02_identity(self):
        with self.room() as (port,db,ids):
            refused = self.call(port,ids,"sensor-a","connect",status=401,token=ids["sensor-b"])
            self.assertEqual(refused["receipt"]["reason_code"],"authentication_required")
            self.assertEqual(refused["receipt"]["effect_state"],"NOT_EXECUTED")
            self.assertNotIn(ids["sensor-b"],json.dumps(refused))
            self.assertEqual(sql(db,"SELECT count(*) FROM audit"),[(0,)])
            with self.assertRaisesRegex(service.Refused,"invalid_local_credentials"):
                service.App(db,dict.fromkeys(ids,ids["sensor-b"]))

    def test_03_replay_and_sequence(self):
        with self.room() as (port,db,ids):
            lease = self.call(port,ids,"sensor-a","connect")["result"]["lease"]
            reading = cli.sample(1,0)
            receipt = self.call(port,ids,"sensor-a","reading",reading,lease=lease)["receipt"]
            self.assertEqual(receipt["effect_state"],"COMMITTED")
            self.assertEqual(sql(db,"SELECT operation FROM audit ORDER BY rowid"),[("connect",),("reading",)])
            duplicate = self.call(port,ids,"sensor-a","reading",reading,lease=lease,status=409)
            self.assertEqual(duplicate["receipt"]["effect_state"],"NOT_EXECUTED")
            self.assertEqual(sql(db,"SELECT seq FROM reading"),[(1,)])
            self.assertEqual(sql(db,"SELECT last_seq FROM device WHERE name='sensor-a'"),[(1,)])
            self.assertNotIn(lease,repr(sql(db,"SELECT lease_hash FROM device")))

    def test_04_restart(self):
        ids = cli.fixture_credentials()
        with TemporaryDirectory() as tmp:
            db = Path(tmp,"persistent.sqlite3")
            with cli.fixture_server(db,ids) as port:
                lease = self.call(port,ids,"sensor-b","connect")["result"]["lease"]
                self.call(port,ids,"sensor-b","reading",cli.sample(1,1),lease=lease)
            with cli.fixture_server(db,ids) as port:
                revoked = self.call(port,ids,"sensor-b","reading",cli.sample(2,1),lease=lease,status=401)
                self.assertEqual(revoked["receipt"]["reason_code"],"lease_required")
                new = self.call(port,ids,"sensor-b","connect")["result"]
                self.assertEqual(new["next_seq"],2)
                self.assertNotEqual(new["lease"],lease)
                self.call(port,ids,"sensor-b","reading",cli.sample(2,1),lease=new["lease"])
            self.assertEqual(sql(db,"SELECT seq FROM reading ORDER BY seq"),[(1,),(2,)])

    def test_05_config_authority(self):
        with self.room() as (port,db,ids):
            body = {"device":"sensor-a","sampling_sec":20,"revision":0}
            denial = self.call(port,ids,"sensor-b","config",body,status=403)
            self.assertEqual(denial["receipt"]["reason_code"],"role_required")
            self.assertEqual(sql(db,"SELECT sampling_sec,revision FROM device WHERE name='sensor-a'"),[(30,0)])
            success = self.call(port,ids,"operator","config",body)
            self.assertEqual(success["result"]["revision"],1)
            ref = success["receipt"]["audit_ref"]
            rows = sql(db,"SELECT id, payload_sha256,operation FROM audit")
            self.assertEqual(rows,[(ref,success["receipt"]["input_sha256"],"config")])
            stale = self.call(port,ids,"operator","config",body,status=409)
            self.assertEqual(stale["receipt"]["reason_code"],"revision_conflict")
            monitor = self.call(port,ids,"observer","monitor")
            self.assertEqual(monitor["result"]["devices"][0]["sampling_sec"],20)

    def test_06_wire_and_types(self):
        with self.room() as (port,db,ids):
            for raw in (b"{x",b'{"seq":1,"seq":2}',b'{"x":NaN}',b'{"x":"\xff"}'):
                self.call(port,ids,"sensor-a","reading",status=400,raw=raw)
            self.call(port,ids,"sensor-a","reading",status=413,raw=b" "*(service.MAX_BODY+1))
            self.call(port,ids,"sensor-a","connect",status=403,extra={"Host":"not-loopback"})
            self.call(port,ids,"sensor-a","connect",status=403,extra={"Origin":"http://127.0.0.1"})
            self.assertEqual(sql(db,"SELECT count(*) FROM audit"),[(0,)])
            lease = self.call(port,ids,"sensor-a","connect")["result"]["lease"]
            wrong = self.call(port,ids,"sensor-a","reading",{**cli.sample(1,0),"seq":True},lease=lease,status=400)
            self.assertEqual(wrong["receipt"]["reason_code"],"invalid_payload")
            self.assertEqual(sql(db,"SELECT count(*) FROM reading"),[(0,)])

    def test_07_peer_boundary(self):
        with self.room() as (port,db,ids):
            lease = self.call(port,ids,"sensor-a","connect")["result"]["lease"]
            unauthorized = self.call(port,ids,"observer","peer",{"device":"sensor-a"},status=403)
            self.assertEqual(unauthorized["receipt"]["reason_code"],"role_required")
            not_peer = self.call(port,ids,"sensor-a","peer",{"device":"sensor-a"},lease=lease,status=403)
            self.assertEqual(not_peer["receipt"]["reason_code"],"scope_denied")

    def test_08_audit_rollback(self):
        with self.room() as (port,db,ids):
            lease = self.call(port,ids,"sensor-a","connect")["result"]["lease"]
            with sqlite3.connect(db) as s:
                s.execute("CREATE TRIGGER stop_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
            refused = self.call(port,ids,"sensor-a","reading",cli.sample(1,0),lease=lease,status=503)
            self.assertEqual(refused["receipt"]["effect_state"],"FAILED")
            self.assertIsNone(refused["receipt"]["audit_ref"])
            with sqlite3.connect(db) as s:
                s.execute("DROP TRIGGER stop_audit")
                s.execute("CREATE TRIGGER stop_effect BEFORE INSERT ON reading BEGIN SELECT RAISE(ABORT,'fixture'); END")
            refused = self.call(port,ids,"sensor-a","reading",cli.sample(1,0),lease=lease,status=503)
            self.assertEqual(refused["receipt"]["reason_code"],"storage_rolled_back")
            self.assertEqual(sql(db,"SELECT operation FROM audit"),[("connect",)])
            self.assertEqual(sql(db,"SELECT count(*) FROM reading"),[(0,)])
            self.assertEqual(sql(db,"SELECT last_seq FROM device WHERE name='sensor-a'"),[(0,)])

    def test_09_runtime_denial(self):
        ids = cli.fixture_credentials()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            denied = root/"deny-output.tarl"
            denied.write_text('when action == "import" and target == "thirst::json" => ALLOW\n'
                              'when action == "import" and target == "thirst::collections" => ALLOW\n'
                              'when action == "read" and target == "stdin" => ALLOW\nwhen true => DENY\n')
            app = service.App(root/"room.sqlite3",ids)
            try:
                with patch.object(service,"POLICY",denied):
                    status,result = app.call("connect","sensor-a",ids["sensor-a"],"",{})
                    self.assertEqual(status,503)
                    self.assertEqual(result["receipt"]["effect_state"],"NOT_EXECUTED")
                    self.assertEqual(result["receipt"]["reason_code"],"runtime_unavailable")
                self.assertEqual(sql(root/"room.sqlite3","SELECT count(*) FROM audit"),[(0,)])
                self.assertEqual(sql(root/"room.sqlite3","SELECT lease_hash FROM device"),[(None,),(None,)])
            finally:
                app.close()

    def test_10_entry_and_registration(self):
        validate("register",self.entry("registration"))
        with self.room() as (port,db,ids):
            env = {**os.environ,cli.ENV_NAMES["observer"]:ids["observer"]}
            outcome = self.entry("request","monitor","--identity","observer","--port",str(port),data=b"{}",env=env)
            self.assertEqual([x["device"] for x in outcome["result"]["devices"]],list(service.DEVICES))
            validate("receipt",outcome["receipt"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
