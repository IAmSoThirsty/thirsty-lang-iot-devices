"""Executable local CLI and end-to-end synthetic integration demonstration."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
import os
from pathlib import Path
import secrets
import select
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from . import service

ENV_NAMES = {
    "sensor-a":"TL_IOT_SENSOR_A",
    "sensor-b":"TL_IOT_SENSOR_B",
    "operator":"TL_IOT_OPERATOR",
    "observer":"TL_IOT_OBSERVER",
}


def fixture_credentials():
    return {key:secrets.token_urlsafe(24) for key in ENV_NAMES}


def credentials_from_env():
    return {key:os.environ.get(env,"") for key,env in ENV_NAMES.items()}


def request(port, operation, actor, token, payload=None, *, lease="", raw=None, extra=None):
    connection = HTTPConnection("127.0.0.1",port,timeout=service.DEADLINE + 5)
    try:
        headers = {"Content-Type":"application/json","X-Fixture-Identity":actor,
                   "Authorization":f"Bearer {token}","X-Fixture-Lease":lease}
        if extra:
            headers.update(extra)
        connection.request("POST","/v1/"+operation,
                           service.encoded({} if payload is None else payload) if raw is None else raw,
                           headers=headers)
        response = connection.getresponse()
        body = response.read(16385)
        if len(body) > 16384:
            raise service.Refused("local_response_too_large")
        return response.status,service.decode(body)
    except (OSError, HTTPException, ValueError, RecursionError) as exc:
        raise service.Refused("loopback_request_failed") from exc
    finally:
        connection.close()


@contextmanager
def fixture_server(db, credentials):
    env = {**os.environ,**{v:credentials[k] for k,v in ENV_NAMES.items()}}
    with subprocess.Popen([sys.executable,"-m","tl_iot.cli","serve","--db",str(db),"--port","0"],
                          env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as process:
        try:
            if process.stdout is None or not select.select([process.stdout],[],[],35)[0]:
                raise service.Refused("fixture_server_did_not_start")
            startup = service.decode(process.stdout.readline(1024))
            if startup.get("host") != "127.0.0.1" or not 1 <= startup.get("port",0) <= 65535:
                raise service.Refused("invalid_fixture_server")
            yield startup["port"]
        except (ValueError,AttributeError) as exc:
            raise service.Refused("fixture_server_did_not_start") from exc
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()


def accepted(port, op, actor, auth, payload=None, *, lease=""):
    status, data = request(port,op,actor,auth[actor],payload,lease=lease)
    if status != 200 or data.get("receipt",{}).get("effect_state") != "COMMITTED":
        raise service.Refused("fixture_operation_refused")
    return data["result"]


def sample(seq,index):
    return {"seq":seq, "temperature_milli_c":21000+((seq+index)%8)*125,
            "humidity_bp":5100+((seq+2*index)%8)*15}


def demo():
    auth = fixture_credentials()
    with TemporaryDirectory(prefix="tl-iot-") as temp:
        with fixture_server(Path(temp,"room.sqlite3"),auth) as port:
            a = accepted(port,"connect","sensor-a",auth)
            b = accepted(port,"connect","sensor-b",auth)
            configured = accepted(port,"config","operator",auth,
                                  {"device":"sensor-a","sampling_sec":15,"revision":0})
            observed = accepted(port,"settings","sensor-a",auth,lease=a["lease"])
            for index, name, lease in ((0,"sensor-a",a["lease"]),(1,"sensor-b",b["lease"])):
                accepted(port,"reading",name,auth,sample(1,index),lease=lease)
            peer = accepted(port,"peer","sensor-a",auth,{"device":"sensor-b"},lease=a["lease"])
            reconnect = accepted(port,"connect","sensor-a",auth)
            old_status, _ = request(port,"reading","sensor-a",auth["sensor-a"],sample(2,0),lease=a["lease"])
            accepted(port,"reading","sensor-a",auth,sample(reconnect["next_seq"],0),lease=reconnect["lease"])
            monitor = accepted(port,"monitor","observer",auth)
            if old_status != 401 or configured != observed or peer["latest"]["seq"] != 1:
                raise service.Refused("demo_assertion_failed")
            return {"status":"PASS","scope":"synthetic-room-sensors","peer":peer,"monitor":monitor,
                    "old_session_status":old_status,"logical_elapsed_sec":observed["sampling_sec"]}


def port_num(value):
    n = int(value)
    if not 0 <= n <= 65535:
        raise argparse.ArgumentTypeError("expected port 0 through 65535")
    return n


def main(argv=None):
    p = argparse.ArgumentParser(description="Loopback-only Thirsty-Lang room-sensor simulator")
    sub = p.add_subparsers(dest="command",required=True)
    sub.add_parser("demo",help="Run a disposable, fully local two-sensor simulation.")
    sub.add_parser("registration",help="Describe the local HAP-1 adapter.")
    serve = sub.add_parser("serve",help="Start a loopback-only fixture server on an explicit local database.")
    serve.add_argument("--db",required=True,type=Path)
    serve.add_argument("--port",type=port_num,default=0)
    client = sub.add_parser("request",help="Read JSON on stdin; send only to a local fixture server.")
    client.add_argument("operation",choices=(*service.WRITES,*service.READS))
    client.add_argument("--identity",required=True,choices=tuple(ENV_NAMES))
    client.add_argument("--port",required=True,type=port_num)
    args = p.parse_args(argv)
    try:
        if args.command == "demo":
            value = demo()
        elif args.command == "registration":
            value = service.registration()
        elif args.command == "serve":
            app = service.App(args.db,credentials_from_env())
            try:
                with service.server(args.port,app) as http:
                    print(service.encoded({"host":"127.0.0.1","port":http.server_port}).decode(),flush=True)
                    http.serve_forever(poll_interval=0.15)
            finally:
                app.close()
            return 0
        else:
            body = sys.stdin.buffer.read(service.MAX_BODY+1)
            if len(body)>service.MAX_BODY or args.port == 0:
                raise service.Refused("invalid_local_request")
            status,value = request(args.port,args.operation,args.identity,
                                   os.environ.get(ENV_NAMES[args.identity],""),raw=body or b"{}",
                                   lease=os.environ.get("TL_IOT_LEASE",""))
            print(service.encoded(value).decode())
            return 0 if status == 200 else 1
        print(service.encoded(value).decode())
        return 0
    except (service.Refused, OSError, sqlite3.Error) as exc:
        reason = str(exc) if isinstance(exc, service.Refused) else "local_resource_unavailable"
        print(service.encoded({"error":reason}).decode(),file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
