"""Authenticated dashboard handlers call this narrow signed policy channel."""
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import threading
import time
import uuid
from sentinel_policy import DEFAULT_SETTINGS, atomic_write, normalize_rule, read_json, signed, validate_policy, verified

LOCK=threading.Lock()
def runtime():
    return Path(os.environ.get("SENTINEL_HOTSPOT_STATE","/mnt/d/Projects/sentinel-runtime/hotspot.json")).parent

def state():
    fallback=dict(ready=False,capture_ready=False,status="unavailable",session_id=None,policy=dict(rules=[],settings=dict(DEFAULT_SETTINGS)),active_rules=[],automatic_blocks=[],protocols={},destinations=[],names=[],events=[],error="",pending=False)
    try:
        data=read_json(runtime()/"security.json")
        stamp=datetime.fromisoformat(data["updated_at"])
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
        if data["schema_version"]!=1:raise ValueError("Unknown schema")
        live=data["status"]=="running" and -5<=age<=10
        data["ready"]=bool(data.get("ready")) and live
        data["capture_ready"]=bool(data.get("capture_ready")) and live
        data["policy"]=validate_policy(data["policy"])
        data["pending"]=False
        if live:
            try:
                cmd=verified(read_json(runtime()/"policy-request.json"),(runtime()/"security.key").read_bytes())
                data["pending"]=cmd["session_id"]==data["session_id"] and cmd["revision"]!=data.get("applied_revision") and abs(time.time()-float(cmd["issued_at"]))<=30
            except (OSError,ValueError,KeyError,TypeError):pass
        else:
            data["status"]="stale" if data["status"]=="running" else data["status"]
            # Stale snapshots are never reported as active rules.
            data["active_rules"]=[]
            data["automatic_blocks"]=[]
            data["neighbors"]={}
        return {**fallback,**data}
    except (OSError,ValueError,KeyError,TypeError,OverflowError,AttributeError):
        return fallback

def change(data):
    if not isinstance(data,dict):raise ValueError("Invalid JSON request")
    with LOCK:
        s=state()
        if not s["ready"]:raise RuntimeError("Windows security agent is not running")
        if s["pending"] and not s.get("error"):raise RuntimeError("Previous request is awaiting the Windows agent")
        policy=s["policy"]
        action=data.get("action")
        if action=="add":
            r=normalize_rule(data.get("kind"),data.get("value"))
            if r["kind"]=="ip":
                net=ipaddress.IPv4Network(s["network"])
                ip=ipaddress.IPv4Address(r["value"])
                if ip in (ipaddress.IPv4Address(s["gateway"]),net.network_address,net.broadcast_address):
                    raise ValueError("Gateway/network/broadcast cannot be blocked")
            if r["id"] not in [x["id"] for x in policy["rules"]]:policy["rules"].append(r)
        elif action=="remove":
            policy["rules"]=[r for r in policy["rules"] if r["id"]!=data.get("id")]
        elif action=="clear":
            policy["rules"]=[];policy["settings"]["auto_block"]=False
        elif action=="settings":
            if not isinstance(data.get("settings"),dict):raise ValueError("Missing settings")
            policy["settings"].update(data["settings"])
        else:raise ValueError("Unsupported action")
        policy=validate_policy(policy)
        key=(runtime()/"security.key").read_bytes()
        if len(key)!=32:raise RuntimeError("Invalid security agent session key")
        revision=uuid.uuid4().hex
        cmd=dict(session_id=s["session_id"],revision=revision,issued_at=time.time(),policy=policy)
        atomic_write(runtime()/"policy-request.json",signed(cmd,key))
        return dict(success=True,revision=revision,message="Request queued for Windows security agent.")
