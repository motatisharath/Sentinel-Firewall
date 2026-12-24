"""Validated, signed local policy channel. No shell commands or arbitrary filters."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import uuid

DEFAULT_SETTINGS = dict(scan_ports=20, syn_burst=100, connection_rate=60, auto_block=False, auto_seconds=60)
LIMITS = dict(scan_ports=(5,200), syn_burst=(20,2000), connection_rate=(10,1000), auto_seconds=(15,300))


def normalize_rule(kind, value):
    if kind == "ip":
        a=ipaddress.IPv4Address(str(value).strip())
        if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local or int(a)==0xffffffff:
            raise ValueError("Use a valid unicast IPv4 address")
        value=str(a)
    elif kind == "port":
        if not re.fullmatch(r"[0-9]{1,5}", str(value).strip()):
            raise ValueError("Enter a TCP/UDP port from 1 to 65535")
        n=int(value)
        if not 1<=n<=65535: raise ValueError("Invalid port")
        value=str(n)
    elif kind == "domain":
        value=str(value).strip().rstrip(".").lower().encode("idna").decode("ascii")
        if len(value)>253 or "." not in value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in value.split(".")):
            raise ValueError("Enter a hostname such as example.com, without a URL or wildcard")
        try: ipaddress.ip_address(value)
        except ValueError: pass
        else: raise ValueError("Use the IP rule for IP addresses")
    else: raise ValueError("Unknown rule type")
    return {"kind":kind,"value":value,"id":kind+":"+value}


def validate_policy(data):
    if not isinstance(data,dict):raise ValueError("Invalid policy")
    rules=data.get("rules")
    settings=data.get("settings")
    if not isinstance(rules,list) or len(rules)>48 or not isinstance(settings,dict):
        raise ValueError("Invalid policy or too many rules")
    result=[]
    for row in rules:
        if not isinstance(row,dict): raise ValueError("Invalid rule")
        r=normalize_rule(row.get("kind"),row.get("value"))
        if r["id"] not in [x["id"] for x in result]: result.append(r)
    if sum(r["kind"]=="domain" for r in result)>8: raise ValueError("Maximum eight domain rules")
    checked=dict(DEFAULT_SETTINGS)
    for k,(lo,hi) in LIMITS.items():
        n=settings.get(k,DEFAULT_SETTINGS[k])
        if type(n) is not int or not lo<=n<=hi: raise ValueError(f"{k} must be {lo}–{hi}")
        checked[k]=n
    if type(settings.get("auto_block",False)) is not bool: raise ValueError("Invalid automatic blocking setting")
    checked["auto_block"]=settings.get("auto_block",False)
    return {"rules":result,"settings":checked}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("utf-8")


def signed(payload,key):
    return {"payload":payload,"signature":hmac.new(key,canonical(payload),hashlib.sha256).hexdigest()}


def verified(envelope,key):
    data=envelope["payload"]
    if not hmac.compare_digest(signed(data,key)["signature"],str(envelope["signature"])):
        raise ValueError("Invalid policy signature")
    return data


def read_json(path,max_size=2_000_000):
    with Path(path).open("rb") as f: data=f.read(max_size+1)
    if len(data)>max_size: raise ValueError("State file too large")
    return json.loads(data)


def atomic_write(path,data):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+"."+uuid.uuid4().hex+".tmp")
    try:
        tmp.write_text(json.dumps(data,indent=2),encoding="utf-8")
        for i in range(5):
            try: os.replace(tmp,path); break
            except PermissionError:
                if i==4: raise
                time.sleep(.05)
    finally: tmp.unlink(missing_ok=True)


def compile_filter(policy,network,gateway,resolutions,automatic=()):
    """Only forwarded traffic associated with the hotspot IPv4 subnet."""
    network=ipaddress.IPv4Network(network); gateway=ipaddress.IPv4Address(gateway)
    lo=network.network_address+1; hi=network.broadcast_address-1
    if lo>hi or gateway not in network: raise ValueError("Invalid hotspot network")
    src=f"(ip.SrcAddr >= {lo} and ip.SrcAddr <= {hi} and ip.SrcAddr != {gateway})"
    dst=f"(ip.DstAddr >= {lo} and ip.DstAddr <= {hi} and ip.DstAddr != {gateway})"
    scope=f"({src} or {dst})"
    clauses=[]; rows=[]
    for r in [*policy["rules"],*(normalize_rule("ip",v) | {"automatic":True} for v in automatic)]:
        kind,val=r["kind"],r["value"]; parts=[]; addresses=[]
        if kind=="port":
            parts=[f"(({src} and (tcp.DstPort == {val} or udp.DstPort == {val})) or ({dst} and (tcp.SrcPort == {val} or udp.SrcPort == {val})))"]
        else:
            candidates=[val] if kind=="ip" else resolutions.get(val,[])
            for v in candidates:
                a=ipaddress.IPv4Address(v)
                if a in (gateway,network.network_address,network.broadcast_address) or a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local: continue
                if kind=="domain" and not a.is_global: continue
                addresses.append(str(a))
                parts.append(f"(ip.SrcAddr == {a} or ip.DstAddr == {a})")
        rows.append(dict(r, state="applied" if parts else "unresolved" if kind=="domain" else "excluded", resolved=addresses))
        clauses.extend(parts)
    return (f"ip and {scope} and ("+" or ".join(clauses)+")" if clauses else None),rows
