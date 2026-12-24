"""Windows-only passive security analysis and scoped, temporary WinDivert rules."""
import argparse
from collections import Counter, defaultdict, deque, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import secrets
import socket
import subprocess
import json
import sys
import threading
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sentinel_policy import DEFAULT_SETTINGS, atomic_write, compile_filter, normalize_rule, read_json, validate_policy, verified
from agent import discover


def iso():
    return datetime.now(timezone.utc).isoformat()


def tls_sni(raw):
    """Extract only a complete, unencrypted TLS ClientHello SNI. No reassembly."""
    try:
        if len(raw)<9 or raw[0]!=22 or raw[5]!=1: return None
        record_end=5+int.from_bytes(raw[3:5],"big")
        end=9+int.from_bytes(raw[6:9],"big")
        if record_end>len(raw) or end>record_end: return None
        p=9+34
        p+=1+raw[p]
        p+=2+int.from_bytes(raw[p:p+2],"big")
        p+=1+raw[p]
        stop=p+2+int.from_bytes(raw[p:p+2],"big"); p+=2
        if stop>end: return None
        while p+4<=stop:
            typ=int.from_bytes(raw[p:p+2],"big"); size=int.from_bytes(raw[p+2:p+4],"big");p+=4
            if p+size>stop:return None
            if typ==0 and size>=5 and raw[p+2]==0:
                n=int.from_bytes(raw[p+3:p+5],"big")
                if n<=size-5:return normalize_rule("domain",raw[p+5:p+5+n].decode("ascii"))["value"]
            p+=size
    except (ValueError,IndexError,UnicodeError):
        return None
    return None


class DomainActivity:
    """Bounded per-client hostname evidence, not traffic volume or browsing history."""
    def __init__(self, limit=2048):
        self.limit=limit
        self.rows=OrderedDict()

    def record(self, client, name, source, destination, at):
        key=(client,name,source)
        row=self.rows.pop(key,{"client":client,"name":name,"source":source,"observations":0})
        row.update(last_seen=at,destination=destination,observations=row["observations"]+1)
        self.rows[key]=row
        while len(self.rows)>self.limit:self.rows.popitem(last=False)

    def snapshot(self, limit=200):
        return [dict(x) for x in list(self.rows.values())[-limit:][::-1]]


def analyze_syn(samples,settings,now):
    scans=defaultdict(set); bursts=Counter(); connections=defaultdict(set)
    for at,src,dst,sport,dport in samples:
        if now-at<=10:
            scans[(src,dst)].add(dport); connections[src].add((dst,sport,dport))
        if now-at<=5: bursts[(src,dst,dport)]+=1
    out=[]
    for (src,dst),ports in scans.items():
        if len(ports)>=settings["scan_ports"]:out.append(("Port scan suspicion",src,dst,len(ports),"distinct TCP destination ports in 10 s"))
    for (src,dst,port),n in bursts.items():
        if n>=settings["syn_burst"]:out.append(("SYN burst suspicion",src,dst,n,f"TCP SYN observations to port {port} in 5 s"))
    for src,flows in connections.items():
        if len(flows)>=settings["connection_rate"]:out.append(("High connection rate",src,"multiple destinations",len(flows),"distinct TCP SYN tuples in 10 s"))
    return out


def resolve_domain(name):
    return sorted({str(a) for info in socket.getaddrinfo(name,None,socket.AF_INET,socket.SOCK_STREAM) if (a:=ipaddress.IPv4Address(info[4][0])).is_global})[:24]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",required=True,type=Path)
    parser.add_argument("--interface-index",type=int)
    args=parser.parse_args()
    from pydivert import WinDivert,Layer,Flag
    from scapy.all import AsyncSniffer,conf,IP,TCP,UDP,ICMP,DNS,DNSQR
    runtime=args.runtime; runtime.mkdir(parents=True,exist_ok=True)
    import msvcrt
    instance_lock=(runtime/"security-agent.lock").open("a+b")
    if instance_lock.tell()==0:instance_lock.write(b"0");instance_lock.flush()
    instance_lock.seek(0)
    try:msvcrt.locking(instance_lock.fileno(),msvcrt.LK_NBLCK,1)
    except OSError:raise RuntimeError("Another Sentinel security agent is already running")
    selected=discover(args.interface_index)
    index=selected["InterfaceIndex"]; gateway=ipaddress.IPv4Address(selected["IPAddress"])
    net=ipaddress.IPv4Network(f"{gateway}/{selected['PrefixLength']}",strict=False)
    adapter=conf.ifaces.dev_from_index(index)
    if "Wi-Fi Direct Virtual Adapter" not in str(adapter.name)+" "+str(getattr(adapter,"description","")):raise RuntimeError("Hotspot adapter mismatch")
    # Verify access without matching or blocking any traffic.
    probe=WinDivert("false",layer=Layer.NETWORK_FORWARD,flags=Flag.DROP);probe.open();probe.close()
    key=secrets.token_bytes(32); session=uuid.uuid4().hex
    key_path=runtime/"security.key"; key_path.write_bytes(key)
    policy=dict(rules=[],settings=dict(DEFAULT_SETTINGS)); revision="initial"; requested="initial"
    lock=threading.Lock(); syn=deque(maxlen=16000); events=deque(maxlen=180)
    protocols=Counter(); destinations=Counter(); names=Counter(); domain_activity=DomainActivity(); cooldown={}
    automatic={}; resolutions={}; futures={}; dns_refresh={}; resolved_at={}; neighbors={}; pool=ThreadPoolExecutor(max_workers=2)
    handle=None; compiled=None; applied=[]; error=""; last_topology=0; ready=threading.Event()
    def event(kind,message,**fields):
        events.appendleft(dict(id=uuid.uuid4().hex,time=iso(),kind=kind,message=message,**fields))
    def client(a):
        return a in net and a not in (gateway,net.network_address,net.broadcast_address) and not a.is_multicast
    def bounded(counter,k,n=1):
        if k in counter or len(counter)<2048:counter[k]+=n
    def packet(p):
        if IP not in p:return
        ip=p[IP];src=ipaddress.IPv4Address(ip.src);dst=ipaddress.IPv4Address(ip.dst)
        outbound=client(src); inbound=client(dst)
        if not(outbound or inbound):return
        proto="TCP" if TCP in p else "UDP" if UDP in p else "ICMP" if ICMP in p else "Other IPv4"
        name=None; name_type=None; tcp=p[TCP] if TCP in p else None
        if outbound and DNS in p and p[DNS].qr==0:
            try:
                questions=p[DNS].qd
                question=questions if isinstance(questions,DNSQR) else questions[0]
                name=normalize_rule("domain",question.qname.decode("ascii"))["value"]
                name_type="DNS"
            except (ValueError,IndexError,TypeError,AttributeError):pass
        if outbound and name is None and tcp is not None and tcp.dport==443:
            name=tls_sni(bytes(tcp.payload));name_type="TLS SNI"
        with lock:
            bounded(protocols,proto)
            if outbound:
                bounded(destinations,str(dst))
                if name:
                    bounded(names,(name,name_type))
                    domain_activity.record(str(src),name,name_type,str(dst),time.time())
                if tcp is not None and int(tcp.flags)&0x12==0x02:
                    syn.append((time.monotonic(),str(src),str(dst),int(tcp.sport),int(tcp.dport)))
    def publish(status):
        with lock:
            prot=dict(protocols); dest=[dict(ip=k,packets=v) for k,v in destinations.most_common(16)]
            observed_names=[dict(name=k[0],source=k[1],observations=v) for k,v in names.most_common(16)]
            activity=domain_activity.snapshot()
        atomic_write(runtime/"security.json",dict(schema_version=1,session_id=session,updated_at=iso(),status=status,
            ready=status=="running",capture_ready=status=="running",gateway=str(gateway),network=str(net),
            policy=policy,requested_revision=requested,applied_revision=revision,active_rules=applied,
            automatic_blocks=[dict(ip=ip,remaining_seconds=max(0,round(until-time.monotonic()))) for ip,until in automatic.items() if any(r.get("automatic") and r["value"]==ip and r["state"]=="applied" for r in applied)],
            error=error,neighbors=neighbors,protocols=prot,destinations=dest,names=observed_names,domain_activity=activity,events=list(events)))
    event("Agent","Windows security agent started; no blocking rules active.")
    sniffer=AsyncSniffer(iface=adapter,filter=f"ip and net {net}",store=False,prn=packet,started_callback=ready.set)
    sniffer.start()
    try:
        if not ready.wait(5):raise RuntimeError("Capture did not start")
        print(f"Sentinel security agent: {net}; no blocking rules by default.",flush=True)
        while True:
            now=time.monotonic()
            if not sniffer.running:raise RuntimeError("Packet capture stopped")
            if now-last_topology>20:
                check=discover(index)
                if check["IPAddress"]!=str(gateway) or check["PrefixLength"]!=net.prefixlen:
                    raise RuntimeError("Hotspot configuration changed; restart the agent.")
                last_topology=now
                try:
                    command=f"ConvertTo-Json -InputObject @(Get-NetNeighbor -InterfaceIndex {int(index)} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object IPAddress,LinkLayerAddress,State) -Compress"
                    result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],capture_output=True,text=True,check=True,timeout=5)
                    neighbors={r["IPAddress"]:r["LinkLayerAddress"] for r in json.loads(result.stdout) if client(ipaddress.IPv4Address(r["IPAddress"])) and r.get("LinkLayerAddress") and r["LinkLayerAddress"]!="00-00-00-00-00-00"}
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
                    neighbors={}
            # Only signed, fresh requests for this exact running session are accepted.
            try:
                cmd=verified(read_json(runtime/"policy-request.json"),key)
                if cmd["session_id"]==session and cmd["revision"]!=requested and abs(time.time()-float(cmd["issued_at"]))<=30:
                    next_policy=validate_policy(cmd["policy"])
                    for r in next_policy["rules"]:
                        if r["kind"]=="ip" and ipaddress.IPv4Address(r["value"]) in (gateway,net.network_address,net.broadcast_address):
                            raise ValueError("Gateway/network/broadcast cannot be blocked")
                    requested=str(cmd["revision"])
                    policy=next_policy
                    event("Policy","New validated policy received.")
            except (OSError,ValueError,KeyError,TypeError,OverflowError,AttributeError):
                pass
            domains={r["value"] for r in policy["rules"] if r["kind"]=="domain"}
            for domain in list(resolutions):
                if domain not in domains or now-resolved_at.get(domain,0)>180:resolutions.pop(domain,None)
            for domain,future in list(futures.items()):
                if future.done():
                    try:
                        res=future.result()
                        if domain in domains:resolutions[domain]=res;resolved_at[domain]=now
                    except OSError:
                        resolutions.pop(domain,None)
                    futures.pop(domain)
            for domain in domains:
                if domain not in futures and now-dns_refresh.get(domain,-1e9)>60:
                    dns_refresh[domain]=now;futures[domain]=pool.submit(resolve_domain,domain)
            with lock:
                while syn and now-syn[0][0]>10:syn.popleft()
                snapshot=list(syn)
            settings=policy["settings"]
            for typ,src,dst,n,evidence in analyze_syn(snapshot,settings,now):
                k=(typ,src,dst)
                if now-cooldown.get(k,-1e9)<30:continue
                cooldown[k]=now
                event("Detection",typ,client=src,destination=dst,observations=n,evidence=evidence,severity="warning")
                if settings["auto_block"] and typ!="High connection rate" and len(automatic)<8 and src not in automatic and client(ipaddress.IPv4Address(src)):
                    automatic[src]=now+settings["auto_seconds"]
                    event("Response","Temporary client block requested",client=src)
            cooldown={k:v for k,v in cooldown.items() if now-v<120}
            automatic={ip:until for ip,until in automatic.items() if settings["auto_block"] and until>now}
            new_filter,new_rows=compile_filter(policy,net,gateway,resolutions,automatic)
            if new_filter!=compiled or requested!=revision or error:
                try:
                    if new_filter!=compiled:
                        next_handle=None
                        if new_filter:
                            next_handle=WinDivert(new_filter,layer=Layer.NETWORK_FORWARD,flags=Flag.DROP);next_handle.open()
                        if handle:handle.close()
                        handle=next_handle;compiled=new_filter
                    applied=new_rows;revision=requested;error=""
                    event("Firewall","Policy applied to the forwarding layer.",active=sum(r["state"]=="applied" for r in applied))
                except (OSError,ValueError) as exc:
                    # Fail open instead of retaining expired or superseded blocks.
                    if handle:handle.close()
                    handle=None;compiled=None;applied=[]
                    error="WinDivert policy application failed: "+str(exc)[:200]
            else:applied=new_rows
            publish("running")
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        error=str(exc)[:200];event("Agent","Security agent stopped due to an error")
        raise
    finally:
        if handle:handle.close()
        if sniffer.running:sniffer.stop()
        pool.shutdown(wait=False,cancel_futures=True)
        applied=[];automatic={};publish("stopped")
        print("Sentinel security agent stopped; temporary WinDivert handles closed.",flush=True)


if __name__=="__main__":main()
