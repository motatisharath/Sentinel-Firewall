import importlib.util
from datetime import datetime, timezone, timedelta
import ipaddress
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from sentinel_policy import DEFAULT_SETTINGS, normalize_rule, validate_policy, signed, verified, compile_filter, atomic_write, read_json
from backend.security_control import change, state
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"windows_agent"))
from security_agent import analyze_syn,tls_sni,DomainActivity

class SecurityTests(unittest.TestCase):
    def policy(self,*rules):
        return validate_policy({"rules":list(rules),"settings":DEFAULT_SETTINGS})
    def test_validation(self):
        for kind,value in [("ip","192.168.1.2 or true"),("port","65536"),("domain","https://example.com"),("port","80 or true"),("ip","127.0.0.1")]:
            with self.subTest(kind=kind,value=value), self.assertRaises(ValueError):normalize_rule(kind,value)
        self.assertEqual(normalize_rule("domain","EXAMPLE.COM.")["value"],"example.com")
        with self.assertRaises(ValueError):validate_policy({"rules":[],"settings":{"scan_ports":True}})
    def test_signature(self):
        key=b"x"*32; e=signed({"a":1},key)
        self.assertEqual(verified(e,key),{"a":1})
        e["payload"]["a"]=2
        with self.assertRaises(ValueError):verified(e,key)
    def test_filter(self):
        net="192.168.137.0/24"; gw="192.168.137.1"
        self.assertEqual(compile_filter(self.policy(),net,gw,{}),(None,[]))
        f,rows=compile_filter(self.policy(normalize_rule("ip","192.168.137.65"),normalize_rule("port","443"),normalize_rule("domain","example.com")),net,gw,{"example.com":["93.184.215.14","127.0.0.1"]})
        for x in ("192.168.137.65","192.168.137.1","192.168.137.254","tcp.DstPort == 443","93.184.215.14"):self.assertIn(x,f)
        self.assertNotIn("127.0.0.1",f)
        self.assertEqual([r["state"] for r in rows],["applied"]*3)
        f,rows=compile_filter(self.policy(normalize_rule("domain","example.com"),normalize_rule("ip",gw)),net,gw,{})
        self.assertIsNone(f);self.assertEqual([r["state"] for r in rows],["unresolved","excluded"])
    def test_detector(self):
        now=100; src="192.168.137.65"; dst="192.0.2.5"
        self.assertEqual(analyze_syn([(now,src,dst,40000,443)],DEFAULT_SETTINGS,now),[])
        a=analyze_syn([(now,src,dst,40000,i) for i in range(1,21)],DEFAULT_SETTINGS,now)
        self.assertIn("Port scan suspicion",[x[0] for x in a])
        a=analyze_syn([(now,src,dst,40000,443)]*100,DEFAULT_SETTINGS,now)
        self.assertIn("SYN burst suspicion",[x[0] for x in a])
        self.assertEqual(analyze_syn([(now-11,src,dst,40000,443)]*100,DEFAULT_SETTINGS,now),[])
    def test_tls(self):
        name=b"example.com"
        server=b"\x00"+len(name).to_bytes(2,"big")+name
        ext=b"\x00\x00"+(len(server)+2).to_bytes(2,"big")+len(server).to_bytes(2,"big")+server
        body=b"\x03\x03"+b"x"*32+b"\x00\x00\x02\x13\x01\x01\x00"+len(ext).to_bytes(2,"big")+ext
        hello=b"\x01"+len(body).to_bytes(3,"big")+body
        record=b"\x16\x03\x01"+len(hello).to_bytes(2,"big")+hello
        self.assertEqual(tls_sni(record),"example.com");self.assertIsNone(tls_sni(record[:-1]))
    def test_domain_activity(self):
        d=DomainActivity(limit=2)
        d.record("192.168.137.65","example.com","DNS","192.168.137.1",1)
        d.record("192.168.137.65","example.com","DNS","192.168.137.1",2)
        self.assertEqual(d.snapshot()[0]["observations"],2)
        self.assertEqual(d.snapshot()[0]["last_seen"],2)
        d.record("192.168.137.66","example.com","TLS SNI","93.184.215.14",3)
        d.record("192.168.137.65","another.example","DNS","192.168.137.1",4)
        self.assertEqual(len(d.snapshot()),2)
        self.assertEqual(d.snapshot()[1]["client"],"192.168.137.66")
        self.assertEqual(d.snapshot(1)[0]["name"],"another.example")

    def test_control(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{"SENTINEL_HOTSPOT_STATE":tmp+"/hotspot.json"}):
            p=Path(tmp);key=b"x"*32;(p/"security.key").write_bytes(key)
            d=dict(schema_version=1,updated_at=datetime.now(timezone.utc).isoformat(),status="running",ready=True,capture_ready=True,session_id="test",policy=self.policy(),gateway="192.168.137.1",network="192.168.137.0/24",applied_revision="initial")
            atomic_write(p/"security.json",d)
            self.assertTrue(state()["ready"])
            with self.assertRaises(ValueError):change({"action":"add","kind":"ip","value":d["gateway"]})
            r=change({"action":"add","kind":"ip","value":"192.168.137.65"})
            self.assertTrue(r["success"]);self.assertTrue(state()["pending"])
            self.assertEqual(verified(read_json(p/"policy-request.json"),key)["policy"]["rules"][0]["value"],"192.168.137.65")
            with self.assertRaises(RuntimeError):change({"action":"clear"})
            d["updated_at"]=(datetime.now(timezone.utc)-timedelta(seconds=60)).isoformat()
            atomic_write(p/"security.json",d)
            self.assertFalse(state()["ready"])
            with self.assertRaises(RuntimeError):change({"action":"clear"})

if __name__=="__main__":unittest.main()
