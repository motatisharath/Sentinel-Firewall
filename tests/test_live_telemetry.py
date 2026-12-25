import ipaddress
import json
from datetime import datetime,timezone,timedelta
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"windows_agent"))
from agent import Traffic,clean_mac,clean_name
from backend import wsl_console as console

class LiveTelemetryTests(unittest.TestCase):
    def test_name_tracking_and_mac_change(self):
        t=Traffic(ipaddress.IPv4Network("192.168.137.0/24"),ipaddress.IPv4Address("192.168.137.1"))
        old="02:00:00:00:00:01";new="02:00:00:00:00:02"
        t.remember_dhcp(old,b"Phone")
        t.record("192.168.137.65","192.0.2.3",100,old)
        t.record("192.0.2.3","192.168.137.65",200,None,old)
        r=t.snapshot()[0];self.assertEqual(r["hostname"],"Phone");self.assertEqual(r["hostname_source"],"DHCP")
        self.assertEqual((r["upload_bytes"],r["download_bytes"]),(100,200))
        t.record("192.168.137.65","192.0.2.3",50,new)
        self.assertIsNone(t.snapshot()[0]["hostname"])
        t.remember_ptr("192.168.137.65",old,"Old phone")
        self.assertIsNone(t.snapshot()[0]["hostname"])
        t.remember_ptr("192.168.137.65",new,"New phone")
        self.assertEqual(t.snapshot()[0]["hostname_source"],"Reverse DNS")
    def test_clean_names(self):
        self.assertEqual(clean_name(b"Test\x00Phone."),"TestPhone")
        self.assertIsNone(clean_mac("ff:ff:ff:ff:ff:ff"))
        self.assertEqual(clean_mac("02-00-00-00-00-01"),"02:00:00:00:00:01")
        self.assertIsNone(console.safe_mac("not a MAC"))
    def fixture(self,stamp):
        return dict(schema_version=2,session_id="test-live",status="running",updated_at=stamp.isoformat(),
                    network="192.168.137.0/24",gateway="192.168.137.1",interface="test",
                    sample_interval=.5,history=[
                    dict(time=(stamp-timedelta(seconds=.5)).isoformat(),download=100,upload=40),
                    dict(time=stamp.isoformat(),download=300,upload=20)],
                    clients=[dict(ip="192.168.137.65",last_seen=stamp.timestamp(),mac="02:00:00:00:00:01",hostname="Phone",hostname_source="DHCP",
                    upload_packets=2,download_packets=3,upload_bytes=40,download_bytes=100,upload_bytes_per_second=20,download_bytes_per_second=300)])
    def test_history_and_compatibility(self):
        now=datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"hotspot.json";d=self.fixture(now);f.write_text(json.dumps(d))
            snap=console.read_hotspot(f,now.timestamp())
            self.assertTrue(snap["live"]);self.assertEqual(snap["sample_interval"],.5)
            self.assertEqual(snap["clients"][0]["hostname"],"Phone")
            self.assertEqual(len(snap["samples"]),2)
            a=console.traffic_state(f);b=console.traffic_state(f)
            self.assertEqual(a["history"],b["history"]);self.assertEqual(len(a["history"]),2)
            self.assertNotIn("samples",a["hotspot"])
            d.pop("history");d.pop("sample_interval");d["session_id"]="old-agent"
            d["clients"][0].pop("hostname");d["clients"][0].pop("mac")
            f.write_text(json.dumps(d));old=console.traffic_state(f)
            self.assertEqual(len(old["history"]),1);self.assertIsNone(old["hotspot"]["sample_interval"])
            self.assertIsNone(old["hotspot"]["clients"][0]["hostname"])
            self.assertFalse(console.read_hotspot(f,now.timestamp()+20)["live"])
    def test_invalid_samples(self):
        now=datetime.now(timezone.utc);d=self.fixture(now)
        d["history"].extend([dict(time=(now+timedelta(seconds=1)).isoformat(),download=1,upload=1),dict(time=now.isoformat(),download=-1,upload=1)])
        self.assertEqual(len(console.sample_history(d,now)),2)
if __name__=="__main__":unittest.main()
