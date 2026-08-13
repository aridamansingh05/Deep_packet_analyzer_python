import sys, os, struct, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from dpi.sni_extractor import SNIExtractor, HTTPHostExtractor, DNSExtractor
from dpi.types import sni_to_app_type, AppType
class CoreTests(unittest.TestCase):
    def test_sni(self):
        name=b"www.youtube.com"
        sni=struct.pack("!H",len(name)+3)+b"\x00"+struct.pack("!H",len(name))+name
        ext=struct.pack("!HH",0,len(sni))+sni
        body=b"\x03\x03"+bytes(32)+b"\x00"+struct.pack("!H",2)+b"\x13\x01"+b"\x01\x00"+struct.pack("!H",len(ext))+ext
        hs=b"\x01"+len(body).to_bytes(3,"big")+body
        p=b"\x16\x03\x03"+struct.pack("!H",len(hs))+hs
        self.assertEqual(SNIExtractor.extract(p),"www.youtube.com")
        self.assertEqual(sni_to_app_type("www.youtube.com"),AppType.YOUTUBE)
    def test_http(self):
        self.assertEqual(HTTPHostExtractor.extract(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),"example.com")
    def test_dns(self):
        q=b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"+b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
        self.assertEqual(DNSExtractor.extract_query(q),"www.example.com")
if __name__=="__main__": unittest.main()
