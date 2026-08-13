"""Generate a small deterministic Ethernet/IPv4/TCP PCAP for local tests."""
import struct,time
from dpi.pcap_reader import PcapGlobalHeader,PcapWriter

def mac(x):return bytes.fromhex(x.replace(":",""))
def ip(x):return bytes(map(int,x.split(".")))
def eth(src,dst,typ=0x0800):return mac(dst)+mac(src)+struct.pack("!H",typ)
def tcp(src,dst,sp,dp,flags,payload=b"",seq=1,ack=0):
 h=struct.pack("!HHIIBBHHH",sp,dp,seq,ack,5<<4,flags,65535,0,0)
 total=20+len(payload);return h+payload
def ipv4(src,dst,proto,payload):
 total=20+len(payload);return struct.pack("!BBHHHBBH4s4s",0x45,0,total,1,0,64,proto,0,ip(src),ip(dst))+payload
def tls_client_hello(host):
 name=host.encode();sni=struct.pack("!H",len(name)+3)+b"\x00"+struct.pack("!H",len(name))+name
 ext=struct.pack("!HH",0,len(sni))+sni
 body=b"\x03\x03"+bytes(32)+b"\x00"+struct.pack("!H",2)+b"\x13\x01"+b"\x01\x00"+struct.pack("!H",len(ext))+ext
 hs=b"\x01"+len(body).to_bytes(3,"big")+body
 return b"\x16\x03\x03"+struct.pack("!H",len(hs))+hs

def main():
 h=PcapGlobalHeader(0xa1b2c3d4,2,4,0,0,65535,1,"<","us");w=PcapWriter("test_dpi.pcap",h);w.open();now=int(time.time())
 for i,host in enumerate(("www.youtube.com","www.google.com")):
  pay=tls_client_hello(host);pkt=eth("00:11:22:33:44:55","66:77:88:99:aa:bb")+ipv4("192.168.1.50","142.250.1.1",6,tcp(50000+i,443,50000+i,443,0x18,pay));w.write_packet(now+i,0,pkt)
 w.close();print("Created test_dpi.pcap")
if __name__=="__main__":main()
