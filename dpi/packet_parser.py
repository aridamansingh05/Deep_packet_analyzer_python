import struct
from dataclasses import dataclass
from .types import ip_to_int
ETH_IPV4=0x0800;ETH_IPV6=0x86dd;ETH_ARP=0x0806;TCP=6;UDP=17
FIN=1;SYN=2;RST=4;PSH=8;ACK=16;URG=32
@dataclass
class ParsedPacket:
 timestamp_sec:int=0;timestamp_usec:int=0;src_mac:str="";dest_mac:str="";ether_type:int=0;has_ip:bool=False;ip_version:int=0;src_ip:str="";dest_ip:str="";protocol:int=0;ttl:int=0;has_tcp:bool=False;has_udp:bool=False;src_port:int=0;dest_port:int=0;tcp_flags:int=0;seq_number:int=0;ack_number:int=0;payload_length:int=0;payload_data:bytes=b"";ip_header_offset:int=14;transport_offset:int=0;payload_offset:int=0
class PacketParser:
 @staticmethod
 def mac_to_string(x):return ":".join(f"{b:02x}" for b in x[:6])
 @staticmethod
 def ip_to_string(v):return ".".join(str((v>>(8*i))&255) for i in range(4))
 @staticmethod
 def protocol_to_string(p):return {1:"ICMP",6:"TCP",17:"UDP"}.get(p,f"Protocol {p}")
 @staticmethod
 def tcp_flags_to_string(f):return " ".join(n for b,n in ((FIN,"FIN"),(SYN,"SYN"),(RST,"RST"),(PSH,"PSH"),(ACK,"ACK"),(URG,"URG")) if f&b) or "NONE"
 @staticmethod
 def parse(h,data):
  p=ParsedPacket(h.ts_sec,h.ts_usec);n=len(data)
  if n<14:return None
  p.dest_mac=PacketParser.mac_to_string(data[:6]);p.src_mac=PacketParser.mac_to_string(data[6:12]);et=struct.unpack("!H",data[12:14])[0];off=14
  while et in (0x8100,0x88a8,0x9100):
   if n<off+4:return None
   et=struct.unpack("!H",data[off+2:off+4])[0];off+=4
  p.ether_type=et;p.ip_header_offset=off
  if et!=ETH_IPV4:return p
  if n<off+20:return None
  vihl=data[off];ihl=(vihl&15)*4
  if vihl>>4!=4 or ihl<20 or n<off+ihl:return None
  total=struct.unpack("!H",data[off+2:off+4])[0];p.has_ip=True;p.ip_version=4;p.ttl=data[off+8];p.protocol=data[off+9]
  p.src_ip=PacketParser.ip_to_string(struct.unpack("!I",data[off+12:off+16])[0]);p.dest_ip=PacketParser.ip_to_string(struct.unpack("!I",data[off+16:off+20])[0]);tr=off+ihl;p.transport_offset=tr
  if p.protocol==TCP:
   if n<tr+20:return p
   p.has_tcp=True;p.src_port,p.dest_port=struct.unpack("!HH",data[tr:tr+4]);p.seq_number,p.ack_number=struct.unpack("!II",data[tr+4:tr+12]);do=(data[tr+12]>>4)*4
   if do<20 or n<tr+do:return p
   p.tcp_flags=data[tr+13];p.payload_offset=tr+do
  elif p.protocol==UDP:
   if n<tr+8:return p
   p.has_udp=True;p.src_port,p.dest_port=struct.unpack("!HH",data[tr:tr+4]);p.payload_offset=tr+8
  else:p.payload_offset=tr
  if p.payload_offset<n:p.payload_data=data[p.payload_offset:];p.payload_length=len(p.payload_data)
  return p
