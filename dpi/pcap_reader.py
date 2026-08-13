import struct
from dataclasses import dataclass
@dataclass
class PcapGlobalHeader: magic_number:int; version_major:int; version_minor:int; thiszone:int; sigfigs:int; snaplen:int; network:int; endian:str="<"; ts_resolution:str="us"
@dataclass
class PcapPacketHeader: ts_sec:int; ts_usec:int; incl_len:int; orig_len:int
MAGIC={0xa1b2c3d4:("<","us"),0xd4c3b2a1:(">","us"),0xa1b23c4d:("<","ns"),0x4d3cb2a1:(">","ns")}
class PcapReader:
 def __init__(self,filename): self.filename=filename; self.file=None; self.global_header=None
 def open(self):
  self.file=open(self.filename,"rb"); raw=self.file.read(24)
  if len(raw)!=24: raise ValueError("Invalid/truncated PCAP header")
  m=struct.unpack("<I",raw[:4])[0]
  if m not in MAGIC: raise ValueError(f"Unsupported PCAP magic: 0x{m:08x}")
  e,r=MAGIC[m]; v=struct.unpack(e+"IHHiiii",raw); self.global_header=PcapGlobalHeader(*v,endian=e,ts_resolution=r)
 def packets(self):
  if self.file is None:self.open()
  e=self.global_header.endian
  while True:
   h=self.file.read(16)
   if not h: break
   if len(h)!=16: raise ValueError("Truncated packet header")
   a,b,c,d=struct.unpack(e+"IIII",h); data=self.file.read(c)
   if len(data)!=c: raise ValueError("Truncated packet data")
   yield PcapPacketHeader(a,b,c,d),data
 def close(self):
  if self.file:self.file.close();self.file=None
 def __enter__(self):self.open();return self
 def __exit__(self,*args):self.close()
class PcapWriter:
 def __init__(self,filename,header):self.filename=filename;self.header=header;self.file=None
 def open(self):
  self.file=open(self.filename,"wb"); e=self.header.endian
  self.file.write(struct.pack(e+"IHHiiii",self.header.magic_number,self.header.version_major,self.header.version_minor,self.header.thiszone,self.header.sigfigs,self.header.snaplen,self.header.network))
 def write_packet(self,ts_sec,ts_usec,data,orig_len=None):
  if self.file is None:self.open()
  e=self.header.endian; o=len(data) if orig_len is None else orig_len
  self.file.write(struct.pack(e+"IIII",ts_sec,ts_usec,len(data),o));self.file.write(data)
 def close(self):
  if self.file:self.file.close();self.file=None
 def __enter__(self):self.open();return self
 def __exit__(self,*args):self.close()
