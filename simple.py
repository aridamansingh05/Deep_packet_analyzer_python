#!/usr/bin/env python3
import argparse
from dpi.pcap_reader import PcapReader
from dpi.packet_parser import PacketParser
from dpi.sni_extractor import SNIExtractor

def main():
 p=argparse.ArgumentParser();p.add_argument("pcap");a=p.parse_args();count=tls=0
 with PcapReader(a.pcap) as r:
  for h,d in r.packets():
   count+=1;x=PacketParser.parse(h,d)
   if not x or not x.has_ip:continue
   print(f"Packet {count}: {x.src_ip}:{x.src_port} -> {x.dest_ip}:{x.dest_port}")
   if x.has_tcp and x.dest_port==443:
    s=SNIExtractor.extract(x.payload)
    if s:tls+=1;print(f"  TLS SNI: {s}")
 print(f"Processed {count} packets, extracted {tls} TLS SNIs.")
if __name__=="__main__":main()
