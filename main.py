#!/usr/bin/env python3
import argparse
from dpi.dpi_engine import DPIEngine

def main():
 p=argparse.ArgumentParser(description="Python port of Packet_analyzer DPI engine")
 p.add_argument("input_pcap");p.add_argument("output_pcap");p.add_argument("--block-ip",action="append",default=[]);p.add_argument("--block-app",action="append",default=[]);p.add_argument("--block-domain",action="append",default=[]);p.add_argument("--block-port",action="append",type=int,default=[]);p.add_argument("--rules");p.add_argument("--lbs",type=int,default=2);p.add_argument("--fps",type=int,default=2);p.add_argument("--verbose",action="store_true")
 a=p.parse_args();e=DPIEngine(DPIEngine.Config(a.lbs,a.fps,10000,a.verbose))
 if a.rules:e.load_rules(a.rules)
 for x in a.block_ip:e.block_ip(x)
 for x in a.block_app:e.block_app(x)
 for x in a.block_domain:e.block_domain(x)
 for x in a.block_port:e.block_port(x)
 e.process(a.input_pcap,a.output_pcap);print(f"\nOutput written to: {a.output_pcap}")
if __name__=="__main__":main()
