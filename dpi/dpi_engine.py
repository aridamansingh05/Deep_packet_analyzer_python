import threading
from dataclasses import dataclass
from .pcap_reader import PcapReader,PcapWriter
from .packet_parser import PacketParser
from .types import *
from .rule_manager import RuleManager
from .thread_safe_queue import TSQueue
from .fast_path import FastPathProcessor
from .load_balancer import LoadBalancer,tuple_hash
class DPIEngine:
 @dataclass
 class Config:num_lbs:int=2;fps_per_lb:int=2;queue_size:int=10000;verbose:bool=False
 def __init__(self,cfg=None):
  self.config=cfg or self.Config();assert self.config.num_lbs>0 and self.config.fps_per_lb>0
  self.rules=RuleManager();self.output_queue=TSQueue(self.config.queue_size);self.fps=[];self.lbs=[];self.stats=DPIStats();total=self.config.num_lbs*self.config.fps_per_lb
  print(f"\nDPI ENGINE v2.0 (Python) | LBs={self.config.num_lbs} FPs/LB={self.config.fps_per_lb} Total FPs={total}\n")
  for i in range(total):self.fps.append(FastPathProcessor(i,self.rules,self.output_queue,self.config.queue_size))
  for i in range(self.config.num_lbs):
   s=i*self.config.fps_per_lb;self.lbs.append(LoadBalancer(i,self.fps[s:s+self.config.fps_per_lb],self.config.queue_size,s))
 def block_ip(self,x):self.rules.block_ip(x)
 def block_app(self,x):self.rules.block_app(x)
 def block_domain(self,x):self.rules.block_domain(x)
 def block_port(self,x):self.rules.block_port(x)
 def load_rules(self,x):return self.rules.load_rules(x)
 def save_rules(self,x):return self.rules.save_rules(x)
 def process(self,inp,outp):
  reader=PcapReader(inp);reader.open();writer=PcapWriter(outp,reader.global_header);writer.open();errors=[]
  def write_loop():
   while True:
    j=self.output_queue.pop(.1)
    if j is None:
     if self.output_queue.closed:break
     continue
    try:writer.write_packet(j.ts_sec,j.ts_usec,j.data)
    except Exception as e:errors.append(e);break
  wt=threading.Thread(target=write_loop,name="OutputWriter")
  for f in self.fps:f.start()
  for l in self.lbs:l.start_thread()
  wt.start();count=0
  try:
   for ph,data in reader.packets():
    p=PacketParser.parse(ph,data)
    if p is None or not p.has_ip or not(p.has_tcp or p.has_udp):continue
    t=FiveTuple(ip_to_int(p.src_ip),ip_to_int(p.dest_ip),p.src_port,p.dest_port,p.protocol);j=PacketJob(count,t,data,0,p.ip_header_offset,p.transport_offset,p.payload_offset,p.payload_length,p.tcp_flags,ph.ts_sec,ph.ts_usec);count+=1
    self.stats.total_packets+=1;self.stats.total_bytes+=len(data)
    if p.has_tcp:self.stats.tcp_packets+=1
    elif p.has_udp:self.stats.udp_packets+=1
    self.lbs[tuple_hash(t)%len(self.lbs)].input_queue.push(j)
  finally:reader.close()
  print(f"[Reader] Done reading {count} packets")
  for l in self.lbs:l.stop()
  for f in self.fps:f.stop()
  self.output_queue.close();wt.join();writer.close()
  if errors:raise errors[0]
  self.stats.forwarded_packets=sum(f.stats.packets_forwarded for f in self.fps);self.stats.dropped_packets=sum(f.stats.packets_dropped for f in self.fps)
  self.stats.active_connections=sum(f.tracker.active_count() for f in self.fps)
  for f in self.fps:
   for c in f.tracker.for_each():self.stats.app_counts[c.app_type]=self.stats.app_counts.get(c.app_type,0)+1;self.stats.detected_snis[c.sni]=c.app_type if c.sni else self.stats.detected_snis.get(c.sni)
  self.print_report();return True
 def print_report(self):
  s=self.stats;print("\nPROCESSING REPORT");print(f"Total Packets: {s.total_packets}\nTotal Bytes: {s.total_bytes}\nTCP Packets: {s.tcp_packets}\nUDP Packets: {s.udp_packets}\nForwarded: {s.forwarded_packets}\nDropped: {s.dropped_packets}")
  print("\nTHREAD STATISTICS");[print(f"LB{x.id} dispatched: {x.packets_dispatched}") for x in self.lbs];[print(f"FP{x.id} processed: {x.stats.packets_processed}") for x in self.fps]
  print("\nAPPLICATION BREAKDOWN");tot=s.total_packets or 1
  for a,n in sorted(s.app_counts.items(),key=lambda z:z[1],reverse=True):print(f"{a.value:<15} {n:>8} {100*n/tot:5.1f}% {'#'*int(100*n/tot/5)}")
  if s.detected_snis:print("\n[Detected Domains/SNIs]");[print(f"  - {d} -> {a.value}") for d,a in sorted(s.detected_snis.items()) if d]
