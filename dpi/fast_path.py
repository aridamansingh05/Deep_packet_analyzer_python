import threading
from dataclasses import dataclass
from .thread_safe_queue import TSQueue
from .connection_tracker import ConnectionTracker
from .types import AppType,PacketAction,ConnectionState,sni_to_app_type
from .sni_extractor import SNIExtractor,HTTPHostExtractor,DNSExtractor
@dataclass
class FPStats:packets_processed:int=0;packets_forwarded:int=0;packets_dropped:int=0;connections_tracked:int=0;sni_extractions:int=0;classification_hits:int=0
class FastPathProcessor:
 def __init__(self,id,rules,out,qsize=10000):self.id=id;self.rules=rules;self.out=out;self.input_queue=TSQueue(qsize);self.tracker=ConnectionTracker(id);self.running=False;self.thread=None;self.stats=FPStats()
 def start(self):
  if self.running:return
  self.running=True;self.thread=threading.Thread(target=self.run,name=f"FP{self.id}");self.thread.start();print(f"[FP{self.id}] Started")
 def stop(self):
  if not self.running:return
  self.running=False;self.input_queue.close()
  if self.thread:self.thread.join()
  print(f"[FP{self.id}] Stopped (processed {self.stats.packets_processed} packets)")
 def run(self):
  while True:
   j=self.input_queue.pop(.1)
   if j is None:
    if self.input_queue.closed:break
    self.tracker.cleanup_stale();continue
   self.stats.packets_processed+=1;a=self.process_packet(j)
   if a==PacketAction.DROP:self.stats.packets_dropped+=1
   else:self.stats.packets_forwarded+=1;self.out.push(j)
 def process_packet(self,j):
  c=self.tracker.get_or_create(j.tuple);self.tracker.update(c,len(j.data))
  if j.tuple.protocol==6:self.tracker.update_tcp_state(c,j.tcp_flags)
  if c.state==ConnectionState.BLOCKED:return PacketAction.DROP
  if c.state!=ConnectionState.CLASSIFIED and j.payload_length:self.inspect(j,c)
  r=self.rules.should_block(j.tuple.src_ip,j.tuple.dst_port,c.app_type,c.sni)
  if r:self.tracker.block(c);return PacketAction.DROP
  return PacketAction.FORWARD
 def inspect(self,j,c):
  if j.tuple.dst_port==443 or j.payload_length>=50:
   s=SNIExtractor.extract(j.payload)
   if s:self.stats.sni_extractions+=1;app=sni_to_app_type(s);self.tracker.classify(c,app,s);self.stats.classification_hits+=app not in (AppType.UNKNOWN,AppType.HTTPS);return
  if j.tuple.dst_port==80:
   h=HTTPHostExtractor.extract(j.payload)
   if h:app=sni_to_app_type(h);self.tracker.classify(c,app,h);self.stats.classification_hits+=app not in (AppType.UNKNOWN,AppType.HTTP);return
  if j.tuple.dst_port==53 or j.tuple.src_port==53:
   d=DNSExtractor.extract_query(j.payload)
   if d:self.tracker.classify(c,AppType.DNS,d);return
  if j.tuple.dst_port==80:self.tracker.classify(c,AppType.HTTP)
  elif j.tuple.dst_port==443:self.tracker.classify(c,AppType.HTTPS)
