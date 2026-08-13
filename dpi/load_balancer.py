import threading
from .thread_safe_queue import TSQueue
def tuple_hash(t):
 h=0x9e3779b9
 for v in (t.src_ip,t.dst_ip,t.src_port,t.dst_port,t.protocol):h=(h ^ ((int(v)+0x9e3779b9+(h<<6)+(h>>2))&0xffffffffffffffff))&0xffffffffffffffff
 return h
class LoadBalancer:
 def __init__(self,id,fps,qsize=10000,start=0):self.id=id;self.fps=fps;self.input_queue=TSQueue(qsize);self.running=False;self.thread=None;self.packets_received=0;self.packets_dispatched=0;self.per_fp_counts=[0]*len(fps);self.start=start
 def start_thread(self):
  self.running=True;self.thread=threading.Thread(target=self.run,name=f"LB{self.id}");self.thread.start();print(f"[LB{self.id}] Started (serving FP{self.start}-FP{self.start+len(self.fps)-1})")
 def stop(self):
  if not self.running:return
  self.running=False;self.input_queue.close()
  if self.thread:self.thread.join()
  print(f"[LB{self.id}] Stopped")
 def run(self):
  while True:
   j=self.input_queue.pop(.1)
   if j is None:
    if self.input_queue.closed:break
    continue
   self.packets_received+=1;i=tuple_hash(j.tuple)%len(self.fps)
   if self.fps[i].input_queue.push(j):self.packets_dispatched+=1;self.per_fp_counts[i]+=1
