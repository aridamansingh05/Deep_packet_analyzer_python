import time
from threading import RLock
from .types import Connection,ConnectionState,AppType,PacketAction
class ConnectionTracker:
 def __init__(self,id=0):self.id=id;self.lock=RLock();self.connections={};self.total_connections_seen=0
 def get_or_create(self,t):
  with self.lock:
   if t not in self.connections:self.connections[t]=Connection(t);self.total_connections_seen+=1
   return self.connections[t]
 def update(self,c,n,outbound=True):
  with self.lock:
   c.last_seen=time.monotonic()
   if outbound:c.packets_out+=1;c.bytes_out+=n
   else:c.packets_in+=1;c.bytes_in+=n
 def classify(self,c,app,sni=""):
  with self.lock:
   if app!=AppType.UNKNOWN:c.app_type=app
   if sni:c.sni=sni
   c.state=ConnectionState.CLASSIFIED
 def block(self,c):
  with self.lock:c.state=ConnectionState.BLOCKED;c.action=PacketAction.DROP
 def update_tcp_state(self,c,f):
  with self.lock:
   if f&2:
    if f&16:c.syn_ack_seen=True
    else:c.syn_seen=True
   if c.syn_seen and c.syn_ack_seen and f&16 and c.state==ConnectionState.NEW:c.state=ConnectionState.ESTABLISHED
   if f&1:c.fin_seen=True
   if f&4:c.state=ConnectionState.CLOSED
   if c.fin_seen and f&16:c.state=ConnectionState.CLOSED
 def cleanup_stale(self,seconds=300):
  cut=time.monotonic()-seconds
  with self.lock:
   for k in [k for k,c in self.connections.items() if c.last_seen<cut]:del self.connections[k]
 def active_count(self):
  with self.lock:return len(self.connections)
 def for_each(self):
  with self.lock:return list(self.connections.values())
