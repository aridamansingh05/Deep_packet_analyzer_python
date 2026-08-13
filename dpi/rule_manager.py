from dataclasses import dataclass
from threading import RLock
from .types import AppType,ip_to_int,int_to_ip
@dataclass(frozen=True)
class BlockReason:type:str;detail:str
class RuleManager:
 def __init__(self):self.lock=RLock();self.blocked_ips=set();self.blocked_apps=set();self.blocked_domains=set();self.domain_patterns=[];self.blocked_ports=set()
 def block_ip(self,ip):
  v=ip_to_int(ip) if isinstance(ip,str) else int(ip)
  with self.lock:self.blocked_ips.add(v)
  print(f"[RuleManager] Blocked IP: {int_to_ip(v)}")
 def unblock_ip(self,ip):
  v=ip_to_int(ip) if isinstance(ip,str) else int(ip)
  with self.lock:self.blocked_ips.discard(v)
 def is_ip_blocked(self,ip):
  with self.lock:return ip in self.blocked_ips
 def get_blocked_ips(self):
  with self.lock:return [int_to_ip(x) for x in self.blocked_ips]
 def app(self,a):
  if isinstance(a,AppType):return a
  for x in AppType:
   if x.value.lower()==str(a).lower():return x
  raise ValueError(f"Unknown app: {a}")
 def block_app(self,a):
  a=self.app(a)
  with self.lock:self.blocked_apps.add(a)
  print(f"[RuleManager] Blocked app: {a.value}")
 def unblock_app(self,a):
  with self.lock:self.blocked_apps.discard(self.app(a))
 def is_app_blocked(self,a):
  with self.lock:return a in self.blocked_apps
 def get_blocked_apps(self):
  with self.lock:return list(self.blocked_apps)
 def block_domain(self,d):
  with self.lock:
   (self.domain_patterns if "*" in d else self.blocked_domains).append(d) if "*" in d else self.blocked_domains.add(d)
  print(f"[RuleManager] Blocked domain: {d}")
 def unblock_domain(self,d):
  with self.lock:
   if "*" in d:
    if d in self.domain_patterns:self.domain_patterns.remove(d)
   else:self.blocked_domains.discard(d)
 def is_domain_blocked(self,d):
  d=(d or "").lower()
  with self.lock:
   if any(d==x.lower() for x in self.blocked_domains):return True
   for p0 in self.domain_patterns:
    p=p0.lower()
    if p.startswith("*.") and (d==p[2:] or d.endswith(p[1:])):return True
  return False
 def get_blocked_domains(self):
  with self.lock:return list(self.blocked_domains)+list(self.domain_patterns)
 def block_port(self,p):
  with self.lock:self.blocked_ports.add(int(p))
  print(f"[RuleManager] Blocked port: {p}")
 def unblock_port(self,p):
  with self.lock:self.blocked_ports.discard(int(p))
 def is_port_blocked(self,p):
  with self.lock:return int(p) in self.blocked_ports
 def should_block(self,src_ip,dst_port,app,domain):
  if self.is_ip_blocked(src_ip):return BlockReason("IP",int_to_ip(src_ip))
  if self.is_port_blocked(dst_port):return BlockReason("PORT",str(dst_port))
  if self.is_app_blocked(app):return BlockReason("APP",app.value)
  if domain and self.is_domain_blocked(domain):return BlockReason("DOMAIN",domain)
  return None
 def save_rules(self,f):
  with open(f,"w",encoding="utf8") as x:
   x.write("[BLOCKED_IPS]\n"+"\n".join(self.get_blocked_ips())+"\n\n[BLOCKED_APPS]\n"+"\n".join(a.value for a in self.get_blocked_apps())+"\n\n[BLOCKED_DOMAINS]\n"+"\n".join(self.get_blocked_domains())+"\n\n[BLOCKED_PORTS]\n"+"\n".join(map(str,sorted(self.blocked_ports)))+"\n")
  return True
 def load_rules(self,f):
  sec="";
  with open(f,encoding="utf8") as x:
   for raw in x:
    line=raw.strip()
    if not line:continue
    if line.startswith("["):sec=line;continue
    if sec=="[BLOCKED_IPS]":self.block_ip(line)
    elif sec=="[BLOCKED_APPS]":
     try:self.block_app(line)
     except ValueError:pass
    elif sec=="[BLOCKED_DOMAINS]":self.block_domain(line)
    elif sec=="[BLOCKED_PORTS]":self.block_port(int(line))
  return True
 def clear_all(self):
  with self.lock:self.blocked_ips.clear();self.blocked_apps.clear();self.blocked_domains.clear();self.domain_patterns.clear();self.blocked_ports.clear()
 def get_stats(self):
  with self.lock:return {"blocked_ips":len(self.blocked_ips),"blocked_apps":len(self.blocked_apps),"blocked_domains":len(self.blocked_domains)+len(self.domain_patterns),"blocked_ports":len(self.blocked_ports)}
