import struct,re
class SNIExtractor:
 @staticmethod
 def is_tls_client_hello(p):
  if len(p)<9 or p[0]!=0x16:return False
  v=int.from_bytes(p[1:3],"big");return 0x0300<=v<=0x0304 and int.from_bytes(p[3:5],"big")<=len(p)-5 and p[5]==1
 @staticmethod
 def extract(p):
  if not SNIExtractor.is_tls_client_hello(p):return None
  try:
   o=9;end=min(len(p),9+int.from_bytes(p[6:9],"big"))
   if o+34>end:return None
   o+=34;sid=p[o];o+=1+sid;cl=int.from_bytes(p[o:o+2],"big");o+=2+cl;cm=p[o];o+=1+cm;el=int.from_bytes(p[o:o+2],"big");o+=2;ee=min(end,o+el)
   while o+4<=ee:
    typ=int.from_bytes(p[o:o+2],"big");ln=int.from_bytes(p[o+2:o+4],"big");o+=4
    if o+ln>ee:break
    if typ==0 and ln>=5:
     st=int.from_bytes(p[o:o+2],"big");typ2=p[o+2];sl=int.from_bytes(p[o+3:o+5],"big")
     if typ2==0 and sl<=ln-5:return p[o+5:o+5+sl].decode("ascii","ignore").lower()
    o+=ln
  except Exception:return None
  return None
 @staticmethod
 def extract_extensions(p):return []
class HTTPHostExtractor:
 @staticmethod
 def is_http_request(p):return len(p)>=4 and any(p.startswith(x) for x in (b"GET ",b"POST",b"PUT ",b"HEAD",b"DELE",b"PATC",b"OPTI",b"CONN"))
 @staticmethod
 def extract(p):
  if not HTTPHostExtractor.is_http_request(p):return None
  m=re.search(rb"(?im)^Host\s*:\s*([^\r\n]+)",p[:16384])
  if not m:return None
  return m.group(1).decode("latin1","ignore").strip().split(":",1)[0].lower() or None
class DNSExtractor:
 @staticmethod
 def is_dns_query(p):return len(p)>=12 and not(p[2]&0x80) and int.from_bytes(p[4:6],"big")>0
 @staticmethod
 def extract_query(p):
  if not DNSExtractor.is_dns_query(p):return None
  o=12;labels=[]
  try:
   while o<len(p):
    n=p[o]
    if n==0:break
    if n>63 or o+1+n>len(p):return None
    o+=1;labels.append(p[o:o+n].decode("ascii","ignore"));o+=n
   return ".".join(labels).lower() or None
  except Exception:return None
class QUICSNIExtractor:
 @staticmethod
 def is_quic_initial(p):return len(p)>=6 and bool(p[0]&0x80) and ((p[0]>>4)&3)==0
 @staticmethod
 def extract(p):
  if not QUICSNIExtractor.is_quic_initial(p):return None
  # Same intentionally simplified heuristic as the original project.
  for i,b in enumerate(p[:-9]):
   if b==1:
    s=SNIExtractor.extract(p[max(0,i-5):])
    if s:return s
  return None
