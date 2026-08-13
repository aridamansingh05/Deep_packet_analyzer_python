from dataclasses import dataclass, field
from enum import Enum
import ipaddress, time
class AppType(str,Enum):
 UNKNOWN="Unknown"; HTTP="HTTP"; HTTPS="HTTPS"; DNS="DNS"; TLS="TLS"; QUIC="QUIC"; GOOGLE="Google"; FACEBOOK="Facebook"; YOUTUBE="YouTube"; TWITTER="Twitter/X"; INSTAGRAM="Instagram"; NETFLIX="Netflix"; AMAZON="Amazon"; MICROSOFT="Microsoft"; APPLE="Apple"; WHATSAPP="WhatsApp"; TELEGRAM="Telegram"; TIKTOK="TikTok"; SPOTIFY="Spotify"; ZOOM="Zoom"; DISCORD="Discord"; GITHUB="GitHub"; CLOUDFLARE="Cloudflare"
def app_type_to_string(a): return a.value
def ip_to_int(s): return int(ipaddress.IPv4Address(s))
def int_to_ip(v): return str(ipaddress.IPv4Address(v&0xffffffff))
def sni_to_app_type(s):
 s=(s or "").lower().rstrip(".")
 groups={
 AppType.YOUTUBE:("youtube.com","youtube-nocookie.com","ytimg.com","googlevideo.com"), AppType.FACEBOOK:("facebook.com","fbcdn.net","fb.com","facebook.net"), AppType.INSTAGRAM:("instagram.com","cdninstagram.com"), AppType.TWITTER:("twitter.com","x.com","twimg.com"), AppType.NETFLIX:("netflix.com","nflxvideo.net","nflximg.net","nflxso.net"), AppType.AMAZON:("amazon.com","amazonvideo.com","amazonaws.com","amazon.in"), AppType.MICROSOFT:("microsoft.com","live.com","office.com","office365.com","azure.com"), AppType.APPLE:("apple.com","icloud.com"), AppType.WHATSAPP:("whatsapp.com","whatsapp.net"), AppType.TELEGRAM:("telegram.org","telegram.me"), AppType.TIKTOK:("tiktok.com","tiktokcdn.com","tiktokv.com"), AppType.SPOTIFY:("spotify.com","scdn.co"), AppType.ZOOM:("zoom.us","zoom.com"), AppType.DISCORD:("discord.com","discordapp.com","discord.gg"), AppType.GITHUB:("github.com","githubusercontent.com","githubassets.com"), AppType.CLOUDFLARE:("cloudflare.com","cloudflare-dns.com"), AppType.GOOGLE:("google.com","googleapis.com","gstatic.com","googleusercontent.com")}
 for a,ds in groups.items():
  if any(s==d or s.endswith("."+d) for d in ds): return a
 return AppType.UNKNOWN
@dataclass(frozen=True)
class FiveTuple:
 src_ip:int; dst_ip:int; src_port:int; dst_port:int; protocol:int
 def reverse(self): return FiveTuple(self.dst_ip,self.src_ip,self.dst_port,self.src_port,self.protocol)
 def __str__(self): return f"{int_to_ip(self.src_ip)}:{self.src_port} -> {int_to_ip(self.dst_ip)}:{self.dst_port} ({ {6:'TCP',17:'UDP'}.get(self.protocol,'?') })"
@dataclass
class PacketJob:
 packet_id:int; tuple:FiveTuple; data:bytes; eth_offset:int=0; ip_offset:int=14; transport_offset:int=0; payload_offset:int=0; payload_length:int=0; tcp_flags:int=0; ts_sec:int=0; ts_usec:int=0
 @property
 def payload(self): return self.data[self.payload_offset:self.payload_offset+self.payload_length]
class ConnectionState(str,Enum): NEW="NEW"; ESTABLISHED="ESTABLISHED"; CLASSIFIED="CLASSIFIED"; BLOCKED="BLOCKED"; CLOSED="CLOSED"
class PacketAction(str,Enum): FORWARD="FORWARD"; DROP="DROP"; INSPECT="INSPECT"; LOG_ONLY="LOG_ONLY"
@dataclass
class Connection:
 tuple:FiveTuple; state:ConnectionState=ConnectionState.NEW; app_type:AppType=AppType.UNKNOWN; sni:str=""; packets_in:int=0; packets_out:int=0; bytes_in:int=0; bytes_out:int=0; first_seen:float=field(default_factory=time.monotonic); last_seen:float=field(default_factory=time.monotonic); action:PacketAction=PacketAction.FORWARD; syn_seen:bool=False; syn_ack_seen:bool=False; fin_seen:bool=False
@dataclass
class DPIStats:
 total_packets:int=0; total_bytes:int=0; forwarded_packets:int=0; dropped_packets:int=0; tcp_packets:int=0; udp_packets:int=0; other_packets:int=0; active_connections:int=0; app_counts:dict=field(default_factory=dict); detected_snis:dict=field(default_factory=dict)
