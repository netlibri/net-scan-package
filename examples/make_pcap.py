# SPDX-License-Identifier: GPL-2.0-or-later
# This one file allows version 2 as well, because it uses Scapy, which is GPL-2.0-only.
# Invented TCP handshakes to documentation addresses; nothing is transmitted.

from scapy.all import Ether,IP,TCP,wrpcap
from datetime import datetime,timezone
base=datetime(2026,12,22,14,0,tzinfo=timezone.utc).timestamp()
targets=["198.51.100.21","198.51.100.22","198.51.100.23","198.51.100.24","203.0.113.77"]
order=[0,1,4,2,3]   # exception lands in the middle
p=[]
for n,i in enumerate(order):
    d=targets[i]; sp=40000+n; t=base+n*20+0.125
    e=lambda s,d_:Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src=s,dst=d_)
    a=e("192.0.2.50",d)/TCP(sport=sp,dport=443,flags="S",seq=1)
    b=e(d,"192.0.2.50")/TCP(sport=443,dport=sp,flags="SA",seq=1,ack=2)
    c=e("192.0.2.50",d)/TCP(sport=sp,dport=443,flags="A",seq=2,ack=2)
    f=e("192.0.2.50",d)/TCP(sport=sp,dport=443,flags="R",seq=2,ack=2)
    for k,x in enumerate((a,b,c,f)): x.time=t+k*0.001; p.append(x)
wrpcap('inventory.pcap',p)
