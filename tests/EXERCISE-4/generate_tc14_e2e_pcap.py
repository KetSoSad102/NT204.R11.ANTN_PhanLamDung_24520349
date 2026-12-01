from __future__ import annotations

from pathlib import Path
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap


def generate_pcap(output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    p1 = (
        IP(src="10.0.0.5", dst="192.168.1.20")
        / TCP(sport=52001, dport=80, flags="PA", seq=100, ack=1)
        / Raw(load=b"GET /../../etc/passwd HTTP/1.1\r\nHost: 192.168.1.20\r\n\r\n")
    )
    p1.time = 1763164860.0

    p2 = (
        IP(src="10.0.0.5", dst="192.168.1.20")
        / TCP(sport=52002, dport=80, flags="PA", seq=200, ack=1)
        / Raw(load=b"GET /../../etc/shadow HTTP/1.1\r\nHost: 192.168.1.20\r\n\r\n")
    )
    p2.time = 1763164870.0

    p3 = (
        IP(src="10.0.0.5", dst="8.8.8.8")
        / UDP(sport=45001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="evil.com"))
    )
    p3.time = 1763164920.0

    p4 = (
        IP(src="10.0.0.8", dst="192.168.1.20")
        / TCP(sport=52004, dport=80, flags="PA", seq=300, ack=1)
        / Raw(load=b"GET /index.html HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
    )
    p4.time = 1763168500.0

    p5 = (
        IP(src="10.0.0.8", dst="192.168.1.20")
        / TCP(sport=52005, dport=80, flags="PA", seq=400, ack=1)
        / Raw(load=b"GET /../../config HTTP/1.1\r\nHost: 192.168.1.20\r\n\r\n")
    )
    p5.time = 1763168560.0

    wrpcap(str(output_path), [p1, p2, p3, p4, p5])


if __name__ == "__main__":
    generate_pcap(Path("TEST/EXERCISE-4/pcap/tc14_e2e.pcap"))
