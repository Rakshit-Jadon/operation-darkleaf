#!/usr/bin/env python3
"""Phase 1: parse evidence_network.pcap (classic pcap, Ethernet/IPv4/TCP) with the standard library only.
Usage: python3 analyze_pcap.py evidence_network.pcap"""
import struct, sys, re, base64, collections

def read_pcap(path):
    d = open(path, 'rb').read()
    assert d[:4] == b'\xd4\xc3\xb2\xa1', 'expected little-endian pcap'
    o, n = 24, 0
    while o < len(d):
        s, u, cl, _ = struct.unpack('<IIII', d[o:o+16]); o += 16
        p = d[o:o+cl]; o += cl; n += 1
        ip = p[14:]; t = ip[(ip[0] & 15) * 4:]
        sp, dp, _, _, off, fl = struct.unpack('>HHIIBB', t[:14])
        yield dict(n=n, t=s + u / 1e6,
                   src='.'.join(map(str, ip[12:16])), dst='.'.join(map(str, ip[16:20])),
                   sp=sp, dp=dp, fl=fl, pay=t[(off >> 4) * 4:])

pk = list(read_pcap(sys.argv[1]))
t0 = pk[0]['t']
print(f'{len(pk)} packets\n')

# 1.1 scanner = host sending bare SYNs (SYN set, ACK clear) to many ports of one target
syn = [p for p in pk if p['fl'] & 2 and not p['fl'] & 16]
by = collections.defaultdict(set)
for p in syn: by[(p['src'], p['dst'])].add(p['dp'])
(scanner, target), ports = max(by.items(), key=lambda kv: len(kv[1]))
print(f'[1.1] scanner {scanner} -> target {target}: probed {len(ports)} ports {sorted(ports)}')

# 1.2 open ports = SYN-ACK (flags 0x12) replies from the target
open_ports = sorted({p['sp'] for p in pk if p['src'] == target and p['fl'] & 0x12 == 0x12 and not p['fl'] & 4})
print(f'[1.2] OPEN ports on {target}: {open_ports}')

# 1.3 cleartext FTP credentials
print('[1.3] FTP commands:')
for p in pk:
    if 21 in (p['sp'], p['dp']) and p['pay'].startswith((b'USER', b'PASS')):
        print(f"      pkt {p['n']}: {p['pay'].decode().strip()}  ({p['src']} -> {p['dst']})")

# 1.4 beacon: repeated HTTP requests to an external host; decode base64 header
beac = [p for p in pk if p['pay'].startswith(b'GET') and not p['dst'].startswith('10.')]
ivs = [round(b['t'] - a['t']) for a, b in zip(beac, beac[1:])]
print(f"[1.4] beacon host {beac[0]['src']} -> {beac[0]['dst']}:{beac[0]['dp']}, {len(beac)} requests, intervals {sorted(set(ivs))}s")
hdr = re.search(rb'X-Update: (\S+)', beac[0]['pay']).group(1)
print(f'      X-Update: {hdr.decode()}  ->  {base64.b64decode(hdr).decode()}')
