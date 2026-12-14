#!/usr/bin/env python3
"""Phase 3: read a FAT12 image directly: hash, list root directory incl. deleted entries, recover data.
Usage: python3 analyze_disk.py evidence_disk.img [expected_sha256]"""
import struct, sys, hashlib
img = open(sys.argv[1], 'rb').read()
h = hashlib.sha256(img).hexdigest()
print('SHA-256:', h)
if len(sys.argv) > 2: print('Integrity:', 'MATCH' if h == sys.argv[2].lower() else 'MISMATCH')

bps = struct.unpack('<H', img[11:13])[0]; spc = img[13]
res = struct.unpack('<H', img[14:16])[0]; nfat = img[16]
nroot = struct.unpack('<H', img[17:19])[0]; spf = struct.unpack('<H', img[22:24])[0]
root = (res + nfat * spf) * bps          # root directory offset
data = root + nroot * 32                 # data area offset (cluster 2 starts here)
print(f'FAT12: bytes/sector={bps} sectors/cluster={spc} root@{root} data@{data}\n')

for i in range(nroot):
    e = img[root + i * 32: root + i * 32 + 32]
    if e[0] == 0: break                  # end of directory
    deleted = e[0] == 0xE5               # deleted: first byte overwritten with 0xE5
    name = e[:8].decode('latin1').rstrip() + '.' + e[8:11].decode('latin1').rstrip()
    if deleted: name = '?' + name[1:]
    attr, cl, size = e[11], struct.unpack('<H', e[26:28])[0], struct.unpack('<I', e[28:32])[0]
    state = 'DELETED' if deleted else ('volume label' if attr & 8 else 'allocated')
    print(f'{name:<14} size={size:<4} cluster={cl:<3} {state}')
    if cl and attr != 0x0F:
        off = data + (cl - 2) * spc * bps
        print('   ' + img[off:off + size].decode('latin1').replace('\r', '').replace('\n', '\n   ') + '\n')
