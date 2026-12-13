import struct, subprocess, sys, os, random
out = sys.argv[1]
def crc16(d, c=0):
    for b in d:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA001 if c & 1 else c >> 1
    return c
def rle90(d):
    o = bytearray(); i = 0
    while i < len(d):
        b = d[i]; n = 1
        while i + n < len(d) and d[i + n] == b and n < 255: n += 1
        if b == 0x90:
            o += b'\x90\x00' * 1 if n == 1 else (b'\x90\x00' + b'\x90' + bytes([n]))
        elif n >= 4: o += bytes([b, 0x90, n])
        else: o += bytes([b]) * n
        i += n
    return bytes(o)
def lzw(d):
    r = subprocess.run(['wsl', '-e', 'compress', '-b', '14', '-c'], input=d, capture_output=True)
    assert r.stdout[:3] == b'\x1f\x9d\x8e'
    return r.stdout[3:]
def huff(d):
    from collections import Counter
    import heapq
    cnt = Counter(d)
    h = [(c, i, ('L', s)) for i, (s, c) in enumerate(cnt.items())]
    heapq.heapify(h); k = len(h)
    if len(h) == 1: h.append((0, 99999, ('L', (list(cnt)[0] + 1) & 255)))
    heapq.heapify(h)
    while len(h) > 1:
        a = heapq.heappop(h); b = heapq.heappop(h); k += 1
        heapq.heappush(h, (a[0] + b[0], k, ('N', a[2], b[2])))
    root = h[0][2]; bits = []; codes = {}
    def ser(n, path):
        if n[0] == 'L':
            bits.append(1); bits.extend((n[1] >> (7 - i)) & 1 for i in range(8)); codes[n[1]] = path
        else:
            bits.append(0); ser(n[1], path + [0]); ser(n[2], path + [1])
    ser(root, [])
    for b in d: bits.extend(codes[b])
    o = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b: o[i >> 3] |= 0x80 >> (i & 7)
    return bytes(o)
MAC = 2082844800 + 1_700_000_000
def classic_entry(rm, dm, name, ru, du, rc, dc, rcrc, dcrc):
    h = bytearray(112)
    h[0] = rm; h[1] = dm; nb = name.encode('latin1'); h[2] = len(nb); h[3:3 + len(nb)] = nb
    h[66:70] = b'TEXT'; h[70:74] = b'ttxt'
    struct.pack_into('>II', h, 76, MAC, MAC)
    struct.pack_into('>IIII', h, 84, ru, du, rc, dc)
    struct.pack_into('>HH', h, 100, rcrc, dcrc)
    struct.pack_into('>H', h, 110, crc16(h[:110]))
    return bytes(h)
random.seed(7)
words = [bytes(random.choice(b'abcdefghij ') for _ in range(random.randint(2, 9))) for _ in range(300)]
text = b' '.join(random.choice(words) for _ in range(30000))
rletext = b'hello ' + b'a' * 100 + b'\x90' + b'\x90\x90' + b'b' * 300 + b' end ' + bytes(range(256)) + b'z' * 4 + b'\x90'
small = b'The quick brown fox jumps over the lazy dog.\n' * 3
files = {}
body = b''; n = 0
def add_file(name, method, raw, rsrc=b''):
    global body, n
    enc = {0: lambda x: x, 1: rle90, 2: lzw, 3: huff}[method]
    d = enc(raw) if raw else b''
    r = rsrc
    body += classic_entry(0, method if raw else 0, name, len(r), len(raw), len(r), len(d), crc16(r), crc16(raw)) + r + d
    n += 1
    files[name] = raw; 
def folder(name, start):
    global body, n
    m = 0x20 if start else 0x21
    body += classic_entry(m, m, name, 0, 0, 0, 0, 0, 0); n += 1
add_file('plain.txt', 0, small)
add_file('rle.bin', 1, rletext)
folder('dir', True)
add_file('lzw.txt', 2, text)
folder('sub', True)
add_file('huff.txt', 3, text[:20000])
add_file('both', 0, small, rsrc=b'RSRC-FORK-' * 7)
folder('sub', False)
folder('dir', False)
add_file('empty', 0, b'')
hdr = b'SIT!' + struct.pack('>HI', n, 22 + len(body)) + b'rLau' + bytes([1]) + bytes(7)
open(out + '/synth-classic.sit', 'wb').write(hdr + body)
open(out + '/synth-text.bin', 'wb').write(text)
