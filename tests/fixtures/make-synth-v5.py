import struct, sys
sys.argv=['x','.']
exec(open('mk.py').read().split("random.seed(7)")[0])
gal=open('sit-galax.sit','rb').read()
MAC5=3_800_000_000
ents=[]  # built sequentially
buf=bytearray()
def put_entry(name,parent,isdir,data=b'',rsrc=None,nchild=0):
    off=114+len(buf)
    nb=name.encode('latin1')
    hs=48+len(nb)
    h=bytearray(hs)
    h[0:4]=b'\xa5'*4; h[4]=1; struct.pack_into('>H',h,6,hs); h[9]=0x40 if isdir else 0
    struct.pack_into('>II',h,10,MAC5,MAC5); struct.pack_into('>I',h,26,parent)
    struct.pack_into('>H',h,30,len(nb)); h[48:]=nb
    if isdir:
        struct.pack_into('>I',h,34,nchild)
        struct.pack_into('>H',h,32,crc16(h)); buf.extend(h); buf.extend(bytes(36)); return off
    struct.pack_into('>I',h,34,len(data)); struct.pack_into('>I',h,38,len(data)); struct.pack_into('>H',h,42,crc16(data)); h[46]=0
    struct.pack_into('>H',h,32,crc16(h)); buf.extend(h)
    rec=bytearray(50 if rsrc is not None else 36)
    struct.pack_into('>H',rec,0,1 if rsrc is not None else 0); rec[4:8]=b'TEXT'; rec[8:12]=b'ttxt'
    if rsrc is not None:
        struct.pack_into('>III',rec,36,len(rsrc),len(rsrc),0); struct.pack_into('>H',rec,44,crc16(rsrc)); rec[48]=0
    buf.extend(rec)
    if rsrc is not None: buf.extend(rsrc)
    buf.extend(data); return off
a=put_entry('dirA',0,True,nchild=3)
b=put_entry('dirB',a,True,nchild=1)
put_entry('file1',b,False,data=b'first file, no resource fork\n')
put_entry('file2',a,False,data=b'second: data fork\n',rsrc=b'second: RESOURCE fork bytes')
put_entry('top.txt',0,False,data=b'top level file\n')
h=bytearray(gal[:114]); struct.pack_into('>I',h,84,114+len(buf)); struct.pack_into('>H',h,92,5); struct.pack_into('>I',h,94,114)
h[0x62:0x64]=b'\0\0'; struct.pack_into('>H',h,0x62,crc16(h))
open('synth-v5.sit','wb').write(bytes(h)+bytes(buf))
