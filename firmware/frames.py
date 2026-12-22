import struct,sys
d=open(sys.argv[1],'rb').read()
shoff,=struct.unpack_from("<I",d,32); es,n,sx=struct.unpack_from("<HHH",d,46)
S=[struct.unpack_from("<IIIIIIIIII",d,shoff+i*es) for i in range(n)]
sym=next(s for s in S if s[1]==2); st=S[sym[6]][4]
R={}
for i in range(sym[5]//16):
    nm,val,size,info,_,shn=struct.unpack_from("<IIIBBH",d,sym[4]+16*i)
    if info&15!=2 or not 0<shn<n or S[shn][1]!=1: continue
    s=S[shn]; o=s[4]+val-s[3]
    w=int.from_bytes(d[o:o+3],'little')
    if w&0xff==0x36: R[val]=(((w>>12)&0xfff)*8,d[st+nm:d.index(b'\0',st+nm)].decode())
for f,nm in sorted(R.values(),reverse=True)[:60]: print("FRAME",f,nm)
