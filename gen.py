# Cases: JSON lines {set,kind,pk,msg,sig,ctx,ok}. Signatures by dilithium-py (independent of RustCrypto).
import json,random,os
from dilithium_py.ml_dsa import ML_DSA_44,ML_DSA_65,ML_DSA_87
r=random.Random(87); out=open('cases.jsonl','w')
def w(s,k,pk,m,sig,c,ok): out.write(json.dumps(dict(set=s,kind=k,pk=pk.hex(),msg=m.hex(),sig=sig.hex(),ctx=c.hex(),ok=ok))+"\n")
fl=lambda b,i:b[:i]+bytes([b[i]^(1<<r.randrange(8))])+b[i+1:]
for s,A in ((44,ML_DSA_44),(65,ML_DSA_65),(87,ML_DSA_87)):
    d=json.load(open(f'mldsa_{s}_verify_test.json'))
    for g in d['testGroups']:
        pk=bytes.fromhex(g['publicKey'])
        for t in g['tests']:
            w(s,'wycheproof',pk,bytes.fromhex(t['msg']),bytes.fromhex(t['sig']),bytes.fromhex(t.get('ctx','')),t['result']=='valid')
    pk,sk=A.keygen()
    for n in range(256):
        c=r.randbytes(n); m=r.randbytes(32); sg=A.sign(sk,m,ctx=c); w(s,'context_len',pk,m,sg,c,True)
        if n: w(s,'context_changed',pk,m,sg,fl(c,r.randrange(n)),False)
    m=r.randbytes(64); c=b'stellar'; sg=A.sign(sk,m,ctx=c)
    w(s,'context_256',pk,m,sg,bytes(256),False)
    for i in range(len(sg)): w(s,'sig_bitflip',pk,m,fl(sg,i),c,False)
    for i in range(len(pk)): w(s,'pk_bitflip',fl(pk,i),m,sg,c,False)
    for i in range(len(m)): w(s,'msg_bitflip',pk,fl(m,i),sg,c,False)
    for x in (sg[:-1],sg+b'\0',b''): w(s,'sig_len',pk,m,x,c,False)
    for x in (pk[:-1],pk+b'\0',b''): w(s,'pk_len',x,m,sg,c,False)
