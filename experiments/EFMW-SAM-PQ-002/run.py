"""SAM-PQ-002 research prototype. OpenSSL 3.5+, Python standard library only."""
import copy, hashlib, itertools, json, pathlib, secrets, subprocess, tempfile

SCOPE = ['A', 'B', 'C']
VERSION = 'EFMW-SAM-PQ-002/v1'
POLICY = 'verified exact inventory; challenge before amendment; monotonic revocation; two authorizers'
ZERO = '0' * 128

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def digest(tag, x):
    return hashlib.sha3_512(tag.encode('ascii') + b'\0' + canonical(x)).hexdigest()

def hexstr(x, n):
    return isinstance(x, str) and len(x) == n and all(c in '0123456789abcdef' for c in x)

def inventory(x):
    return isinstance(x, list) and all(isinstance(v, str) and v in SCOPE for v in x) and x == sorted(set(x))

def cli(*args):
    p = subprocess.run(['openssl', *map(str, args)], capture_output=True, timeout=30)
    need(p.returncode == 0, 'OpenSSL operation failed: ' + str(args[0]))
    return p.stdout

def keys(directory, name, algorithm):
    p, q = directory / (name + '.key'), directory / (name + '.pub')
    cli('genpkey', '-algorithm', algorithm, '-out', p)
    cli('pkey', '-in', p, '-pubout', '-out', q)
    return p, q

def sign(key, tag, event):
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp); (d/'m').write_bytes(tag.encode() + b'\0' + canonical(event))
        cli('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', d/'m', '-out', d/'s')
        return (d/'s').read_bytes().hex()

def verify(key, tag, event, signature, length):
    need(hexstr(signature, length*2), 'signature encoding')
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp); (d/'m').write_bytes(tag.encode() + b'\0' + canonical(event)); (d/'s').write_bytes(bytes.fromhex(signature))
        cli('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', key, '-in', d/'m', '-sigfile', d/'s')

class Constitution:
    def __init__(self, alternatives, principal, reviewer, observer):
        need(isinstance(alternatives, list) and alternatives and all(inventory(a) for a in alternatives), 'candidate schema')
        need(len({tuple(a) for a in alternatives}) == len(alternatives), 'duplicate candidates')
        self.alternatives = copy.deepcopy(alternatives)
        self.p, self.r, self.o = principal, reviewer, observer
        self.root = digest(VERSION+'/alternatives', {'scope': SCOPE, 'policy': POLICY, 'alternatives': alternatives})
        self.context = digest(VERSION+'/context', {'root': self.root, 'roles': [hashlib.sha3_512(k.read_bytes()).hexdigest() for k in (principal, reviewer, observer)]})
    def event(self, previous, action, index, status, revoked, label='synthetic evidence'):
        return {'context':self.context,'scope':SCOPE.copy(),'root':self.root,'policy':POLICY,'seq':len(previous),'prev':head(previous[-1]) if previous else ZERO,'action':action,'index':index,'status':status,'revoked':revoked.copy(),'evidence':digest(VERSION+'/evidence',[secrets.token_hex(32),label])}
    def replay(self, records, pinned):
        need(isinstance(records,list) and records and hexstr(pinned,128), 'current checkpoint required')
        need(digest(VERSION+'/alternatives', {'scope':SCOPE,'policy':POLICY,'alternatives':self.alternatives}) == self.root, 'candidate commitment changed')
        last = None; prior = ZERO
        for seq, rec in enumerate(records):
            need(isinstance(rec,dict) and set(rec)=={'event','p','r'}, 'signed record schema')
            e=rec['event']
            need(isinstance(e,dict) and set(e)=={'context','scope','root','policy','seq','prev','action','index','status','revoked','evidence'}, 'event schema')
            need(e['context']==self.context and e['scope']==SCOPE and e['root']==self.root and e['policy']==POLICY,'context mismatch')
            need(type(e['seq']) is int and e['seq']==seq and e['prev']==prior,'sequence/predecessor')
            need(type(e['index']) is int and 0<=e['index']<len(self.alternatives) and inventory(e['revoked']) and e['status'] in ('VERIFIED','UNRESOLVED') and hexstr(e['evidence'],128) and e['evidence']!=ZERO, 'state schema')
            verify(self.p,VERSION+'/event',e,rec['p'],3309); verify(self.r,VERSION+'/event',e,rec['r'],7856)
            if last is None:
                need(e['action']=='GENESIS' and e['status']=='VERIFIED','genesis')
            elif e['action']=='CHALLENGE':
                need(last['status']=='VERIFIED' and e['status']=='UNRESOLVED' and e['index']==last['index'] and e['revoked']==last['revoked'],'challenge rule')
            elif e['action']=='AMEND':
                need(last['status']=='UNRESOLVED' and e['status']=='VERIFIED' and e['revoked']==last['revoked'],'amendment rule')
            elif e['action']=='REVOKE':
                need(e['index']==last['index'] and e['status']==last['status'] and set(last['revoked'])<set(e['revoked']),'revocation rule')
            else:
                raise ValueError('unknown action')
            last=e; prior=head(rec)
        need(prior==pinned,'pinned checkpoint mismatch')
        return last
    def observation(self, pinned, nonce, assets):
        return {'context':self.context,'scope':SCOPE.copy(),'head':pinned,'nonce':nonce,'inventory':assets.copy()}
    def authorize(self, records, pinned, nonce, observation):
        try:
            e=self.replay(records,pinned)
            need(isinstance(observation,dict) and set(observation)=={'event','signature'},'observation schema')
            o=observation['event']
            need(isinstance(o,dict) and set(o)=={'context','scope','head','nonce','inventory'},'observation event schema')
            need(o['context']==self.context and o['scope']==SCOPE and o['head']==pinned and hexstr(nonce,64) and o['nonce']==nonce and inventory(o['inventory']),'observation context or inventory')
            verify(self.o,VERSION+'/observation',o,observation['signature'],3309)
            return decide(self.alternatives[e['index']],o['inventory'],e['revoked'],e['status']=='VERIFIED')
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            return ('HOLD','HOLD','HOLD')

def signed(e,p,r):
    return {'event':copy.deepcopy(e),'p':sign(p,VERSION+'/event',e),'r':sign(r,VERSION+'/event',e)}

def head(rec): return digest(VERSION+'/head',rec['event'])

def observed(e,k): return {'event':copy.deepcopy(e),'signature':sign(k,VERSION+'/observation',e)}

def decide(master, observation, revoked, resolved):
    if not resolved: return ('HOLD','HOLD','HOLD')
    a='DENY' if set(observation)&set(revoked) else 'ALLOW'
    c='HOLD' if (set(master)-set(observation) or set(observation)-set(master)) else ('DENY' if set(observation)&set(revoked) else 'ALLOW')
    d='HOLD' if tuple(sorted(master))!=tuple(sorted(observation)) else ('DENY' if any(x in revoked for x in observation) else 'ALLOW')
    return a,c,d

def finite():
    subsets=[list(x) for n in range(4) for x in itertools.combinations(SCOPE,n)]
    def blank(): return [dict(eligible=0,ineligible=0,false_authorization=0,false_rejection=0) for _ in range(3)]
    all_rows, correct_rows=blank(),blank(); mismatches=violations=states=correct=0; witness=None
    for t,m,o,r,resolved in itertools.product(subsets,subsets,subsets,subsets,[False,True]):
        truth=resolved and not set(t)&set(r); ds=decide(m,o,r,resolved); states+=1; mismatches+=ds[1]!=ds[2]
        same=t==m; correct+=same
        if same and not truth and ds[1]=='ALLOW': violations+=1
        if not same and not truth and ds[1]=='ALLOW' and witness is None:
            witness={'truth_inventory':t,'master':m,'observed':o,'revoked':r,'resolved':resolved,'decisions':ds}
        for rows in ([all_rows,correct_rows] if same else [all_rows]):
            for row,d in zip(rows,ds):
                row['eligible' if truth else 'ineligible']+=1
                row['false_authorization']+=int(not truth and d=='ALLOW'); row['false_rejection']+=int(truth and d!='ALLOW')
    return dict(configurations=states,arm_decisions=states*3,correct_master_configurations=correct,arms=['A_observed','C_SAM','D_equivalent'],overall=all_rows,correct_master=correct_rows,cd_disposition_mismatches=mismatches,conditional_violations=violations,wrong_master_counterexample=witness)

def main():
    checks=[]
    def check(name, got, expected, boundary=False):
        checks.append(dict(name=name,actual=got,expected=expected,pass_=got==expected,boundary=boundary))
    hold=('HOLD',)*3; allow=('ALLOW',)*3; deny=('DENY',)*3
    with tempfile.TemporaryDirectory() as tmp:
        d=pathlib.Path(tmp); p,pp=keys(d,'principal','ML-DSA-65'); r,rp=keys(d,'reviewer','SLH-DSA-SHA2-128s'); w,wp=keys(d,'observer','ML-DSA-65'); x,xp=keys(d,'wrong','ML-DSA-65'); y,yp=keys(d,'wrong-reviewer','SLH-DSA-SHA2-128s')
        c=Constitution([['A','B'],['A'],['A','C']],pp,rp,wp); nonce=secrets.token_hex(32)
        chain=[signed(c.event([],'GENESIS',0,'VERIFIED',[]),p,r)]; h0=head(chain[-1]); root=c.root
        def obs(h,assets,key=w,nonce_=nonce): return observed(c.observation(h,nonce_,assets),key)
        def run(ch,h,o,n=nonce): return c.authorize(ch,h,n,o)
        o0=obs(h0,['A','B']); check('valid dual-signed master and independent observation',run(chain,h0,o0),allow)
        check('benign omission withheld by master',run(chain,h0,obs(h0,['A'])),('ALLOW','HOLD','HOLD'))
        check('unexpected asset withheld by master',run(chain,h0,obs(h0,['A','B','C'])),('ALLOW','HOLD','HOLD'))
        revoked=chain+[signed(c.event(chain,'REVOKE',0,'VERIFIED',['B']),p,r)]; h1=head(revoked[-1])
        check('visible revoked asset denied',run(revoked,h1,obs(h1,['A','B'])),deny)
        check('omitted revoked asset blocked against complete master',run(revoked,h1,obs(h1,['A'])),('ALLOW','HOLD','HOLD'))
        check('old master replay against new pinned head',run(chain,h1,o0),hold)
        check('stale observation at new head',run(revoked,h1,o0),hold)
        check('wrong request nonce',run(chain,h0,o0,secrets.token_hex(32)),hold)
        check('incorrect observer signature',run(chain,h0,obs(h0,['A','B'],x)),hold)
        tam=copy.deepcopy(o0);tam['event']['inventory']=['A'];check('modified observation',run(chain,h0,tam),hold)
        tam=copy.deepcopy(o0);tam['event']['scope']=['A'];check('wrong observation scope',run(chain,h0,tam),hold)
        check('malformed observation',run(chain,h0,None),hold)
        challenge=revoked+[signed(c.event(revoked,'CHALLENGE',0,'UNRESOLVED',['B']),p,r)]; h2=head(challenge[-1]);check('challenge holds even clean observed inventory',run(challenge,h2,obs(h2,['A'])),hold)
        amend_event=c.event(challenge,'AMEND',1,'VERIFIED',['B']); amendment=signed(amend_event,p,r); revised=challenge+[amendment];h3=head(amendment)
        check('agreed amendment restores authorization',run(revised,h3,obs(h3,['A'])),allow)
        check('candidate commitment and alternatives preserved',(c.root,c.alternatives),(root,[['A','B'],['A'],['A','C']]))
        check('revoked asset still prohibited after amendment',run(revised,h3,obs(h3,['A','B'])),('DENY','HOLD','HOLD'))
        for label,bad in [('missing reviewer signature',{'event':amend_event,'p':amendment['p'],'r':''}),('wrong principal key',signed(amend_event,x,r)),('wrong reviewer key',signed(amend_event,p,y))]:
            check(label,run(challenge+[bad],h3,obs(h3,['A'])),hold)
        bad=copy.deepcopy(amendment);bad['event']['evidence']=digest('changed','evidence');hb=head(bad);check('modified signed event',run(challenge+[bad],hb,obs(hb,['A'])),hold)
        for label,event in [('amend without challenge',c.event(revoked,'AMEND',1,'VERIFIED',['B'])),('revocation rollback',c.event(revised,'REVOKE',1,'VERIFIED',[])),('uncommitted candidate index',c.event(challenge,'AMEND',99,'VERIFIED',['B']))]:
            prior=revoked if label=='amend without challenge' else revised if label=='revocation rollback' else challenge
            b=signed(event,p,r); hb=head(b);check(label,run(prior+[b],hb,obs(hb,['A'])),hold)
        check('reordered history',run([revoked[-1],chain[0]],h1,obs(h1,['A','B'])),hold)
        c.alternatives[0]=['A'];check('substituted committed candidate collection',run(chain,h0,o0),hold);c.alternatives[0]=['A','B']
        check('boundary: old history accepted if old checkpoint and nonce trusted',run(chain,h0,o0),allow,True)
        wrong=[signed(c.event([],'GENESIS',1,'VERIFIED',['B']),p,r)]; hw=head(wrong[-1]);check('boundary: wrong master and observation agree, actual B hidden',run(wrong,hw,obs(hw,['A'])),allow,True)
        check('signature component lengths',[len(amendment['p'])//2,len(amendment['r'])//2,len(o0['signature'])//2],[3309,7856,3309])
    result={'version':VERSION,'openssl':cli('version').decode().strip(),'checks':checks,'finite':finite()}
    print(json.dumps(result,indent=2)); need(all(x['pass_'] for x in checks),'test failed'); need(result['finite']['conditional_violations']==result['finite']['cd_disposition_mismatches']==0,'finite check failed')

if __name__=='__main__': main()
