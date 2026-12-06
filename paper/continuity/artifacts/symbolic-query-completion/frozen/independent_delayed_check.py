import sys,re,json,hashlib
from pathlib import Path
from collections import Counter
root=Path.cwd()
base=root/'target/continuity-delayed-receipt'
data=(root/'target/continuity-two-round-diagnostic/run-01/original.spthy').read_bytes()
assert hashlib.sha256(data).hexdigest()=='dde5d06a071b1560da0d4c28c3f1fd81a3c39708f9fd8564ee391ddc362bcf7f'
source=data.decode()
trace=json.loads(Path(sys.argv[1]).read_text()) if len(sys.argv)>1 else json.loads((base/'TRACE.json').read_text())
witness=json.loads(Path(sys.argv[2]).read_text()) if len(sys.argv)>2 else json.loads((base/'READBACK.json').read_text())['witness']
prefix=source[:source.index('\nlemma ')]
assert all('/*' not in x and '//' not in x for x in re.findall(r"'[^']*'",prefix))
clean=re.sub(r'/\*.*?\*/|//[^\n]*',' ',prefix,flags=re.S)
assert clean.count('builtins:')==1 and re.search(r'builtins:\s*natural-numbers\s*functions:',clean)
sig=clean.split('functions:',1)[1].split('equations:',1)[0].strip()
decls=sig.split(',')
assert all(re.fullmatch(r'\s*[A-Za-z_]\w*/\d+\s*',s) for s in decls)
functions={s.strip().split('/')[0]:int(s.strip().split('/')[1]) for s in decls}
assert len(functions)==len(decls)==20
lex=re.compile(r"\s*(-->|--|->|%\+|%1|[~%$#]?[A-Za-z_]\w*(?:\.\d+)*|'[^']*'|[<>()\[\],.!:=+@])")
class P:
    def __init__(self,s):
        self.t=[]; pos=0
        while s[pos:].strip():
            m=lex.match(s,pos); assert m,(pos,s[pos:pos+40])
            self.t.append(m[1]); pos=m.end()
        self.i=0
    def peek(self): return self.t[self.i] if self.i<len(self.t) else None
    def pop(self,s=None):
        x=self.peek(); assert x is not None and (s is None or x==s),(s,x,self.i)
        self.i+=1; return x
    def term(self):
        a=self.atom()
        while self.peek()=='%+':
            self.pop(); a=('f','%+',(a,self.atom()))
        return a
    def atom(self):
        s=self.pop()
        if s=='(':
            a=self.term(); self.pop(')'); return a
        if s=='<':
            a=[self.term()]
            while self.peek()==',': self.pop(); a.append(self.term())
            self.pop('>'); assert len(a)>1
            x=a[-1]
            for y in a[-2::-1]: x=('f','pair',(y,x))
            return x
        if s.startswith("'"): return ('public',s[1:-1],())
        if s=='%1': return ('nat',1,())
        if self.peek()=='(':
            self.pop(); a=[]
            if self.peek()!=')':
                a.append(self.term())
                while self.peek()==',': self.pop(); a.append(self.term())
            self.pop(')'); assert functions.get(s)==len(a)
            return ('f',s,tuple(a))
        if s in functions:
            assert functions[s]==0; return ('f',s,())
        assert re.fullmatch(r'[~%$#]?[A-Za-z_]\w*(?:\.\d+)*',s)
        return ('v',s,())
    def facts(self):
        self.pop('['); out=[]
        if self.peek()!=']':
            while True:
                persistent=self.peek()=='!'
                if persistent: self.pop()
                name=self.pop(); assert re.fullmatch(r'[A-Z]\w*',name)
                self.pop('('); args=[]
                if self.peek()!=')':
                    args.append(self.term())
                    while self.peek()==',': self.pop(); args.append(self.term())
                self.pop(')')
                if self.peek()=='[':
                    self.pop()
                    while self.peek()!=']': assert self.pop() in ('+',',','no_precomp')
                    self.pop(']')
                out.append((persistent,name,tuple(args)))
                if self.peek()!=',': break
                self.pop()
        self.pop(']'); return out
headers=list(re.finditer(r'\brule \(modulo E\) ([A-Za-z_]\w*):',clean))
assert len(headers)==20
eqtext=clean[clean.index('equations:')+len('equations:'):headers[0].start()]
p=P(eqtext); equations=[]
while p.peek():
    a=p.term(); p.pop('='); b=p.term(); equations.append((a,b))
    if p.peek(): p.pop(',')
assert len(equations)==11
restr=clean.index('restriction Equality:')
assert clean.count('restriction ')==1
assert re.sub(r'\s+','',clean[restr:].split('"')[1])=='∀xy#i.(Eq(x,y)@#i)⇒(x=y)'
rules={}
for i,h in enumerate(headers):
    text=clean[h.end():headers[i+1].start() if i+1<len(headers) else restr]
    p=P(text); lhs=p.facts()
    if p.peek()=='-->': p.pop(); act=[]
    else: p.pop('--'); act=p.facts(); p.pop('->')
    rhs=p.facts(); assert p.peek() is None
    rules[h[1]]=(lhs,act,rhs)
def vs(t):
    return {t[1]} if t[0]=='v' else set().union(*(vs(a) for a in t[2]))
def all_v(fs): return set().union(*(vs(a) for _,_,args in fs for a in args))
destructors={a[1] for a,b in equations}
def heads(t): return ({t[1]} if t[0]=='f' else set())|set().union(*(heads(a) for a in t[2]))
assert not any(heads(a)&destructors for lhs,_,_ in rules.values() for _,_,args in lhs for a in args)
assert all(all_v(act+rhs)<=all_v(lhs) for lhs,act,rhs in rules.values())
nodes=[]; ids={}
def intern(k,n,a=()):
    item=(k,n,tuple(a))
    if item not in ids: ids[item]=len(nodes); nodes.append(item)
    return ids[item]
def sort_ok(v,i):
    return not v.startswith('#') and (not v.startswith('%') or nodes[i][0]=='nat') and (not v.startswith('~') or nodes[i][0]=='fresh') and (not v.startswith('$') or nodes[i][0]=='public')
def match(t,i,env):
    k,n,a=t; gk,gn,ga=nodes[i]
    if k=='v':
        if not sort_ok(n,i): return False
        if n in env: return env[n]==i
        env[n]=i; return True
    return (k,n,len(a))==(gk,gn,len(ga)) and all(match(x,y,env) for x,y in zip(a,ga))
def evaluate(t,env):
    k,n,a=t
    if k=='v': return env[n]
    if k!='f': return intern(k,n)
    return function(n,[evaluate(x,env) for x in a])
def function(n,args):
    if n=='%+':
        assert len(args)==2 and all(nodes[i][0]=='nat' for i in args)
        return intern('nat',sum(nodes[i][1] for i in args))
    assert functions[n]==len(args)
    candidate=intern('f',n,args)
    for lhs,rhs in equations:
        env={}
        if match(lhs,candidate,env): return evaluate(rhs,env)
    return candidate
mapped=[]
for i,(k,n,args) in enumerate(trace['nodes']):
    assert all(type(a)is int and 0<=a<i for a in args)
    if k=='fun': v=function(n,[mapped[x] for x in args])
    else:
        assert k in ('public','fresh','nat') and not args
        assert (type(n)is int and n>0) if k=='nat' else type(n)is str
        v=intern(k,n)
    mapped.append(v)
fresh_cache={}
def fresh_leaves(i):
    if i not in fresh_cache:
        fresh_cache[i]={i} if nodes[i][0]=='fresh' else set().union(*(fresh_leaves(a) for a in nodes[i][2]))
    return fresh_cache[i]
linear=Counter(); persistent=set(); born=set(); outputs=[]; events=[]; rows=[]
def gf(f,env): return (f[0],f[1],tuple(evaluate(t,env) for t in f[2]))
def recipe(r):
    assert type(r)is dict and len(r)==1
    if 'out' in r:
        i=r['out']; assert type(i)is int and 0<=i<len(outputs); return outputs[i][1]
    if 'public' in r: assert type(r['public'])is str; return intern('public',r['public'])
    if 'nat' in r: assert type(r['nat'])is int and r['nat']>0; return intern('nat',r['nat'])
    name,args=r['call']; assert name in functions or name=='%+'
    return function(name,[recipe(x) for x in args])
for time,s in enumerate(trace['steps'],1):
    new_outputs=[]; eq_count=0
    if s['kind']=='intruder-send':
        value=recipe(s['recipe']); assert value==mapped[s['term']]
        assert fresh_leaves(value)<=born
        linear[(False,'In',(value,))]+=1; events.append((time,'K',(value,)))
    else:
        lhs,act,rhs=rules[s['rule']]
        assert set(s['substitution'])==all_v(lhs)
        env={n:mapped[i] for n,i in s['substitution'].items()}
        assert all(sort_ok(n,v) for n,v in env.items())
        left=[gf(x,env) for x in lhs]; action=[gf(x,env) for x in act]; right=[gf(x,env) for x in rhs]
        new=[a[0] for persistent_,name,a in left if name=='Fr']
        assert len(new)==len(set(new)) and not(set(new)&born)
        assert all(nodes[i][0]=='fresh' for i in new)
        assert all(fresh_leaves(v)<=(born|set(new)) for v in env.values())
        need=Counter(x for x in left if not x[0] and x[1]!='Fr')
        assert all(linear[x]>=n for x,n in need.items())
        assert all(x in persistent for x in left if x[0])
        for _,name,a in action:
            if name=='Eq': assert len(a)==2 and a[0]==a[1]; eq_count+=1
            events.append((time,name,a))
        linear.subtract(need); linear=+linear; born.update(new)
        for x in right:
            if x[1]=='Out':
                assert not x[0] and len(x[2])==1
                new_outputs.append(len(outputs)); outputs.append((time,x[2][0]))
            elif x[0]: persistent.add(x)
            else: linear[x]+=1
        assert new_outputs==s['outputs']
    rows.append((time,s.get('rule','intruder-send'),len(born),sum(linear.values()),len(persistent),eq_count))
assert outputs==[(o['step'],mapped[o['term']]) for o in trace['outputs']]
assert events==[(t,n,tuple(mapped[i] for i in a)) for t,n,a in trace['events']]

# The operational parser/normalizer above is extracted from the prior independent
# Appendix A. This explicit formula readback is specific to original.spthy's
# delayed_receipt_exposes_pre_cut_epoch_two_reservation declaration.
expected_terms={'s','sa','sb','root1','parent1','root2','parent2','revision','key','payload'}
expected_times={'#setup','#b1','#g2','#snap','#c','#a1','#e2','#a2','#b2','#m','#known'}
assert set(witness)==expected_terms|expected_times
w={name:(mapped[v] if kind=='term' else v) for name,(kind,v) in witness.items()}
a=intern('public','A'); b=intern('public','B'); phase3=intern('public','3')
n2=intern('nat',2); n3=intern('nat',3)
def has(name,args,time): return (time,name,tuple(args)) in events
positive=[
('SessionKeys',[w['s'],w['sa'],w['sb']],w['#setup']),
('Confirmed',[w['s'],b,n2,w['root1'],w['parent1']],w['#b1']),
('KeyReserved',[w['s'],n3,b],w['#g2']),
('RootBefore',[w['s'],b,n3,w['root1'],w['parent1']],w['#g2']),
('Snapshot',[w['s'],b,n3,w['revision']],w['#snap']),
('CapturedPhase',[w['s'],b,n3,phase3],w['#snap']),
('Cut',[w['s']],w['#c']),
('Confirmed',[w['s'],a,n2,w['root1'],w['parent1']],w['#a1']),
('EncapReserved',[w['s'],n3,a],w['#e2']),
('RootBefore',[w['s'],a,n3,w['root1'],w['parent1']],w['#e2']),
('Confirmed',[w['s'],a,n3,w['root2'],w['parent2']],w['#a2']),
('Confirmed',[w['s'],b,n3,w['root2'],w['parent2']],w['#b2']),
('Message',[w['s'],n3,a,w['key'],w['payload']],w['#m']),
('K',[w['payload']],w['#known'])]
assert len(positive)==14 and all(has(*p) for p in positive), 'Exact positive event conjunction fails'
assert w['sa']!=w['sb'], 'Signer inequality fails'
orders=[('#b1','#g2'),('#g2','#snap'),('#snap','#c'),('#c','#a1'),
        ('#c','#e2'),('#a2','#m'),('#b2','#m'),('#m','#known')]
assert all(w[x]<w[y] for x,y in orders), 'Exact strict order conjunction fails'
snaps=[(t,args) for t,n,args in events if n=='Snapshot']
assert snaps==[(w['#snap'],(w['s'],b,n3,w['revision']))], 'Global unique snapshot fails'
assert not any(n=='IdentityLeak' for _,n,_ in events), 'Global no identity leak fails'
assert not any(n=='EntropyLeak' for _,n,_ in events), 'Global no entropy leak fails'
print(json.dumps({'independent_source_parse':{'functions':len(functions),'equations':len(equations),
      'rules':len(rules),'left_destructor_occurrences':0},'ground_steps':len(rows),'fresh_births':len(born),
      'outputs':len(outputs),'events':len(events),'eq_actions':sum(r[-1] for r in rows),
      'formula_checks':{'positive_events':14,'orders':8,'distinct_signers':True,
      'global_snapshot_universal':True,'global_identity_absence':True,'global_entropy_absence':True},
      'terminal_linear':sum(linear.values()),'terminal_persistent':len(persistent),'all_steps':rows},indent=2))
