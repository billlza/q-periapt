#!/usr/bin/env python3
"""Independent operational replay and exact quantified-formula checker.

Operational replay is derived from the independently written November checker,
retained verbatim as target/continuity-delayed-receipt/independent_check.py
in the archive identified by support_origin in source_identity.json. It imports
neither our trace constructor nor its parser/normalizer/formula checker. The
formula checker below is new and reads the exact proposition from reference.spthy.
"""
import sys,re,json,hashlib
import os
import stat
from pathlib import Path
from collections import Counter

MAX_INPUT_BYTES = 16 * 1024 * 1024


def read_json_input(filename):
    directory = os.path.realpath(os.path.dirname(filename) or '.')
    path = os.path.realpath(filename)
    if not path.startswith(os.path.join(directory, '')) or path == directory:
        raise ValueError('input must be a file within its selected directory')

    before = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_INPUT_BYTES:
        raise ValueError('expected a regular JSON file of at most 16 MiB')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError('input changed while opening it')
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError('JSON input exceeds 16 MiB')
    return json.loads(data.decode('utf-8'))


root=Path(__file__).resolve().parent
base=root/'traces'
data=(root/'frozen/reference.spthy').read_bytes()
assert hashlib.sha256(data).hexdigest()=='dde5d06a071b1560da0d4c28c3f1fd81a3c39708f9fd8564ee391ddc362bcf7f'
source=data.decode()
assert len(sys.argv)==3, 'Usage: independent_check.py TRACE WITNESS'
trace=read_json_input(sys.argv[1])
record=read_json_input(sys.argv[2])
witness=record['witness']
assert record['source_sha256']==trace['source_sha256']==hashlib.sha256(data).hexdigest()
prefix=source[:source.index('\nlemma ')]
assert all('/*' not in x and '//' not in x for x in re.findall(r"'[^']*'",prefix))
clean=re.sub(r'/\*.*?\*/|//[^\n]*',' ',prefix,flags=re.S)
assert clean.count('builtins:')==1 and re.search(r'builtins:\s*natural-numbers\s*functions:',clean)
sig=clean.split('functions:',1)[1].split('equations:',1)[0].strip()
decls=sig.split(',')
assert all(re.fullmatch(r'\s*[A-Za-z_]\w*/\d+\s*',s) for s in decls)
functions={s.strip().split('/')[0]:int(s.strip().split('/')[1]) for s in decls}
assert len(functions)==len(decls)==20
lex=re.compile(r"\s*(-->|--|->|%\+|%1|[~%$#]?[A-Za-z_]\w*(?:\.\d+)*|'[^']*'|[<>()\[\],.!:=+@]|[∀∃¬∧∨⇒])")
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


class Formula(P):
    def formula(self):
        value = self.conjunction()
        if self.peek() == '⇒':
            self.pop()
            value = ('implies', value, self.formula())
        return value

    def conjunction(self):
        value = self.unary()
        while self.peek() == '∧':
            self.pop()
            value = ('and', value, self.unary())
        return value

    def unary(self):
        if self.peek() == '¬':
            self.pop()
            return ('not', self.unary())
        if self.peek() in ('∀', '∃'):
            kind = 'all' if self.pop() == '∀' else 'some'
            names = []
            while self.peek() != '.':
                name = self.pop()
                assert re.fullmatch(r'[%#]?[A-Za-z_]\w*', name)
                names.append(name)
            self.pop('.')
            assert names and len(set(names)) == len(names)
            return (kind, tuple(names), self.formula())
        if self.peek() == '(':
            self.pop()
            value = self.formula()
            self.pop(')')
            return value
        if self.peek() and re.fullmatch(r'[A-Z]\w*', self.peek()):
            name = self.pop()
            self.pop('(')
            args = [self.term()]
            while self.peek() == ',':
                self.pop()
                args.append(self.term())
            self.pop(')')
            self.pop('@')
            time = self.pop()
            assert time.startswith('#')
            return ('event', name, tuple(args), time)
        left = self.term()
        op = self.pop()
        assert op in ('=', '<')
        return (op, left, self.term())


name = record['target']
header = re.search(r'^lemma\s+' + re.escape(name) + r'\b[^\"]*\"', source, re.M)
assert header is not None
formula_text = source[header.end():source.index('"', header.end())]
parser = Formula(formula_text)
formula = parser.formula()
assert parser.peek() is None
counterexample = record.get('claim') == 'counterexample-to-all-traces'
assert formula[0] == ('all' if counterexample else 'some')
assert set(witness) == set(formula[1]), 'Missing or extra existential variable'
env = {}
for variable, (kind, value) in witness.items():
    assert type(value) is int
    if variable.startswith('#'):
        assert kind == 'time' and 1 <= value <= len(trace['steps'])
        env[variable] = value
    else:
        assert kind == 'term' and 0 <= value < len(mapped)
        env[variable] = mapped[value]
        assert sort_ok(variable, env[variable])


def val(term, assignment):
    if term[0] == 'v' and term[1].startswith('#'):
        return ('time', assignment[term[1]])
    return ('term', evaluate(term, assignment))


def fm(term, value, assignment):
    # Normalize fully bound compound terms, including the natural-number sums
    # used by every historical epoch and phase-position constant.
    if vs(term) <= assignment.keys():
        return evaluate(term, assignment) == value
    if term[0] == 'v':
        if not sort_ok(term[1], value):
            return False
        assignment[term[1]] = value
        return True
    k, n, a = term
    gk, gn, ga = nodes[value]
    return ((k, n, len(a)) == (gk, gn, len(ga))
            and all(fm(x, y, assignment) for x, y in zip(a, ga)))


def event_environments(pattern, assignment):
    _, event, args, timevar = pattern
    for time, event_name, ground_args in events:
        if event_name != event or len(args) != len(ground_args):
            continue
        if timevar in assignment and assignment[timevar] != time:
            continue
        extension = dict(assignment)
        if all(fm(x, y, extension) for x, y in zip(args, ground_args)):
            extension[timevar] = time
            yield extension


checks = Counter()


def truth(node, assignment):
    kind = node[0]
    checks[kind] += 1
    if kind == 'and':
        return truth(node[1], assignment) and truth(node[2], assignment)
    if kind == 'not':
        return not truth(node[1], assignment)
    if kind == 'implies':
        return not truth(node[1], assignment) or truth(node[2], assignment)
    if kind == '=':
        return val(node[1], assignment) == val(node[2], assignment)
    if kind == '<':
        left, right = val(node[1], assignment), val(node[2], assignment)
        assert left[0] == right[0] == 'time'
        return left[1] < right[1]
    if kind == 'event':
        assert all(v in assignment for t in node[2] for v in vs(t))
        assert node[3] in assignment
        return any(event_environments(node, assignment))
    assert kind in ('all', 'some')
    declared, body = node[1:]
    local = {k: v for k, v in assignment.items() if k not in declared}
    guard = body[1] if kind == 'all' and body[0] == 'implies' else body
    assert guard[0] == 'event', 'Quantifier must be completely action guarded'
    assert set(declared) <= set().union(*(vs(t) for t in guard[2])) | {guard[3]}
    bindings = list(event_environments(guard, local))
    if kind == 'some':
        assert body[0] == 'event'
        return bool(bindings)
    assert body[0] == 'implies'
    return all(truth(body[2], extension) for extension in bindings)


formula_value = truth(formula[2], env)
assert formula_value != counterexample, 'The complete exact formula has the wrong truth value'
print(json.dumps({
    'target': name,
    'source_sha256': hashlib.sha256(data).hexdigest(),
    'formula_sha256': hashlib.sha256(formula_text.encode()).hexdigest(),
    'independent_source_parse': {'functions': len(functions), 'equations': len(equations),
                                 'rules': len(rules), 'restrictions': 1},
    'ground_steps': len(rows), 'fresh_births': len(born), 'events': len(events),
    'outputs': len(outputs), 'eq_actions': sum(r[-1] for r in rows),
    'quantified_variables': len(witness), 'formula_checks': dict(checks),
    'all_rules_checked': True, 'all_freshness_checked': True,
    'all_network_recipes_checked': True, 'all_global_quantifiers_checked': True,
    'complete_formula_true': formula_value,
    'counterexample_to_all_traces': counterexample, 'tamarin_proof': False
}, indent=2))

