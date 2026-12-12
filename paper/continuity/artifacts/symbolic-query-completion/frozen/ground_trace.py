"""Isolated finite ground-rule diagnostic; not a Tamarin proof certificate."""
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import re

import continuity_multi_epoch_search as contract

TARGET = 'two_rounds_recover_with_exposed_ancestor_is_executable'
SOURCE_SHA = 'dde5d06a071b1560da0d4c28c3f1fd81a3c39708f9fd8564ee391ddc362bcf7f'
TOKEN = re.compile(r"\s+|-->|--|->|%\+|[~%$#]?[A-Za-z_][A-Za-z_0-9]*(?:\.[0-9]+)*|%[0-9]+|'(?:\\.|[^'\\])*'|[0-9]+|[<>()\[\],.!:=+@]|[∀∃¬∧∨⇒]")


class TraceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise TraceError(message)


def tokens(text):
    result = []
    position = 0
    while position < len(text):
        match = TOKEN.match(text, position)
        require(match is not None, f'Unsupported syntax at {position}: {text[position:position+50]!r}')
        item = match[0]
        if not item.isspace():
            result.append(item)
        position = match.end()
    return result


@dataclass(frozen=True)
class Expr:
    kind: str
    name: str | int
    args: tuple = ()


@dataclass(frozen=True)
class Fact:
    persistent: bool
    name: str
    args: tuple


@dataclass(frozen=True)
class Rule:
    name: str
    left: tuple
    actions: tuple
    right: tuple


def variables(expression):
    if expression.kind == 'var':
        return {expression.name}
    return set().union(*(variables(arg) for arg in expression.args))


class Parser:
    def __init__(self, text, functions):
        self.items = tokens(text)
        self.at = 0
        self.functions = functions

    def peek(self):
        return self.items[self.at] if self.at < len(self.items) else None

    def take(self, expected=None):
        item = self.peek()
        require(item is not None and (expected is None or item == expected),
                f'Expected {expected!r}, got {item!r}, token {self.at}')
        self.at += 1
        return item

    def term(self):
        left = self.primary()
        while self.peek() == '%+':
            self.take()
            left = Expr('fun', '%+', (left, self.primary()))
        return left

    def primary(self):
        item = self.take()
        if item == '(':
            result = self.term()
            self.take(')')
            return result
        if item == '<':
            values = [self.term()]
            while self.peek() == ',':
                self.take()
                values.append(self.term())
            self.take('>')
            require(len(values) >= 2, 'Tuple must have at least two components')
            result = values[-1]
            for value in reversed(values[:-1]):
                result = Expr('fun', 'pair', (value, result))
            return result
        if item.startswith("'"):
            require('\\' not in item, 'Escaped constants are outside this diagnostic parser')
            return Expr('public', item[1:-1])
        if re.fullmatch(r'%[0-9]+', item):
            require(item == '%1', 'Only the declared positive-natural constant is accepted')
            return Expr('nat', 1)
        if self.peek() == '(':
            self.take()
            args = []
            if self.peek() != ')':
                args.append(self.term())
                while self.peek() == ',':
                    self.take()
                    args.append(self.term())
            self.take(')')
            require(self.functions.get(item) == len(args), f'Undeclared function/arity: {item}')
            return Expr('fun', item, tuple(args))
        if item in self.functions:
            require(self.functions[item] == 0, 'Non-nullary function without arguments')
            return Expr('fun', item)
        require(re.fullmatch(r'[~%$#]?[A-Za-z_][A-Za-z_0-9]*(?:\.[0-9]+)*', item), 'Invalid variable')
        return Expr('var', item)

    def facts(self):
        self.take('[')
        result = []
        while self.peek() != ']':
            persistent = self.peek() == '!'
            if persistent:
                self.take()
            name = self.take()
            require(re.fullmatch(r'[A-Z][A-Za-z_0-9]*', name), 'Invalid fact name')
            self.take('(')
            args = []
            if self.peek() != ')':
                args.append(self.term())
                while self.peek() == ',':
                    self.take()
                    args.append(self.term())
            self.take(')')
            if self.peek() == '[':
                self.take()
                attributes = []
                while self.peek() != ']':
                    item = self.take()
                    require(item in ('+', 'no_precomp', ','), 'Unsupported fact annotation')
                    attributes.append(item)
                self.take(']')
                require(attributes, 'Empty fact annotation')
            result.append(Fact(persistent, name, tuple(args)))
            if self.peek() != ',':
                break
            self.take()
        self.take(']')
        return tuple(result)


class Model:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == SOURCE_SHA, 'Wrong frozen certificate')
        checked = contract.theory(data)
        require(len(checked.queries) == 40, 'Query inventory changed')
        self.query = checked.by_name[TARGET]
        clean = contract.uncomment(data.decode())
        target_header = next(header for header in contract._HEADER.finditer(clean) if header[1] == TARGET)
        self.formula_text = clean[target_header.end():clean.index('"', target_header.end())]
        first = contract._HEADER.search(clean)
        prefix = clean[:first.start()]
        require(re.findall(r'builtins:\s*([^\n]+)', prefix) == ['natural-numbers'], 'Builtin set changed')
        headers = list(re.finditer(r'^rule \(modulo E\) ([A-Za-z_0-9]+):', prefix, re.M))
        require(len(headers) == 20, 'Rule inventory changed')
        signature = prefix.split('functions:', 1)[1].split('equations:', 1)[0]
        self.functions = {name: int(arity) for name, arity in re.findall(r'([A-Za-z_][A-Za-z_0-9]*)/([0-9]+)', signature)}
        require(self.functions.get('pair') == 2, 'Pairing declaration missing')
        equations = prefix.split('equations:', 1)[1][:headers[0].start() - prefix.index('equations:') - len('equations:')]
        parser = Parser(equations, self.functions)
        self.equations = []
        while parser.peek() is not None:
            left = parser.term()
            parser.take('=')
            right = parser.term()
            require(left.kind == 'fun' and variables(right) <= variables(left), 'Unsupported equation')
            self.equations.append((left, right))
            if parser.peek() is not None:
                parser.take(',')
        require([left.name for left, _ in self.equations] == [
            'decap', 'fst', 'scope_context', 'scope_epoch', 'scope_parent', 'scope_role',
            'scope_session', 'scope_target', 'sdec', 'snd', 'verify'], 'Equational inventory changed')
        restriction = prefix.index('restriction Equality:')
        require(len(re.findall(r'^restriction ', prefix, re.M)) == 1, 'Unexpected restriction')
        formula = prefix[restriction:].split('"')[1]
        require(re.sub(r'\s+', '', formula) == '∀xy#i.(Eq(x,y)@#i)⇒(x=y)', 'Equality restriction changed')
        self.rules = {}
        for index, header in enumerate(headers):
            end = headers[index + 1].start() if index + 1 < len(headers) else restriction
            parser = Parser(prefix[header.end():end], self.functions)
            left = parser.facts()
            if parser.peek() == '-->':
                parser.take()
                actions = ()
            else:
                parser.take('--')
                actions = parser.facts()
                parser.take('->')
            right = parser.facts()
            require(parser.peek() is None, f'Unparsed rule suffix: {header[1]}')
            bound = set().union(*(variables(arg) for fact in left for arg in fact.args))
            used = set().union(*(variables(arg) for fact in actions + right for arg in fact.args))
            require(used <= bound, 'Unbound action/conclusion variable')
            self.rules[header[1]] = Rule(header[1], left, actions, right)
        self.source_sha256 = SOURCE_SHA


class Arena:
    """Exact constructor interning; IDs never stand for hashed equality."""
    def __init__(self, model):
        self.model = model
        self.nodes = []
        self.index = {}

    def intern(self, kind, name, args=()):
        node = (kind, name, tuple(args))
        if node not in self.index:
            self.index[node] = len(self.nodes)
            self.nodes.append(node)
        return self.index[node]

    def public(self, name):
        return self.intern('public', name)

    def natural(self, value):
        require(type(value) is int and value > 0, 'Natural terms are positive integers')
        return self.intern('nat', value)

    def function(self, name, args):
        if name == '%+':
            require(len(args) == 2 and all(self.nodes[arg][0] == 'nat' for arg in args), 'Natural addition sort')
            return self.natural(sum(self.nodes[arg][1] for arg in args))
        require(self.model.functions.get(name) == len(args), 'Ground function arity')
        node = self.intern('fun', name, args)
        for left, right in self.model.equations:
            if left.name != name:
                continue
            environment = {}
            if self.match(left, node, environment, normalize_known=False):
                return self.evaluate(right, environment)
        return node

    def evaluate(self, expression, environment):
        if expression.kind == 'var':
            require(expression.name in environment, f'Unbound variable: {expression.name}')
            return environment[expression.name]
        if expression.kind == 'public':
            return self.public(expression.name)
        if expression.kind == 'nat':
            return self.natural(expression.name)
        return self.function(expression.name, tuple(self.evaluate(arg, environment) for arg in expression.args))

    def match(self, expression, node_id, environment, *, normalize_known=True):
        node = self.nodes[node_id]
        if expression.kind == 'var':
            variable = expression.name
            if variable.startswith('%') and node[0] != 'nat':
                return False
            if variable.startswith('~') and node[0] != 'fresh':
                return False
            if variable.startswith('$') and node[0] != 'public':
                return False
            require(not variable.startswith('#'), 'Time variable in protocol term')
            if variable in environment:
                return environment[variable] == node_id
            environment[variable] = node_id
            return True
        if expression.kind in ('public', 'nat'):
            return node == (expression.kind, expression.name, ())
        if normalize_known and variables(expression) <= environment.keys():
            return self.evaluate(expression, environment) == node_id
        if node[0] != 'fun' or node[1] != expression.name or len(node[2]) != len(expression.args):
            return False
        for pattern, value in zip(expression.args, node[2], strict=True):
            if not self.match(pattern, value, environment, normalize_known=normalize_known):
                return False
        return True

    def tree_size(self, node_id):
        sizes = []
        for kind, name, args in self.nodes[:node_id + 1]:
            sizes.append(2 * name - 1 if kind == 'nat' else 1 + sum(sizes[arg] for arg in args))
        return sizes[node_id]


class Execution:
    def __init__(self, model):
        self.model = model
        self.arena = Arena(model)
        self.linear = Counter()
        self.persistent = set()
        self.fresh = set()
        self.outputs = []
        self.events = []
        self.steps = []

    def ground_fact(self, fact, environment):
        return Fact(fact.persistent, fact.name,
                    tuple(self.arena.evaluate(arg, environment) for arg in fact.args))

    def recipe(self, expression):
        require(isinstance(expression, dict) and len(expression) == 1, 'Recipe must have one operation')
        if 'out' in expression:
            index = expression['out']
            require(type(index) is int and 0 <= index < len(self.outputs), 'Output reference unavailable at this time')
            return self.outputs[index]['term']
        if 'public' in expression:
            require(type(expression['public']) is str, 'Public constant recipe')
            return self.arena.public(expression['public'])
        if 'nat' in expression:
            return self.arena.natural(expression['nat'])
        require('call' in expression, 'Private literals/internal term IDs are not attacker recipes')
        call = expression['call']
        require(isinstance(call, list) and len(call) == 2 and isinstance(call[1], list), 'Function recipe shape')
        name, arguments = call
        require(name in self.model.functions or name == '%+', 'Recipe uses undeclared function')
        return self.arena.function(name, tuple(self.recipe(argument) for argument in arguments))

    def deliver(self, recipe):
        value = self.recipe(recipe)
        timepoint = len(self.steps) + 1
        self.linear[Fact(False, 'In', (value,))] += 1
        self.events.append((timepoint, Fact(False, 'K', (value,))))
        self.steps.append({'kind': 'intruder-send', 'recipe': recipe, 'term': value})
        return value

    def _instantiate(self, rule, environment):
        expected = set().union(*(variables(arg) for fact in rule.left for arg in fact.args))
        require(environment.keys() == expected, f'Incomplete or extra substitution for {rule.name}')
        for name, value in environment.items():
            require(type(value) is int and 0 <= value < len(self.arena.nodes), 'Invalid substitution term ID')
            require(self.arena.match(Expr('var', name), value, {}), f'Wrong substitution sort: {name}')
        left = tuple(self.ground_fact(fact, environment) for fact in rule.left)
        actions = tuple(self.ground_fact(fact, environment) for fact in rule.actions)
        right = tuple(self.ground_fact(fact, environment) for fact in rule.right)
        new_fresh = [fact.args[0] for fact in left if fact.name == 'Fr']
        require(len(new_fresh) == len(set(new_fresh)) and not set(new_fresh) & self.fresh, 'Fresh value reused')
        require(all(self.arena.nodes[value][0] == 'fresh' for value in new_fresh), 'Fr requires a fresh atom')
        needed = Counter(fact for fact in left if not fact.persistent and fact.name != 'Fr')
        require(all(self.linear[fact] >= count for fact, count in needed.items()), f'Missing linear premise: {rule.name}')
        require(all(fact in self.persistent for fact in left if fact.persistent), f'Missing persistent premise: {rule.name}')
        require(all(fact.name != 'Eq' or (len(fact.args) == 2 and fact.args[0] == fact.args[1]) for fact in actions),
                f'Equality restriction failed: {rule.name}')
        return left, actions, right, new_fresh, needed

    def apply(self, name, environment):
        require(name in self.model.rules, 'Unknown rule')
        rule = self.model.rules[name]
        left, actions, right, new_fresh, needed = self._instantiate(rule, environment)
        self.linear.subtract(needed)
        self.linear = +self.linear
        self.fresh.update(new_fresh)
        timepoint = len(self.steps) + 1
        self.events.extend((timepoint, fact) for fact in actions)
        output_indices = []
        for fact in right:
            if fact.name == 'Out':
                require(not fact.persistent and len(fact.args) == 1, 'Out fact shape')
                output_indices.append(len(self.outputs))
                self.outputs.append({'step': timepoint, 'term': fact.args[0]})
            elif fact.persistent:
                self.persistent.add(fact)
            else:
                self.linear[fact] += 1
        self.steps.append({'kind': 'rule', 'rule': name, 'substitution': dict(sorted(environment.items())),
                           'outputs': output_indices})
        return environment

    def fire(self, name, hints=None):
        """Construct a candidate substitution; apply() independently checks it."""
        rule = self.model.rules[name]
        initial = dict(hints or {})
        for fact in rule.left:
            if fact.name == 'Fr':
                require(not fact.persistent and len(fact.args) == 1 and fact.args[0].kind == 'var'
                        and fact.args[0].name.startswith('~'), 'Unsupported Fr premise')
                variable = fact.args[0].name
                require(variable not in initial, 'Generator cannot override a fresh atom')
                initial[variable] = self.arena.intern('fresh', f'{len(self.steps)+1}:{name}:{variable}')
        candidates = list(self.linear) + sorted(self.persistent, key=lambda fact: (fact.name, fact.args))
        answers = []

        def solve(index, environment, used):
            if index == len(rule.left):
                answers.append(environment)
                return
            pattern = rule.left[index]
            if pattern.name == 'Fr':
                solve(index + 1, environment, used)
                return
            for fact in candidates:
                if (fact.name, fact.persistent, len(fact.args)) != (pattern.name, pattern.persistent, len(pattern.args)):
                    continue
                if not fact.persistent and used[fact] >= self.linear[fact]:
                    continue
                tentative = dict(environment)
                if not all(self.arena.match(left, right, tentative) for left, right in zip(pattern.args, fact.args, strict=True)):
                    continue
                next_used = used.copy()
                if not fact.persistent:
                    next_used[fact] += 1
                solve(index + 1, tentative, next_used)

        solve(0, initial, Counter())
        require(len(answers) == 1, f'Expected one guided rule instance for {name}, got {len(answers)}')
        return self.apply(name, answers[0])

    def last_output(self):
        require(self.steps[-1]['kind'] == 'rule' and len(self.steps[-1]['outputs']) == 1, 'Expected one protocol output')
        return {'out': self.steps[-1]['outputs'][0]}

    def unique_event(self, name, prefix):
        matches = [(timepoint, fact) for timepoint, fact in self.events
                   if fact.name == name and fact.args[:len(prefix)] == tuple(prefix)]
        require(len(matches) == 1, f'Expected unique event {name} with prefix {prefix}')
        return matches[0]


def call(name, *arguments):
    return {'call': [name, list(arguments)]}


def construct(model):
    execution = Execution(model)
    arena = execution.arena
    signer_a = execution.fire('Identity_Key')['~signer']
    signer_b = execution.fire('Identity_Key')['~signer']
    wrapping_a = execution.fire('Storage_Key')['~wrapping']
    wrapping_b = execution.fire('Storage_Key')['~wrapping']
    execution.deliver({'public': 'ground-witness-context'})
    setup = execution.fire('Setup', {'sa': signer_a, 'sb': signer_b, 'wa': wrapping_a, 'wb': wrapping_b})
    session = setup['~sid']
    role_a, role_b = arena.public('A'), arena.public('B')

    def round(proposer, responder):
        for name in ['Key_Reservation_1', 'Offer_Signing_2', 'Offer_Commit_3']:
            execution.fire(name, {'s': session, 'p': proposer})
        execution.deliver(execution.last_output())
        for name in ['Response_Reservation_4', 'Response_Compute_5', 'Response_Commit_6']:
            execution.fire(name, {'s': session, 'r': responder})
        execution.deliver(execution.last_output())
        for name in ['Final_Reservation_7', 'Final_Commit_8']:
            execution.fire(name, {'s': session, 'p': proposer})
        execution.deliver(execution.last_output())
        for name in ['Receipt_Reservation_9', 'Receipt_Commit_0']:
            execution.fire(name, {'s': session, 'r': responder})
        execution.deliver(execution.last_output())
        execution.fire('Receipt_Accept_0', {'s': session, 'p': proposer})

    round(role_a, role_b)
    first_confirmation = execution.unique_event('Confirmed', [session, role_b, arena.natural(2)])
    root1 = first_confirmation[1].args[3]
    execution.fire('Snapshot', {'s': session, 'role': role_b, '%epoch': arena.natural(2), 'phase': arena.public('0')})
    snapshot = execution.last_output()
    execution.fire('Cut', {'s': session})
    cut = execution.last_output()
    recipe = call('sdec', snapshot, call('snd', cut))
    for _ in range(8):
        recipe = call('snd', recipe)
    recipe = call('fst', recipe)
    require(execution.deliver(recipe) == root1, 'Recorded derivation does not reveal exactly the first root')
    round(role_b, role_a)
    execution.fire('Application_Message', {'s': session, 'role': role_a, '%epoch': arena.natural(3)})
    return execution


class FormulaParser(Parser):
    def formula(self):
        left = self.conjunction()
        if self.peek() == '⇒':
            self.take()
            return ('implies', left, self.formula())
        return left

    def conjunction(self):
        left = self.unary_formula()
        while self.peek() == '∧':
            self.take()
            left = ('and', left, self.unary_formula())
        return left

    def unary_formula(self):
        if self.peek() == '¬':
            self.take()
            return ('not', self.unary_formula())
        if self.peek() in ('∀', '∃'):
            kind = 'forall' if self.take() == '∀' else 'exists'
            declared = []
            while self.peek() != '.':
                name = self.take()
                require(re.fullmatch(r'[%#]?[A-Za-z_][A-Za-z_0-9]*', name), 'Unsupported quantifier variable')
                declared.append(name)
            self.take('.')
            require(declared and len(declared) == len(set(declared)), 'Duplicate/empty quantifier')
            return (kind, tuple(declared), self.formula())
        if self.peek() == '(':
            self.take()
            value = self.formula()
            self.take(')')
            return value
        if self.peek() and re.fullmatch(r'[A-Z][A-Za-z_0-9]*', self.peek()):
            name = self.take()
            self.take('(')
            args = [self.term()]
            while self.peek() == ',':
                self.take()
                args.append(self.term())
            self.take(')')
            self.take('@')
            time = self.term()
            require(time.kind == 'var' and time.name.startswith('#'), 'Event time variable required')
            return ('event', name, tuple(args), time)
        left = self.term()
        operation = self.take()
        require(operation in ('=', '<'), 'Unsupported formula comparison')
        return ('equals' if operation == '=' else 'before', left, self.term())


class FormulaCheck:
    def __init__(self, execution):
        self.execution = execution
        self.arena = execution.arena
        parser = FormulaParser(execution.model.formula_text, execution.model.functions)
        self.formula = parser.formula()
        require(parser.peek() is None, 'Unparsed target-formula suffix')

    def value(self, expression, environment):
        if expression.kind == 'var' and expression.name.startswith('#'):
            require(expression.name in environment and environment[expression.name][0] == 'time', 'Unbound/ill-sorted time')
            return environment[expression.name]
        terms = {name: value[1] for name, value in environment.items() if value[0] == 'term'}
        return ('term', self.arena.evaluate(expression, terms))

    def event_matches(self, pattern, environment):
        _, name, args, time = pattern
        for timepoint, fact in self.execution.events:
            if fact.name != name or len(fact.args) != len(args):
                continue
            terms = {key: value[1] for key, value in environment.items() if value[0] == 'term'}
            if not all(self.arena.match(left, right, terms) for left, right in zip(args, fact.args, strict=True)):
                continue
            value = ('time', timepoint)
            if time.name in environment and environment[time.name] != value:
                continue
            matched = dict(environment)
            matched.update((key, ('term', term)) for key, term in terms.items())
            matched[time.name] = value
            yield matched

    def evaluate(self, formula, environment):
        kind = formula[0]
        if kind == 'and':
            return self.evaluate(formula[1], environment) and self.evaluate(formula[2], environment)
        if kind == 'not':
            return not self.evaluate(formula[1], environment)
        if kind == 'implies':
            return not self.evaluate(formula[1], environment) or self.evaluate(formula[2], environment)
        if kind == 'equals':
            return self.value(formula[1], environment) == self.value(formula[2], environment)
        if kind == 'before':
            left, right = self.value(formula[1], environment), self.value(formula[2], environment)
            require(left[0] == right[0] == 'time', 'Temporal order has non-time arguments')
            return left[1] < right[1]
        if kind == 'event':
            require(all(name in environment for argument in formula[2] for name in variables(argument))
                    and formula[3].name in environment, 'Unbound event variable outside a quantifier')
            return any(self.event_matches(formula, environment))
        require(kind in ('forall', 'exists'), 'Unsupported formula node')
        names, body = formula[1:]
        unbound = {key: value for key, value in environment.items() if key not in names}
        guard = body[1] if kind == 'forall' and body[0] == 'implies' else body
        require(guard[0] == 'event', 'Only complete action-guarded quantification is supported')
        guarded = set().union(*(variables(argument) for argument in guard[2])) | {guard[3].name}
        require(set(names) <= guarded, 'An infinite quantifier variable is not bound by its action guard')
        matches = list(self.event_matches(guard, unbound))
        if kind == 'exists':
            require(body[0] == 'event', 'Nested existential must be its complete action predicate')
            return bool(matches)
        require(body[0] == 'implies', 'Universal must retain its implication')
        return all(self.evaluate(body[2], matched) for matched in matches)

    def check(self, assignment):
        require(self.formula[0] == 'exists', 'Target is not existential')
        require(set(assignment) == set(self.formula[1]), 'Witness assignment differs from the complete quantified list')
        for name, value in assignment.items():
            require(isinstance(value, (tuple, list)) and len(value) == 2, 'Witness value shape')
            if name.startswith('#'):
                require(value[0] == 'time' and type(value[1]) is int and 1 <= value[1] <= len(self.execution.steps), 'Witness time sort')
            else:
                require(value[0] == 'term' and type(value[1]) is int and 0 <= value[1] < len(self.arena.nodes), 'Witness term sort')
                require(self.arena.match(Expr('var', name), value[1], {}), 'Witness term subtype')
        environment = {name: tuple(value) for name, value in assignment.items()}
        require(self.evaluate(self.formula[2], environment), 'The exact target formula is false on this trace')
        return True


def witness_assignment(execution):
    arena = execution.arena
    setup_time, setup = execution.unique_event('SessionKeys', [])
    session, signer_a, signer_b = setup.args
    role_a, role_b = arena.public('A'), arena.public('B')
    b1_time, b1 = execution.unique_event('Confirmed', [session, role_b, arena.natural(2)])
    a2_time, a2 = execution.unique_event('Confirmed', [session, role_a, arena.natural(3)])
    b2_time, _ = execution.unique_event('Confirmed', [session, role_b, arena.natural(3)])
    snapshot_time, snapshot = execution.unique_event('Snapshot', [session])
    cut_time, _ = execution.unique_event('Cut', [session])
    learn_time, _ = execution.unique_event('K', [b1.args[3]])
    generation_time, _ = execution.unique_event('KeyReserved', [session, arena.natural(3), role_b])
    encapsulation_time, _ = execution.unique_event('EncapReserved', [session, arena.natural(3), role_a])
    message_time, message = execution.unique_event('Message', [session, arena.natural(3), role_a])
    terms = {'s': session, 'sa': signer_a, 'sb': signer_b,
             'root1': b1.args[3], 'parent1': b1.args[4], 'root2': a2.args[3], 'parent2': a2.args[4],
             'revision': snapshot.args[3], 'key': message.args[3], 'payload': message.args[4]}
    times = {'#setup': setup_time, '#b1': b1_time, '#snap': snapshot_time, '#c': cut_time,
             '#learn': learn_time, '#g2': generation_time, '#e2': encapsulation_time,
             '#a2': a2_time, '#b2': b2_time, '#m': message_time}
    return {**{name: ('term', value) for name, value in terms.items()},
            **{name: ('time', value) for name, value in times.items()}}


def replay(model, certificate):
    require(certificate['source_sha256'] == model.source_sha256, 'Certificate model pin differs')
    execution = Execution(model)
    arena = execution.arena
    for index, record in enumerate(certificate['nodes']):
        require(isinstance(record, list) and len(record) == 3, 'DAG node shape')
        kind, name, arguments = record
        require(isinstance(arguments, list) and all(type(arg) is int and 0 <= arg < index for arg in arguments), 'DAG must be acyclic and topological')
        require(kind in ('public', 'fresh', 'nat', 'fun'), 'Unknown DAG node kind')
        if kind == 'fun':
            require(model.functions.get(name) == len(arguments), 'DAG function declaration/arity')
        else:
            require(not arguments, 'Atom contains arguments')
            require((type(name) is int and name > 0) if kind == 'nat' else type(name) is str, 'DAG atom sort')
        require(arena.intern(kind, name, arguments) == index, 'DAG duplicates an exact constructor')
    initial_node_count = len(arena.nodes)
    for recorded in certificate['steps']:
        if recorded['kind'] == 'rule':
            require(set(recorded) == {'kind', 'rule', 'substitution', 'outputs'}, 'Rule record shape')
            execution.apply(recorded['rule'], recorded['substitution'])
        else:
            require(recorded['kind'] == 'intruder-send' and set(recorded) == {'kind', 'recipe', 'term'}, 'Intruder record shape')
            execution.deliver(recorded['recipe'])
        require(execution.steps[-1] == recorded, 'Replayed step differs from the supplied certificate')
    require(len(arena.nodes) == initial_node_count, 'Certificate omitted an evaluated term')
    require(execution.outputs == certificate['outputs'], 'Output closure differs')
    events = [[timepoint, fact.name, list(fact.args)] for timepoint, fact in execution.events]
    require(events == certificate['events'], 'Action trace differs')
    return execution


if __name__ == '__main__':
    base = Path(__file__).resolve().parent
    source = base.parent / 'continuity-two-round-diagnostic/run-01/original.spthy'
    model = Model(source.read_bytes())
    execution = construct(model)
    growth = []
    for timepoint, fact in execution.events:
        if fact.name == 'Confirmed':
            growth.append({'step': timepoint, 'role': execution.arena.nodes[fact.args[1]][1],
                           'epoch': execution.arena.nodes[fact.args[2]][1],
                           'root_tree_nodes': execution.arena.tree_size(fact.args[3]),
                           'parent_tree_nodes': execution.arena.tree_size(fact.args[4])})
    certificate = {'source_sha256': SOURCE_SHA, 'scope': 'Unreviewed ground-rule diagnostic only; not a Tamarin certificate.',
                   'nodes': execution.arena.nodes, 'steps': execution.steps, 'outputs': execution.outputs,
                   'events': [[timepoint, fact.name, fact.args] for timepoint, fact in execution.events],
                   'growth': growth}
    with (base / 'TRACE-UNREVIEWED.json').open('x') as stream:
        json.dump(certificate, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'protocol_rules': sum(step['kind'] == 'rule' for step in execution.steps),
                      'steps': len(execution.steps), 'dag_nodes': len(execution.arena.nodes),
                      'growth': growth, 'target_formula_checked': False,
                      'independent_replay_completed': False}, indent=2))
