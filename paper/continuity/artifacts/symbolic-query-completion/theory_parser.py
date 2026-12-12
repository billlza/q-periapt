"""Parse Tamarin theory text and lemma declarations for the finite-witness verifier."""

from __future__ import annotations

from dataclasses import dataclass
import re

MAX_BYTES = 4 * 1024 * 1024
_HEADER = re.compile(r'^\s*lemma\s+([A-Za-z_][A-Za-z_0-9]*)\s*(\[[^\]]*\])?\s*:\s*(all-traces|exists-trace)?\s*"', re.M)
_TOKEN = re.compile(r"'(?:\\.|[^'\\])*'|[A-Za-z_][A-Za-z_0-9.']*|[0-9]+|==>|<=>|!=|->|[^\s]", re.S)


class SearchContractError(ValueError):
    pass


def require(value, message):
    if not value:
        raise SearchContractError(message)


def uncomment(text):
    """Blank comments while preserving offsets, newlines and quoted formulas."""
    out = list(text)
    i = 0
    quote = None
    while i < len(text):
        if quote is not None:
            if text[i] == '\\':
                i += 2
                continue
            if text[i] == quote:
                quote = None
            i += 1
        elif text[i] == '"' or (text[i] == "'" and
                                 (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_.'"))):
            quote = text[i]
            i += 1
        elif text.startswith('//', i):
            end = text.find('\n', i)
            end = len(text) if end < 0 else end
            out[i:end] = ' ' * (end - i)
            i = end
        elif text.startswith('/*', i):
            start, depth = i, 1
            i += 2
            while depth and i < len(text):
                if text.startswith('/*', i):
                    depth += 1
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            require(depth == 0, 'unterminated theory comment')
            out[start:i] = ['\n' if c == '\n' else ' ' for c in text[start:i]]
        else:
            i += 1
    require(quote is None, 'unterminated theory quote')
    return ''.join(out)


@dataclass(frozen=True)
class Query:
    name: str
    mode: str
    attributes: tuple[str, ...]
    formula: tuple[str, ...]

    @property
    def reusable(self):
        return 'reuse' in self.attributes or 'sources' in self.attributes


@dataclass(frozen=True)
class Theory:
    prefix: tuple[str, ...]
    queries: tuple[Query, ...]

    @property
    def by_name(self):
        return {q.name: q for q in self.queries}


def theory(data):
    require(type(data) is bytes and len(data) <= MAX_BYTES, 'theory exceeds bound')
    clean = uncomment(data.decode('utf-8', errors='strict'))
    headers = list(_HEADER.finditer(clean))
    require(headers, 'theory contains no complete lemma declaration')
    require(len(re.findall(r'^\s*lemma\b', clean, re.M)) == len(headers), 'unsupported lemma declaration')
    require(len(re.findall(r'^\s*end\s*$', clean, re.M)) == 1
            and clean.rstrip().endswith('end'), 'theory must have one terminal end')
    prefix = tuple(_TOKEN.findall(clean[:headers[0].start()]))
    queries = []
    for number, header in enumerate(headers):
        end = header.end()
        while end < len(clean):
            if clean[end] == '\\':
                end += 2
                continue
            if clean[end] == '"':
                break
            end += 1
        require(end < len(clean), 'unclosed lemma formula')
        limit = headers[number + 1].start() if number + 1 < len(headers) else len(clean)
        require(end < limit, 'overlapping lemma definitions')
        body = clean[end + 1:limit]
        require(not re.search(r'^\s*(?:rule|restriction|equations|functions|builtins|theory|tactic|heuristic|include)\b', body, re.M),
                'operational declaration after the first lemma')
        attrs = tuple(_TOKEN.findall(header[2][1:-1])) if header[2] else ()
        formula = tuple(_TOKEN.findall(clean[header.end():end]))
        require(formula, 'empty lemma proposition')
        queries.append(Query(header[1], header[3] or 'all-traces', attrs, formula))
    require(len({q.name for q in queries}) == len(queries), 'duplicate lemma')
    return Theory(prefix, tuple(queries))
