#!/usr/bin/env python3
"""Expand the manuscript's local section inputs into one submission source."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUT = re.compile(r'(?m)^[ \t]*\\(?:input|include)\{([^{}]+)\}[ \t]*(?:%[^\n]*)?$')
records: dict[str, dict[str, str | int]] = {}

def expand(path: Path, stack: tuple[Path, ...] = ()) -> str:
    path = path.resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError(f'Input escapes manuscript root: {path}')
    if path in stack:
        raise ValueError('Cyclic manuscript input: ' + str(path.relative_to(ROOT)))
    data = path.read_bytes()
    name = path.relative_to(ROOT).as_posix()
    records[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
    source = data.decode('utf-8')
    def replace(match: re.Match[str]) -> str:
        child = path.parent / match.group(1)
        if not child.suffix:
            child = child.with_suffix('.tex')
        body = expand(child, stack + (path,))
        child_name = child.resolve().relative_to(ROOT).as_posix()
        return f'% BEGIN SECTION SOURCE: {child_name}\n{body.rstrip()}\n% END SECTION SOURCE: {child_name}'
    result = INPUT.sub(replace, source)
    if re.search(r'(?m)^[^%\n]*\\(?:input|include)\s*[{ ]', result):
        raise ValueError(f'Unsupported unresolved input in {name}')
    return result

def external_references(source: str, specifications: list[str]) -> tuple[str, dict]:
    """Namespace references to companion documents; local labels keep precedence."""
    labels = set(re.findall(r'\\label\{([^{}]+)\}', source))
    external: dict[str, str] = {}
    identities = {}
    for specification in specifications:
        prefix, separator, name = specification.partition('=')
        if not separator or not re.fullmatch(r'[a-z]+', prefix):
            raise ValueError('Expected external label source PREFIX=FILE')
        path = (ROOT / name).resolve()
        if not path.is_relative_to(ROOT):
            raise ValueError('External label source escapes manuscript root')
        data = path.read_bytes()
        identities[name] = hashlib.sha256(data).hexdigest()
        for label in re.findall(r'\\label\{([^{}]+)\}', data.decode('utf-8')):
            external.setdefault(label, prefix + '-' + label)

    def label_name(label: str) -> str:
        return label if label in labels else external.get(label, label)

    def replace(match: re.Match[str]) -> str:
        names = ','.join(label_name(label.strip()) for label in match.group(2).split(','))
        return '\\' + match.group(1) + '{' + names + '}'

    source = re.sub(r'\\(ref|eqref|cref|Cref|pageref|autoref|nameref)\{([^{}]+)\}', replace, source)
    source = re.sub(r'\\hyperref\[([^\]]+)\]',
                    lambda match: '\\hyperref[' + label_name(match.group(1)) + ']', source)
    return source, identities


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--entry', default='main.tex')
    parser.add_argument('--output', default='joc-submission.tex')
    parser.add_argument('--manifest', default='flatten_manifest.json')
    parser.add_argument('--label-source', action='append', default=[])
    args = parser.parse_args()
    paths = [(ROOT / name).resolve() for name in (args.entry, args.output, args.manifest)]
    if any(not path.is_relative_to(ROOT) for path in paths):
        raise ValueError('Entry, output and manifest must stay within the manuscript root')
    source = '% Generated from the modular working source by flatten_manuscript.py.\n' + expand(paths[0])
    source, external = external_references(source, args.label_source)
    out = paths[1]
    out.write_text(source, encoding='utf-8')
    manifest = {
        'schema': 'qperiapt-joc-single-source/1',
        'input_entry': args.entry,
        'output': args.output,
        'output_sha256': hashlib.sha256(out.read_bytes()).hexdigest(),
        'inputs': dict(sorted(records.items())),
        'figure': 'figures/confirmation-cut.pdf',
        'bibliography': 'references.bib',
        'class': 'sn-jnl.cls',
        'bibliography_style': 'joc-basic.bst',
    }
    if external:
        manifest['external_label_sources'] = external
    paths[2].write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'Flattened {len(records)} source files to {out.name}.')


if __name__ == '__main__':
    main()
