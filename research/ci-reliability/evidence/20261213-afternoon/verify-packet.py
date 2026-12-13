#!/usr/bin/env python3
"""Verify retained hashes, compressed members and original ZIP CRCs in memory."""
from pathlib import Path
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parent

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

manifest = json.loads((ROOT/'MANIFEST.json').read_text())
listed = set()
for line in (ROOT/'SHA256SUMS').read_text().splitlines():
    expected, path = line.split('  ',1)
    assert path not in listed
    listed.add(path)
    assert digest((ROOT/path).read_bytes()) == expected, path
actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*') if p.is_file() and p.name!='SHA256SUMS'}
assert actual == listed, ('unlisted_or_missing',actual ^ listed)
manifest_paths = {row['path'] for row in manifest['files']}
assert manifest_paths == actual - {'MANIFEST.json'}
for row in manifest['files']:
    raw = (ROOT/row['path']).read_bytes()
    assert len(raw) == row['bytes'] and digest(raw) == row['sha256'],row['path']
for row in manifest['retention']:
    raw = (ROOT/row['retained']).read_bytes()
    assert len(raw) == row['bytes'] and digest(raw) == row['sha256'],row['retained']
members = 0
zip_count = 0
for item in manifest['archives']:
    compressed = (ROOT/item['path']).read_bytes()
    assert len(compressed)==item['bytes'] and digest(compressed)==item['sha256']
    raw = subprocess.check_output(['zstd','--quiet','-d','-c'],input=compressed)
    assert len(raw)==item['tar_bytes'] and digest(raw)==item['tar_sha256']
    zip_members = {z['member']:z for z in item['original_zip_integrity']}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
        entries = archive.getmembers()
        assert len(entries)==item['member_count']==len(item['members'])
        assert {x.name for x in entries}=={x['member'] for x in item['members']}
        for row in item['members']:
            entry=archive.getmember(row['member'])
            assert entry.isfile(),row['member']
            original=archive.extractfile(entry).read()
            assert len(original)==row['bytes'] and digest(original)==row['sha256'],row['member']
            members+=1
            if row['member'] in zip_members:
                expected=zip_members[row['member']]
                assert len(original)==expected['bytes'] and digest(original)==expected['sha256']
                with zipfile.ZipFile(io.BytesIO(original)) as z:
                    assert z.testzip() is None
                    assert len(z.infolist())==expected['entry_count']
                zip_count+=1
for path in ROOT.rglob('*.zip'):
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None,path
    zip_count+=1
print(json.dumps({'files':len(listed),'archives':len(manifest['archives']),'archived_members':members,'original_zip_crc_passes':zip_count,'status':'passed'},indent=2))
