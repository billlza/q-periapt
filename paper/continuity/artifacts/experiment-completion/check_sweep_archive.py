#!/usr/bin/env python3
"""Feed exact ZIP members to the frozen independent recount without extraction."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    '_q_periapt_archive_sweep_analysis', ROOT / 'analyze_sweep.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load retained sweep analysis source')
analysis = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = analysis
SPEC.loader.exec_module(analysis)
derive, audit, cases, case_id = analysis.derive, analysis.audit, analysis.cases, analysis.case_id

class ArchivePath:
    def __init__(self,index,archives,name=''):
        self.index=index;self.archives=archives;self.name=name
    def __truediv__(self,part):
        return ArchivePath(self.index,self.archives,self.name+'/'+part if self.name else part)
    def read_bytes(self):
        audit.require(self.name in self.index,'missing archived member: '+self.name)
        volume,item=self.index[self.name];data=self.archives[volume].read(self.name)
        audit.require(len(data)==item['bytes'] and hashlib.sha256(data).hexdigest()==item['sha256'],
                      'archived member digest mismatch: '+self.name)
        return data
    def read_text(self):return self.read_bytes().decode('utf-8')

def main():
    manifest=json.loads((ROOT/'sweep/archives.json').read_text());audit.require(manifest['complete_cases']==360,'archive case inventory')
    index={};archives={}
    expected_cases={case_id(*x) for x in cases()}
    expected_members={name+'/'+suffix for name in expected_cases
        for suffix in ('trace.jsonl.gz','receipt.json','recount.json','execution.log')}
    identity=json.loads((ROOT/'sources/production-identity-check.json').read_text())
    try:
        for volume in manifest['volumes']:
            path=ROOT/'sweep'/volume['path']
            audit.require(path.name==volume['path'] and path.suffix=='.zip','noncanonical volume path')
            data=path.read_bytes()
            audit.require(len(data)==volume['bytes'] and hashlib.sha256(data).hexdigest()==volume['sha256'],'volume digest mismatch')
            archive=zipfile.ZipFile(path);archives[volume['path']]=archive
            audit.require(archive.namelist()==[m['path'] for m in volume['members']],'ZIP member inventory/order mismatch')
            for item in volume['members']:
                name=item['path'];parts=Path(name).parts
                audit.require(len(parts)==2 and parts[0] in expected_cases and name not in index,'unexpected or duplicate ZIP member')
                index[name]=(volume['path'],item)
        audit.require(set(index)==expected_members,'incomplete per-case archive inventory')
        virtual=ArchivePath(index,archives)
        # Also read the execution logs and retained per-case recounts; no member
        # is excluded merely because it is not an input to the numeric summary.
        for name in index:(virtual/name).read_bytes()
        result=derive(virtual)
        for row in result['cases']:
            base=virtual/row['case']
            audit.require(json.loads((base/'recount.json').read_text())==row,'retained per-case recount differs')
            receipt=json.loads((base/'receipt.json').read_text())
            audit.require(receipt['binary_sha256']==identity['binaries']['sweep']['sha256'],'per-case binary mismatch')
        body=json.dumps(result,indent=2,sort_keys=True)+'\n'
        audit.require((ROOT/'sweep-summary.json').read_text()==body,'archived raw traces produce a different summary')
        print(json.dumps({'status':'passed','cases':len(result['cases']),'paired_comparisons':len(result['paired_comparisons']),
            'archive_volumes':len(archives),'verified_members':len(index),'same_frozen_recount':True},indent=2))
    finally:
        for archive in archives.values():archive.close()
if __name__=='__main__':main()
