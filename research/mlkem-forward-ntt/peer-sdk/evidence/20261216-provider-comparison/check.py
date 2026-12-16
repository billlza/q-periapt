"""Validate the second run, the pilot and the negative controls for the replay tool."""
import contextlib
import io
from pathlib import Path
import runpy
p=Path(__file__).resolve().parent
v=runpy.run_path(str(p/'verify.py'))
line=(p/'release.log').read_text()
def verify(block,receipt=line):
    buf=io.StringIO()
    with contextlib.redirect_stdout(buf):
        name=v['identity'](receipt,'apple')
        v['replay'](block,name)
    return buf.getvalue()
raw=(p/'pairs.log').read_text().splitlines()
pilot=(p/'pilot.log').read_text().splitlines()
if verify(raw)!=(p/'summary.txt').read_text() or verify(pilot)!=(p/'pilot-summary.txt').read_text():
    raise ValueError('summary mismatch')
row=next(x for x in raw if x.startswith('PAIR,'))
def mutate(r):
    return [r if x==row else x for x in raw]
for rows,receipt in [
    ([x for x in raw if x!=row],line),
    (raw+[row],line),
    (mutate(row.replace(',false,',',true,') if ',false,' in row else row.replace(',true,',',false,')),line),
    (mutate(row.rsplit(',',1)[0]+',0'),line),
    ([x for x in raw if not x.startswith('test result:')],line),
    ([x.replace('fips202-v84a','other') for x in raw],line),
    (raw,line.replace(',512,',',511,')),
    (raw,line.replace('fips202-v84a','other')),
]:
    try:
        verify(rows,receipt)
    except ValueError:
        continue
    raise ValueError('incomplete or inconsistent record accepted')
print('Both complete runs replayed. All eight malformed records rejected.')
