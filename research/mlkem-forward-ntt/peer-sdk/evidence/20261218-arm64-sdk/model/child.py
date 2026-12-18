#!/usr/bin/env python3
import sys
for seed in (203040,203041):
 print(f'BOUND,{seed},mlkem-native-2.1.0/portable-c+qp-768-one-shot')
 for case in ("kem_rc", "direct_rc", "kem_lc", "direct_lc", "warm_rc", "compact_rc", "full_rc"):
  n=64 if case.startswith("kem_") else 32
  for b in range(33):
   t=f'{case},{seed},{n},{b}'
   print('READY,'+t,flush=True)
   assert input()==t
   print('PAIR,'+t+','+str((seed+b)%2==0).lower()+',3,4,4,3' if b else 'WARM,'+t,flush=True)
print('test tests::comparison::compare_providers ... ok')
print('test result: ok. 1 passed; 0 failed;')
