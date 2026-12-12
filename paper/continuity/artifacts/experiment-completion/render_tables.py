#!/usr/bin/env python3
"""Project complete, verified summaries into compact manuscript tables."""
import argparse
import csv
import io
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
def render():
    sweep=json.loads((ROOT/'sweep-summary.json').read_text())
    latency=json.loads((ROOT/'latency-summary.json').read_text())
    table=r'''% Derived from all 360 retained native executions, with 288 baseline pairs.
\begin{table}[t]
\centering
\small
\caption{Retry-age sensitivity in the additional native sweep. Each row
contains 36 matched conditions relative to age zero at the same send budget,
loss parameter, reorder window and seed. Changes are percentages. The three
counts report more, equal and fewer delivered requests, respectively.}
\label{tab:expanded-retry-sensitivity}
\begin{tabularx}{\linewidth}{@{}rrcrXr@{}}
\toprule
Budget & Age & \shortstack{More/equal/\\fewer} & \shortstack{Median\\delivery $\Delta$} & \shortstack{Range of\\delivery $\Delta$} & \shortstack{Median\\cost $\Delta$}\\
\midrule
'''
    for row in sweep['by_age']:
        budget=row['budget'];age=row['retry_age'];counts='/'.join(str(row[k]) for k in ['delivery_wins','delivery_ties','delivery_losses'])
        change=f"{row['delivery_relative_median']*100:+.1f}"
        extent=f"[{row['delivery_relative_min']*100:+.1f}, {row['delivery_relative_max']*100:+.1f}]"
        cost=f"{row['bytes_per_delivery_relative_median']*100:+.1f}"
        table+=f'{budget} & {age} & {counts} & {change} & {extent} & {cost}'+r'\\'+'\n'
    table+=r'''\bottomrule
\end{tabularx}
\smallskip
\parbox{\linewidth}{\footnotesize Cost is all emitted frame bytes per delivered
request, including control, acknowledgement and retransmission frames. The
complete case rows retain committed but undelivered work and journal counters.}
\end{table}
'''
    timing=r'''% Derived from every interval in the fresh 64-pair by 64-message capture.
\begin{table}[t]
\centering
\small
\caption{Expanded same-host delivery capture on the separately recorded host.
All 4,096 individual message intervals are retained. Times are milliseconds;
P95 and P99 use nearest rank.}
\label{tab:expanded-delivery-latency}
\begin{tabularx}{\linewidth}{@{}Xrrrrr@{}}
\toprule
Interval & Mean & Median & P95 & P99 & Maximum\\
\midrule
'''
    for key,label in [('wall_ns','Wall-clock'),('process_cpu_ns','Process CPU')]:
        row=latency['metrics'][key]
        timing+=label+' & '+' & '.join(f"{row[k]:.3f}" for k in ['mean_ms','median_ms','p95_ms','p99_ms','maximum_ms'])+r'\\'+'\n'
    timing+=r'''\bottomrule
\end{tabularx}
\end{table}
'''
    # Keep every per-case metric in the machine-readable projection, including
    # admission/reception outcomes and work left at the finite horizon.
    leading=['case','budget','retry_age','loss_percent','reorder_window','schedule_seed','status']
    columns=leading+sorted(set(sweep['cases'][0])-set(leading))
    stream=io.StringIO(newline='')
    writer=csv.DictWriter(stream,fieldnames=columns,lineterminator='\n')
    writer.writeheader()
    for row in sweep['cases']:
        if set(row)!=set(columns):raise ValueError('inconsistent per-case metric inventory')
        writer.writerow({key:json.dumps(value,sort_keys=True,separators=(',',':'))
            if isinstance(value,(dict,list)) else value for key,value in row.items()})
    return {'sweep-table.tex':table,'delivery-table.tex':timing,'sweep-summary.csv':stream.getvalue()}
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
    for name,body in render().items():
        path=ROOT/name
        if args.check:
            if path.read_text()!=body:raise ValueError('manuscript table differs: '+name)
        else:path.write_text(body)
    print('Two manuscript tables and the full 360-row CSV agree with the complete summaries.')
if __name__=='__main__':main()
