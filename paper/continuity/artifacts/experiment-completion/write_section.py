#!/usr/bin/env python3
"""Write the supplementary evaluation subsection from completed measurements."""
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
def number(value):return f'{value:.3f}'
def signed(value):return f'{100*value:+.2f}'
def main():
    sweep=json.loads((ROOT/'sweep-summary.json').read_text());latency=json.loads((ROOT/'latency-summary.json').read_text())
    env=json.loads((ROOT/'latency/environment.json').read_text())
    if len(sweep['cases'])!=360 or latency['samples']!=4096:raise ValueError('incomplete measurement inventory')
    groups={(r['budget'],r['retry_age']):r for r in sweep['by_age']}
    wall=latency['metrics']['wall_ns'];cluster=latency['pair_cluster_resampling']['p99_percentile_95_interval_ms']
    block=latency['four_consecutive_pair_block_resampling']['p99_percentile_95_interval_ms']
    section_p99=[r['p99_ms'] for r in latency['chronological_sections']]
    if env['lscpu']['exit_code']==0:
        machines=json.loads(env['lscpu']['stdout'])['lscpu']
        cpu=next((r['data'] for r in machines if r['field']=='Model name:'),'recorded virtualized')
    else:
        cpu=next((line.split(':',1)[1].strip() for line in env['cpuinfo'].splitlines()
                  if line.split(':',1)[0].strip()=='model name'),'recorded virtualized')
    body=r'''\subsection{Additional native sensitivity measurements}
\label{subsec:experiment-completion}

\paragraph{Retry age and transport.}
We extended the native experiment to 360 executions by crossing two send
budgets (32 and 64), five minimum retry ages (0, 2, 4, 8 and 16 sender turns),
three loss parameters (0, 10 and 20 percent), three reverse-flush windows
(1, 4 and 7 directed opportunities), and four public schedule seeds.
Each execution offers one 32-byte request at each of 1,024 directed
opportunities, with alternating senders and the same 8,192-byte frame cap.
The opportunity horizon is recorded separately from the earlier
2,048-opportunity studies.

A potential loss is indexed by the public seed and opportunity, including
idle opportunities. Consequently, a change in retry policy leaves the
potential loss sequence unchanged. Surviving emissions are delivered in
reverse order at each flush boundary; the final partial queue is drained in
FIFO order without adding transmission opportunities. An age is compared with age zero
at the same budget, loss parameter, window and seed. With zero loss, the
four seeds repeat the same transport schedule with independently provisioned
sessions. They are not four different network draws.

All 360 executions completed their native plaintext, message-identity,
captured-record prediction and altered-seed rejection checks. Independent
trace recounting verified the opportunity inventory, exact transport order,
retry age relative to the latest emission, committed and delivered requests,
and journal counters. Table~\ref{tab:expanded-retry-sensitivity} reports all
288 age-zero comparisons. Its cost denominator counts delivered requests.
'''
    pending=[row['committed_not_delivered'] for row in sweep['cases']]
    body+=f"After the final queue drain, {sum(value>0 for value in pending)} of the 360 executions retain a total of {sum(pending)} committed but undelivered requests, with at most {max(pending)} in an execution. "
    body+=r'''The complete case rows also expose offered but uncommitted requests.

\input{artifacts/experiment-completion/sweep-table}

'''
    for budget in [32,64]:
        two=groups[budget,2];four=groups[budget,4];eight=groups[budget,8];sixteen=groups[budget,16]
        body+=f"At budget {budget}, age two delivers more, equal and fewer requests in {two['delivery_wins']}, {two['delivery_ties']} and {two['delivery_losses']} of the 36 matched conditions. "
        body+=f"The median delivery changes at ages four, eight and sixteen are {signed(four['delivery_relative_median'])}\\%, {signed(eight['delivery_relative_median'])}\\% and {signed(sixteen['delivery_relative_median'])}\\%, respectively.\n\n"
    body+=r'''The retry intervention leaves the protocol and persistence code unchanged.
It changes which retained application ciphertext becomes eligible for the
next transmission opportunity. The observed service and byte costs therefore
measure how that eligibility rule interacts with acknowledgement progress,
loss and reordering within the stated workload.

\paragraph{Expanded individual-delivery tails.}
We collected a separate 4,096-message capture from 64 independently
provisioned session pairs, with 64 measured messages and two warm-up
deliveries per pair. Directions alternate, giving 2,048 intervals per
direction. The payload, associated data and timing boundary match the
earlier delivery harness: each 1,024-byte payload with 32 associated-data
bytes is measured from \texttt{next\_message\_id} entry through authenticated
committed-plaintext return between two distinct native file journals.
Both sides' persistence lies within the interval; setup, initial handshake,
application consumption and acknowledgement lie outside it.

'''
    body+=f"The production-source commit and locked build remain the same, while this capture uses a separately recorded {cpu} host. "
    body+=r'''We keep these samples separate from the earlier host's 256-message
capture. The process was pinned to one admitted logical CPU after the sweep
and other substantial local tasks had stopped. The host record documents
the filesystem and observed load; it does not assume exclusive hardware
or frequency control. Every interval, including the longest observations,
enters Table~\ref{tab:expanded-delivery-latency}.

\input{artifacts/experiment-completion/delivery-table}

'''
    body+=f"The wall-clock median is {number(wall['median_ms'])}\\,ms and P99 is {number(wall['p99_ms'])}\\,ms. "
    body+=f"Resampling whole session pairs gives a 95\\% bootstrap percentile interval of [{number(cluster[0])}, {number(cluster[1])}]\\,ms for P99. "
    body+=f"Resampling the 16 consecutive four-pair blocks gives [{number(block[0])}, {number(block[1])}]\\,ms. "
    body+=f"Both use 4,000 resamples; the four chronological 16-pair sections have P99 values ranging from {number(min(section_p99))} to {number(max(section_p99))}\\,ms. "
    body+=r'''These calculations expose the sensitivity of the tail estimate to
session grouping and collection order. Resampling uses complete pairs or
blocks and preserves the message dependence within each selected unit.

The supporting packet binds the source closure, exact harness additions,
locked builds and executable hashes to every execution receipt. Its
deterministic archive volumes preserve every public trace, per-case recount
and execution log. The complete 360-row projection, all 4,096 integer timing
rows, session-level summaries and resampling procedure can be recomputed
offline without rebuilding Rust.
'''
    (ROOT.parent.parent/'experiment-completion.tex').write_text(body)
    print('Wrote experiment-completion.tex from complete summaries.')
if __name__=='__main__':main()
