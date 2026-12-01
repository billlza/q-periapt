// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Four application callers of a single installed sender and receiver.
use super::{mpsc, thread, Duration, Instant, Result, MESSAGES};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CALLERS: usize = 4;
const TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn payload(ticket: usize) -> (Vec<u8>, Vec<u8>) {
    super::workload_bytes(ticket, 1)
}

pub(super) struct Job {
    pub ticket: usize,
    pub body: Vec<u8>,
    pub ad: Vec<u8>,
    pub offered_ns: u128,
    reply: mpsc::Sender<[u8; 32]>,
}
impl Job {
    pub fn confirm(&self, id: [u8; 32]) -> Result<()> {
        self.reply.send(id)?;
        Ok(())
    }
}

type Receipt = (usize, [u8; 32], u128);
pub(super) struct Callers {
    queue: Option<mpsc::Receiver<Job>>,
    workers: Vec<thread::JoinHandle<Result<Vec<Receipt>>>>,
}

impl Callers {
    pub fn start(start: Instant) -> Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(CALLERS);
        let (ready, waiting) = mpsc::channel();
        let mut this = Self {
            queue: Some(receiver),
            workers: Vec::new(),
        };
        for caller in 0..CALLERS {
            let (tx, ready) = (sender.clone(), ready.clone());
            this.workers
                .push(thread::spawn(move || -> Result<Vec<Receipt>> {
                    let mut receipts = Vec::new();
                    for round in 0..MESSAGES / CALLERS {
                        let ticket = round * CALLERS + caller;
                        let offered_ns = start.elapsed().as_nanos();
                        let (body, ad) = payload(ticket);
                        let (reply, result) = mpsc::channel();
                        tx.send(Job {
                            ticket,
                            body,
                            ad,
                            offered_ns,
                            reply,
                        })?;
                        if round == 0 {
                            ready.send(caller)?;
                        }
                        let id = result.recv_timeout(TIMEOUT)?;
                        receipts.push((ticket, id, start.elapsed().as_nanos()));
                    }
                    Ok(receipts)
                }));
        }
        drop(ready);
        drop(sender);
        let mut admitted = BTreeSet::new();
        for _ in 0..CALLERS {
            admitted.insert(waiting.recv_timeout(TIMEOUT)?);
        }
        if admitted.len() != CALLERS {
            return Err("missing application caller".into());
        }
        Ok(this)
    }

    pub fn next(&self) -> Result<Job> {
        Ok(self
            .queue
            .as_ref()
            .ok_or("closed admission queue")?
            .recv_timeout(TIMEOUT)?)
    }

    pub fn finish(mut self) -> Result<BTreeMap<usize, ([u8; 32], u128)>> {
        drop(self.queue.take());
        let mut result = BTreeMap::new();
        while let Some(worker) = self.workers.pop() {
            for (ticket, id, at) in worker.join().map_err(|_| "application caller panicked")?? {
                if result.insert(ticket, (id, at)).is_some() {
                    return Err("repeated caller receipt".into());
                }
            }
        }
        if result.len() != MESSAGES {
            return Err("missing caller receipt".into());
        }
        Ok(result)
    }
}
impl Drop for Callers {
    fn drop(&mut self) {
        drop(self.queue.take());
        while let Some(worker) = self.workers.pop() {
            match worker.join() {
                Ok(Ok(_)) => (),
                result => eprintln!("unfinished application caller: {result:?}"),
            }
        }
    }
}
