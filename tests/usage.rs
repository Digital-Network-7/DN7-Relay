use dn7_relay::usage::{
    Counts,
    Direction::{Download, Upload},
    Error, Ledger, Proof, Scope,
};
use uuid::Uuid;

fn ledger(bytes: u64) -> Ledger {
    Ledger::new(
        Scope {
            instance: Uuid::new_v4(),
            allocation: Uuid::new_v4(),
            period: 202612,
        },
        bytes,
    )
    .unwrap()
}
const BLOCK: usize = 16 * 1024;

#[test]
fn revocation_then_duplicate_partial_callback_charges_exactly_once() {
    let book = ledger(BLOCK as u64);
    let id = Uuid::new_v4();
    let mut task = book.open(id).unwrap();
    let mut operation = task.reserve(Upload, BLOCK, true).unwrap();
    let completion = operation.start().unwrap();
    assert_eq!(completion.id().task, id);
    assert_eq!(book.available_high_speed().unwrap(), 0);
    task.stop();
    task.stop();
    assert!(matches!(task.reserve(Upload, 1, true), Err(Error::State)));
    drop(operation);
    assert_eq!(
        book.totals().unwrap().upload,
        Counts {
            confirmed: 0,
            pending: 0,
            unknown: 16384
        }
    );
    let partial = Proof {
        confirmed: 4096,
        unknown: 2048,
    };
    assert!(completion.reconcile(partial).unwrap());
    assert!(!completion.reconcile(partial).unwrap());
    assert_eq!(book.available_high_speed().unwrap(), 10240);
    let done = Proof {
        confirmed: 4096,
        unknown: 0,
    };
    assert!(completion.reconcile(done).unwrap());
    assert!(!completion.reconcile(done).unwrap());
    let counters = book.totals().unwrap();
    assert_eq!(
        counters.upload,
        Counts {
            confirmed: 4096,
            unknown: 0,
            pending: 0
        }
    );
    assert_eq!(counters.upload, counters.high_speed);
    assert_eq!(counters.download, Counts::default());
    assert_eq!(book.available_high_speed().unwrap(), 12288);
    assert!(task.reserve(Download, 1, false).is_err());
}

#[test]
fn dropping_before_first_poll_is_free_but_started_io_freezes_capacity() {
    let book = ledger(4096);
    let mut task = book.open(Uuid::new_v4()).unwrap();
    let unused = task.reserve(Upload, 4096, true).unwrap();
    assert!(task.reserve(Download, 1, true).is_err());
    drop(unused);
    assert_eq!(book.available_high_speed().unwrap(), 4096);
    let mut write = task.reserve(Download, 1024, true).unwrap();
    let evidence = write.start().unwrap();
    assert!(matches!(write.start(), Err(Error::State)));
    assert!(matches!(
        task.reserve(Download, 1, false),
        Err(Error::State)
    ));
    drop(write);
    assert_eq!(book.available_high_speed().unwrap(), 3072);
    let mut next = task.reserve(Download, 512, false).unwrap();
    assert_ne!(next.start().unwrap().id(), evidence.id());
    next.confirm_all().unwrap();
    assert_eq!(
        book.totals().unwrap().download,
        Counts {
            confirmed: 512,
            pending: 0,
            unknown: 1024
        }
    );
    assert!(
        evidence
            .reconcile(Proof {
                confirmed: 200,
                unknown: 0
            })
            .unwrap()
    );
    assert_eq!(book.available_high_speed().unwrap(), 3896);
    assert_eq!(book.totals().unwrap().download.confirmed, 712);
}

#[test]
fn account_lease_and_period_are_pinned_and_shared_across_both_directions() {
    let a = ledger(20);
    let b = ledger(20);
    let mut one = a.open(Uuid::new_v4()).unwrap();
    let mut two = a.open(Uuid::new_v4()).unwrap();
    let mut other = b.open(Uuid::new_v4()).unwrap();
    let mut first = one.reserve(Upload, 10, true).unwrap();
    let mut second = two.reserve(Download, 10, true).unwrap();
    assert!(one.reserve(Download, 1, true).is_err());
    let a1 = first.start().unwrap().id();
    let a2 = second.start().unwrap().id();
    assert_eq!(a1.scope, a2.scope);
    assert_ne!(a1.sequence, a2.sequence);
    assert_eq!(a1.scope.period, 202612);
    let mut third = other.reserve(Download, 20, true).unwrap();
    assert_ne!(a1.scope, third.start().unwrap().id().scope);
    third.confirm_all().unwrap();
    first.confirm_all().unwrap();
    second.confirm_all().unwrap();
    assert_eq!(a.totals().unwrap().high_speed.confirmed, 20);
    assert_eq!(a.totals().unwrap().upload.confirmed, 10);
    assert_eq!(a.totals().unwrap().download.confirmed, 10);
    assert_eq!(b.totals().unwrap().download.confirmed, 20);
}

#[test]
fn duplicate_evidence_is_atomic_and_cannot_reclaim_released_bytes() {
    let book = ledger(24);
    let mut task = book.open(Uuid::new_v4()).unwrap();
    let mut write = task.reserve(Upload, 24, true).unwrap();
    let rec = write.start().unwrap();
    task.stop();
    drop(write);
    let proof = Proof {
        confirmed: 8,
        unknown: 4,
    };
    let threads = (0..16)
        .map(|_| {
            let r = rec.clone();
            std::thread::spawn(move || r.reconcile(proof).unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap() as usize)
            .sum::<usize>(),
        1
    );
    for (confirmed, unknown) in [(7, 0), (13, 0), (8, 5), (u64::MAX, 1)] {
        assert_eq!(
            rec.reconcile(Proof { confirmed, unknown }),
            Err(Error::Evidence)
        );
    }
    assert_eq!(
        book.totals().unwrap().high_speed,
        Counts {
            confirmed: 8,
            unknown: 4,
            pending: 0
        }
    );
}

#[test]
fn stopped_task_cannot_start_queued_io_or_spend_another_permit() {
    let book = ledger(256);
    let id = Uuid::new_v4();
    let mut task = book.open(id).unwrap();
    assert!(book.open(id).is_err());
    for invalid in [0, 65537, usize::MAX] {
        assert!(task.reserve(Upload, invalid, false).is_err());
    }
    let mut waiting = task.reserve(Download, 100, true).unwrap();
    task.stop();
    assert!(book.open(id).is_err());
    assert!(matches!(waiting.start(), Err(Error::State)));
    drop(waiting);
    assert_eq!(book.available_high_speed().unwrap(), 256);
    assert_eq!(book.totals().unwrap().download, Counts::default());
}

#[test]
fn exhaustive_small_write_proofs_conserve_the_original_reservation() {
    for max in 1..=16 {
        let book = ledger(max);
        let mut task = book.open(Uuid::new_v4()).unwrap();
        for confirmed in 0..=max {
            let mut write = task.reserve(Download, max as usize, false).unwrap();
            let receipt = write.start().unwrap();
            drop(write);
            let before = book.totals().unwrap().download.confirmed;
            for unknown in (0..=max - confirmed).rev() {
                let next = Proof { confirmed, unknown };
                receipt.reconcile(next).unwrap();
                let totals = book.totals().unwrap();
                assert_eq!(totals.download.confirmed, before + confirmed);
                assert_eq!(totals.download.unknown, unknown);
                assert_eq!(totals.high_speed, Counts::default());
            }
        }
    }
}
