//! Unit tests for the protocol parallel executor.
//!
//! These mirror the "ProtocolParallel and ProtocolParallelJob" case of the upstream
//! `test/src/module/protocol/protocolTest.c`: jobs go `pending -> done` through `process` and
//! `result`, `result` returns them in the order upstream asserts, a job error surfaces through
//! `error_set`/`result`, and `done` is true only when nothing is left in flight.
//!
//! Unlike upstream's fork-based harness, the peer is a real protocol server running on a thread
//! over a `UnixStream` pair (the round-28 local pair shape, with an explicit `ProtocolClient` so the
//! "raised from local client N" prefix is the same string upstream asserts). Each server can be
//! gated so the test can hold a response back and observe a timeout, the way the upstream
//! `HRN_FORK_PARENT_NOTIFY_PUT` calls do.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate_error::{Error, error_type, name};
use crate_format::format::{PROJECT_NAME, PROJECT_VERSION};
use crate_io::buffer_read::BufferRead;
use crate_io::buffer_write::BufferWrite;
use crate_io::read::{IoReadDriver, Read as ReadObject};
use crate_io::write::{IoWriteDriver, Write as WriteObject};
use crate_io::{Buffer, IoRead, IoWrite};
use crate_pack::{ReadParam, WriteParam};
use crate_types::string_id::{STRING_ID_SEQ_NONE, str_id_from_zn};
use crate_types::variant::{var_new_str_z, var_str};

use super::*;
use crate::client::pack_new;
use crate::helper::{
    ProtocolLocalWorker, ProtocolSocketSession, protocol_free, protocol_local_get,
    protocol_local_worker_set, protocol_server,
};
use crate::parallel_job::{protocol_parallel_job_new, protocol_parallel_job_result_set};
use crate::protocol::{PROTOCOL_SERVICE_LOCAL, ProtocolStorageType};
use crate::server::{
    ProtocolServerCommandProcessHandler, ProtocolServerHandler, ProtocolServerResult,
    protocol_server_process, protocol_server_request, protocol_server_result_data,
};

// ---------------------------------------------------------------------------
// Command names (the upstream test's c-one / c2 / c-three)
// ---------------------------------------------------------------------------

fn command(name: &[u8]) -> u64 {
    str_id_from_zn(name, name.len(), STRING_ID_SEQ_NONE)
}

fn c_one() -> u64 {
    command(b"c-one")
}

fn c2() -> u64 {
    command(b"c2")
}

fn c_three() -> u64 {
    command(b"c-three")
}

fn c_four() -> u64 {
    command(b"c-four")
}

// ---------------------------------------------------------------------------
// Test harness helpers
// ---------------------------------------------------------------------------

/// Capture the message of a panic, so an `AssertError`-style panic can be asserted on its text.
fn panic_message<F: FnOnce()>(f: F) -> String {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(hook);

    match result {
        Ok(()) => panic!("expected a panic, but the call returned normally"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|value| (*value).to_string())
            })
            .unwrap_or_default(),
    }
}

/// A gate the server handler waits on until the test releases it (`HRN_FORK_PARENT_NOTIFY_PUT`).
#[derive(Clone)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn new() -> Self {
        Self(Arc::new((Mutex::new(false), Condvar::new())))
    }

    fn wait(&self) {
        let (lock, condvar) = &*self.0;
        let mut released = lock.lock().expect("gate lock");
        while !*released {
            released = condvar.wait(released).expect("gate wait");
        }
    }

    fn release(&self) {
        let (lock, condvar) = &*self.0;
        *lock.lock().expect("gate lock") = true;
        condvar.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Client-side IO driver over a UnixStream (the round-28 pair shape)
// ---------------------------------------------------------------------------

fn io_error(error: std::io::Error, error_type: crate_error::ErrorTypeDef, message: &str) -> Error {
    Error::throw_sys(
        error_type,
        error.raw_os_error().unwrap_or(0),
        message.to_string(),
    )
}

struct StreamDriver {
    stream: UnixStream,
    eof: bool,
}

impl IoReadDriver for StreamDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self
            .stream
            .read(&mut scratch)
            .map_err(|error| io_error(error, error_type(name::FILE_READ), "read"))?;
        if read == 0 {
            self.eof = true;
        }
        let _ = buffer.append(&scratch[..read]);
        Ok(read)
    }
}

impl IoWriteDriver for StreamDriver {
    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn write(&mut self, buffer: &Buffer) -> crate_error::Result<()> {
        self.stream
            .write_all(buffer.bytes())
            .map_err(|error| io_error(error, error_type(name::FILE_WRITE), "write"))
    }
}

fn client_io(stream: UnixStream) -> (Box<dyn IoRead>, Box<dyn IoWrite>) {
    let read = ReadObject::new_open(StreamDriver {
        stream: stream.try_clone().expect("clone client stream"),
        eof: false,
    })
    .expect("open client read");
    let write =
        WriteObject::new_open(StreamDriver { stream, eof: false }).expect("open client write");

    (Box::new(read), Box::new(write))
}

fn server_io(stream: UnixStream) -> (Box<dyn IoRead + Send>, Box<dyn IoWrite + Send>) {
    let read = ReadObject::new_open(StreamDriver {
        stream: stream.try_clone().expect("clone server stream"),
        eof: false,
    })
    .expect("open server read");
    let write =
        WriteObject::new_open(StreamDriver { stream, eof: false }).expect("open server write");

    (Box::new(read), Box::new(write))
}

/// Build a client and spawn its server peer on a thread. The handlers are built **inside** the
/// thread so the (non-`Send`) handler closures never cross a thread boundary; only the `Send`
/// builder does.
fn spawn_client<F>(
    name: &str,
    build_handlers: F,
) -> (ProtocolClient, JoinHandle<crate_error::Result<()>>)
where
    F: FnOnce() -> Vec<ProtocolServerHandler> + Send + 'static,
{
    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let (client_read, client_write) = client_io(client_stream);
    let (server_read, server_write) = server_io(server_stream);

    let worker = thread::spawn(move || {
        let handlers = build_handlers();
        let mut server =
            protocol_server(None, ProtocolSocketSession::new(server_read, server_write))?;
        protocol_server_process(&mut server, None, &handlers)
    });

    let client = ProtocolClient::new(name, PROTOCOL_SERVICE_LOCAL, client_read, client_write)
        .expect("client");

    (client, worker)
}

/// A process handler that waits on `gate`, then answers with a `u32`.
fn gated_result(gate: Gate, value: u32) -> ProtocolServerCommandProcessHandler {
    Box::new(move |_param| {
        gate.wait();

        let mut result = ProtocolServerResult::new(0);
        protocol_server_result_data(&mut result).write_u32(value, WriteParam::Default)?;

        Ok(Some(result))
    })
}

/// A process handler that answers with a `u32` immediately.
fn result(value: u32) -> ProtocolServerCommandProcessHandler {
    Box::new(move |_param| {
        let mut result = ProtocolServerResult::new(0);
        protocol_server_result_data(&mut result).write_u32(value, WriteParam::Default)?;

        Ok(Some(result))
    })
}

/// A client whose read interface has no descriptor (an in-memory buffer), for the `client_add`
/// rejection case. The greeting makes `ProtocolClient::new` succeed; the buffers are leaked so the
/// borrowed drivers are `'static`, which only a test would do.
fn buffer_client(name: &str) -> ProtocolClient {
    let greeting = format!(
        "{{\"name\":\"{PROJECT_NAME}\",\"service\":\"{PROTOCOL_SERVICE_LOCAL}\",\"version\":\"{PROJECT_VERSION}\"}}\n"
    );

    let read_buffer: &'static Buffer = Box::leak(Box::new(Buffer::from_bytes(greeting.as_bytes())));
    let write_buffer: &'static mut Buffer = Box::leak(Box::new(Buffer::new(128)));

    let read = Box::new(BufferRead::new_open(read_buffer).expect("open read"));
    let write = Box::new(BufferWrite::new_open(write_buffer).expect("open write"));

    ProtocolClient::new(name, PROTOCOL_SERVICE_LOCAL, read, write).expect("client")
}

/// Job provider modeled on the upstream `TestParallelJobCallback`, including the "was a freed client
/// queried again?" counter.
struct TestJobs {
    inner: Rc<RefCell<TestJobsInner>>,
}

struct TestJobsInner {
    jobs: Vec<Option<ProtocolParallelJob>>,
    next: usize,
    done: Vec<bool>,
    reprocess: usize,
}

/// Build the shared provider state. A free function rather than a `new` associated function because
/// it returns `Rc<RefCell<..>>` for the test to inspect after the run.
fn test_jobs(jobs: Vec<ProtocolParallelJob>, client_count: usize) -> Rc<RefCell<TestJobsInner>> {
    Rc::new(RefCell::new(TestJobsInner {
        jobs: jobs.into_iter().map(Some).collect(),
        next: 0,
        done: vec![false; client_count],
        reprocess: 0,
    }))
}

impl ProtocolParallelJobProvider for TestJobs {
    fn job(&mut self, client_idx: u32) -> Option<ProtocolParallelJob> {
        let mut inner = self.inner.borrow_mut();
        let idx = client_idx as usize;

        // Get a new job if there are any left.
        if inner.next < inner.jobs.len() {
            let next = inner.next;
            let job = inner.jobs[next].take();
            inner.next += 1;
            return job;
        }

        // No jobs left. Once a client has been told this it must not be queried again.
        if inner.done[idx] {
            inner.reprocess += 1;
        }
        inner.done[idx] = true;

        None
    }
}

fn param_str(values: &[&[u8]]) -> crate_pack::PackWrite<'static> {
    let mut param = pack_new();
    for value in values {
        param
            .write_str(Some(value), WriteParam::Default)
            .expect("write param");
    }
    param
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `protocolParallelToLog` on a fresh executor matches the upstream string.
#[test]
fn parallel_to_log_pending() {
    let inner = test_jobs(Vec::new(), 0);
    let parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));

    let mut out = String::new();
    parallel.to_log(&mut out);
    assert_eq!(out, "{state: pending, clientTotal: 0, jobTotal: 0}");
}

/// A client with no read descriptor is rejected with the upstream `AssertError`.
#[test]
fn client_without_read_fd_is_rejected() {
    let client = buffer_client("test");
    assert_eq!(client.io_read_fd(), None, "buffer client has no fd");

    let inner = test_jobs(Vec::new(), 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));

    let error = parallel.client_add(&client).expect_err("no read fd");
    assert_eq!(error.name(), "assert");
    assert_eq!(error.message(), "client with read fd is required");
}

/// Adding a client after processing has started is the upstream state assert.
#[test]
fn client_add_after_start_panics() {
    let inner = test_jobs(Vec::new(), 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));
    parallel.process().expect("start processing");

    let client = buffer_client("late");
    assert_eq!(
        panic_message(|| {
            let _ = parallel.client_add(&client);
        }),
        "assertion 'state == protocolParallelJobStatePending' failed"
    );
}

/// `done`/`result` before processing is started are the upstream state asserts.
#[test]
fn done_and_result_before_start_panic() {
    let inner = test_jobs(Vec::new(), 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));

    assert_eq!(
        panic_message(|| {
            let _ = parallel.done();
        }),
        "assertion 'state != protocolParallelJobStatePending' failed"
    );
    assert_eq!(
        panic_message(|| {
            let _ = parallel.result();
        }),
        "assertion 'state == protocolParallelJobStateRunning' failed"
    );
}

/// The upstream end-to-end case: job2's result, then job3's error, then job1's result, with a
/// timeout in between while job1 is still held, and `done` only after job1 is returned.
#[test]
fn process_result_order_error_and_done() {
    let gate0 = Gate::new();
    let gate1 = Gate::new();

    let (client0, worker0) = spawn_client("local client 0", {
        let gate = gate0.clone();
        move || {
            vec![ProtocolServerHandler {
                command: c_one(),
                open: None,
                process: Some(gated_result(gate, 1)),
                process_session: None,
                close: None,
            }]
        }
    });

    let (client1, worker1) = spawn_client("local client 1", {
        let gate = gate1.clone();
        move || {
            vec![
                ProtocolServerHandler {
                    command: c2(),
                    open: None,
                    process: Some(gated_result(gate, 2)),
                    process_session: None,
                    close: None,
                },
                ProtocolServerHandler {
                    command: c_three(),
                    open: None,
                    process: Some(Box::new(|_param| {
                        Err(Error::throw(
                            error_type(name::PROTOCOL),
                            "very serious error",
                        ))
                    })),
                    process_session: None,
                    close: None,
                },
            ]
        }
    });

    let jobs = vec![
        ProtocolParallelJob::new(
            &var_new_str_z(b"job1"),
            c_one(),
            Some(param_str(&[b"param1", b"param2"])),
        ),
        ProtocolParallelJob::new(&var_new_str_z(b"job2"), c2(), Some(param_str(&[b"param1"]))),
        ProtocolParallelJob::new(
            &var_new_str_z(b"job3"),
            c_three(),
            Some(param_str(&[b"param1"])),
        ),
    ];
    let inner = test_jobs(jobs, 2);
    let mut parallel = ProtocolParallel::new(
        2000,
        Box::new(TestJobs {
            inner: Rc::clone(&inner),
        }),
    );

    // Log before any client is added.
    let mut out = String::new();
    parallel.to_log(&mut out);
    assert_eq!(out, "{state: pending, clientTotal: 0, jobTotal: 0}");

    parallel.client_add(&client0).expect("add local client 0");
    parallel.client_add(&client1).expect("add local client 1");

    // Dispatch job1 to client 0 and job2 to client 1; no results yet.
    assert_eq!(parallel.process().expect("process"), 0);
    assert!(parallel.result().is_none(), "no result yet");

    // Notify local client 1 to complete c2.
    gate1.release();
    assert_eq!(parallel.process().expect("process"), 1);

    let job2 = parallel.result().expect("job2 result");
    assert_eq!(var_str(job2.key()).log_text(), "job2");
    assert_eq!(job2.process_id(), 2);
    assert_eq!(
        job2.result()
            .expect("job2 pack")
            .read_u32(ReadParam::Default)
            .expect("read"),
        2
    );
    assert!(parallel.result().is_none(), "no more results");

    // job3 (c-three) is handed to the now-idle client 1 and the server errors immediately.
    assert_eq!(parallel.process().expect("process"), 1);

    let job3 = parallel.result().expect("job3 result");
    assert_eq!(var_str(job3.key()).log_text(), "job3");
    assert_eq!(job3.error_code(), 39);
    assert_eq!(
        job3.error_message(),
        Some("raised from local client 1: very serious error")
    );
    assert!(job3.result().is_none(), "an errored job has no result");
    assert!(parallel.result().is_none(), "no more results");

    // Nothing completed this call: client 0 is still held. The wait must return, not hang.
    let started = Instant::now();
    assert_eq!(parallel.process().expect("process"), 0);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "process must return from the wait"
    );
    assert!(parallel.result().is_none(), "no result");
    assert!(!parallel.done(), "job1 is still in flight");

    // Notify local client 0 to complete c-one.
    gate0.release();
    assert_eq!(parallel.process().expect("process"), 1);

    let job1 = parallel.result().expect("job1 result");
    assert_eq!(var_str(job1.key()).log_text(), "job1");
    assert_eq!(
        job1.result()
            .expect("job1 pack")
            .read_u32(ReadParam::Default)
            .expect("read"),
        1
    );

    assert!(parallel.done(), "everything is done");
    assert!(parallel.done(), "still done");

    // A client that was told there are no more jobs must not be queried (or freed) again.
    assert_eq!(inner.borrow().reprocess, 0);

    drop(parallel);
    drop(job1);
    drop(client0);
    drop(client1);
    worker0.join().expect("join client 0").expect("server 0");
    worker1.join().expect("join client 1").expect("server 1");
}

/// A client busy with one job is not handed a second while the first is in flight, and the wait for a
/// response that never comes returns without hanging.
#[test]
fn busy_client_is_not_given_a_second_job() {
    let gate = Gate::new();

    let (client, worker) = spawn_client("local client 0", {
        let gate = gate.clone();
        move || {
            vec![ProtocolServerHandler {
                command: c_one(),
                open: None,
                process: Some(gated_result(gate, 7)),
                process_session: None,
                close: None,
            }]
        }
    });

    let jobs = vec![
        ProtocolParallelJob::new(&var_new_str_z(b"job1"), c_one(), None),
        ProtocolParallelJob::new(&var_new_str_z(b"job2"), c_one(), None),
    ];
    let inner = test_jobs(jobs, 1);
    let mut parallel = ProtocolParallel::new(
        50,
        Box::new(TestJobs {
            inner: Rc::clone(&inner),
        }),
    );
    parallel.client_add(&client).expect("add client");

    // Dispatch job1.
    assert_eq!(parallel.process().expect("process"), 0);
    assert_eq!(inner.borrow().next, 1, "one job dispatched");

    // The client is busy: the wait times out and no second job is handed out.
    let started = Instant::now();
    assert_eq!(parallel.process().expect("process"), 0);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the wait must return"
    );
    assert_eq!(
        inner.borrow().next,
        1,
        "a client with a job in flight must not get a second job"
    );

    // Release job1; it completes and job2 is dispatched to the now-idle client.
    gate.release();
    assert_eq!(parallel.process().expect("process"), 1);
    assert_eq!(
        inner.borrow().next,
        2,
        "job2 is dispatched once the client is idle"
    );

    // job2 also completes (the gate stays released).
    assert_eq!(parallel.process().expect("process"), 1);

    let mut keys = Vec::new();
    while let Some(job) = parallel.result() {
        keys.push(var_str(job.key()).log_text());
    }
    keys.sort();
    assert_eq!(keys, vec!["job1", "job2"]);

    assert!(parallel.done(), "all jobs returned");

    drop(parallel);
    drop(client);
    worker.join().expect("join").expect("server");
}

/// A job that completes without ever being returned keeps `done` false, and `result` drains it in
/// dispatch order.
#[test]
fn result_returns_in_dispatch_order() {
    let (client, worker) = spawn_client("local client 0", || {
        vec![ProtocolServerHandler {
            command: c_one(),
            open: None,
            process: Some(result(9)),
            process_session: None,
            close: None,
        }]
    });

    let jobs = vec![
        ProtocolParallelJob::new(&var_new_str_z(b"first"), c_one(), None),
        ProtocolParallelJob::new(&var_new_str_z(b"second"), c_one(), None),
    ];
    let inner = test_jobs(jobs, 1);
    let mut parallel = ProtocolParallel::new(
        2000,
        Box::new(TestJobs {
            inner: Rc::clone(&inner),
        }),
    );
    parallel.client_add(&client).expect("add client");

    // Dispatch job1.
    assert_eq!(parallel.process().expect("process"), 0);
    // job1 completes and job2 is dispatched.
    assert_eq!(parallel.process().expect("process"), 1);
    // job2 completes; the client is freed.
    assert_eq!(parallel.process().expect("process"), 1);

    // Both jobs are done but not yet returned, so the executor is not done.
    assert!(!parallel.done(), "finished jobs are still unreturned");

    // Results come back in dispatch order, not completion order.
    let first = parallel.result().expect("first");
    assert_eq!(var_str(first.key()).log_text(), "first");
    let second = parallel.result().expect("second");
    assert_eq!(var_str(second.key()).log_text(), "second");
    assert!(parallel.result().is_none());

    assert!(parallel.done(), "all jobs returned");

    drop(parallel);
    drop(client);
    worker.join().expect("join").expect("server");
}

/// End to end over the round-28 local helper pair: the client comes from `protocolLocalGet` (the
/// cached pair with the peer end spawned on a thread) rather than a hand-built socket, so the
/// executor's `protocolHelperFree` path is exercised: when the provider runs out of jobs the client
/// is freed and the worker joined.
#[test]
fn job_over_local_helper_pair() {
    // The worker is thread-local state, so start from a clean helper.
    protocol_free();
    protocol_local_worker_set(local_worker(b"c-one", 5, Arc::new(AtomicUsize::new(0))));

    let client = protocol_local_get(ProtocolStorageType::Repo, 0, 1).expect("local get");

    let jobs = vec![ProtocolParallelJob::new(
        &var_new_str_z(b"job1"),
        c_one(),
        Some(param_str(&[b"param1"])),
    )];
    let inner = test_jobs(jobs, 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));
    parallel.client_add(&client).expect("add client");

    // Dispatch the job; the worker answers immediately.
    assert_eq!(parallel.process().expect("process"), 0);
    // Complete it and free the exhausted client through `protocolHelperFree`.
    assert_eq!(parallel.process().expect("process"), 1);

    let job = parallel.result().expect("job result");
    assert_eq!(var_str(job.key()).log_text(), "job1");
    assert_eq!(
        job.result()
            .expect("result pack")
            .read_u32(ReadParam::Default)
            .expect("read"),
        5
    );

    assert!(parallel.done(), "all jobs returned");

    drop(parallel);
    drop(client);
    protocol_free();
}

/// A worker handling a single command by writing a `u32`, counting handled requests.
fn local_worker(name: &'static [u8], value: u32, handled: Arc<AtomicUsize>) -> ProtocolLocalWorker {
    Arc::new(move |read, write| {
        let mut server = protocol_server(None, ProtocolSocketSession::new(read, write))?;

        let handled = Arc::clone(&handled);
        let handlers = vec![ProtocolServerHandler {
            command: str_id_from_zn(name, name.len(), STRING_ID_SEQ_NONE),
            open: None,
            process: Some(Box::new(move |_param| {
                handled.fetch_add(1, Ordering::SeqCst);

                let mut result = ProtocolServerResult::new(0);
                protocol_server_result_data(&mut result).write_u32(value, WriteParam::Default)?;

                Ok(Some(result))
            })),
            process_session: None,
            close: None,
        }];

        protocol_server_process(&mut server, None, &handlers)
    })
}

/// The C-shaped surface of this slice must be driven, not merely present: `parallel.h` and
/// `parallelJob.h` declare these names, and a header-shaped entry point that nothing ever calls is a
/// stub with a doc comment.
#[test]
fn free_entry_points_drive_the_executor() {
    let gate = Gate::new();

    let (client, worker) = spawn_client("local client free", {
        let gate = gate.clone();
        move || {
            vec![ProtocolServerHandler {
                command: c_one(),
                open: None,
                process: Some(gated_result(gate, 1)),
                process_session: None,
                close: None,
            }]
        }
    });

    let jobs = vec![protocol_parallel_job_new(
        &var_new_str_z(b"job-free"),
        c_one(),
        Some(param_str(&[b"free"])),
    )];
    let inner = test_jobs(jobs, 1);
    let mut parallel = protocol_parallel_new(
        2000,
        Box::new(TestJobs {
            inner: Rc::clone(&inner),
        }),
    );

    let mut log = String::new();
    protocol_parallel_to_log(&parallel, &mut log);
    assert!(
        log.contains("clientTotal: 0"),
        "log before any client: {log}"
    );

    protocol_parallel_client_add(&mut parallel, &client).expect("add local client");

    // Dispatch the job, hold the response, then let it complete.
    assert_eq!(
        protocol_parallel_process(&mut parallel).expect("process"),
        0
    );
    gate.release();
    assert_eq!(
        protocol_parallel_process(&mut parallel).expect("process"),
        1
    );

    let mut job = protocol_parallel_result(&mut parallel).expect("result");
    assert_eq!(var_str(job.key()).log_text(), "job-free");

    // `protocolParallelJobResultSet` both ways: it replaces the pack, and it clears it.
    let replacement = {
        let mut pack = pack_new();
        pack.write_u32(42, WriteParam::Default).expect("write");
        pack.write_end().expect("end");
        pack.result().to_vec()
    };
    protocol_parallel_job_result_set(&mut job, Some(replacement));
    assert_eq!(
        job.result()
            .expect("replacement pack")
            .read_u32(ReadParam::Default)
            .expect("read"),
        42
    );
    protocol_parallel_job_result_set(&mut job, None);
    assert!(job.result().is_none(), "the free setter clears the result");

    // Nothing is left in flight, so the executor reports done and the wait returns.
    let started = Instant::now();
    assert_eq!(
        protocol_parallel_process(&mut parallel).expect("process"),
        0
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "process must return from the wait"
    );
    assert!(
        protocol_parallel_done(&mut parallel),
        "nothing left in flight"
    );

    drop(job);
    drop(parallel);
    drop(client);
    worker.join().expect("join client").expect("server");
}

/// A client whose server peer reads the request and then disconnects without responding, mirroring
/// the upstream `c-four` worker (`close(HRN_FORK_CHILD_WRITE_FD())`). The executor must read the
/// result on the `POLLHUP` event and surface `FormatError "unexpected EOF"` as a job error rather
/// than hanging.
#[test]
fn disconnect_worker_surfaces_unexpected_eof() {
    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");
    let (client_read, client_write) = client_io(client_stream);
    let (server_read, server_write) = server_io(server_stream);

    // The server reads one request, then drops everything (closing the write side) without
    // responding.
    let worker = thread::spawn(move || -> crate_error::Result<()> {
        let mut server =
            protocol_server(None, ProtocolSocketSession::new(server_read, server_write))?;
        let _request = protocol_server_request(&mut server)?;
        // Drop the server: the write side closes, so the client sees EOF on its next read.
        drop(server);
        Ok(())
    });

    let client = ProtocolClient::new(
        "local client 0",
        PROTOCOL_SERVICE_LOCAL,
        client_read,
        client_write,
    )
    .expect("client");

    let jobs = vec![ProtocolParallelJob::new(
        &var_new_str_z(b"job4"),
        c_four(),
        None,
    )];
    let inner = test_jobs(jobs, 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));
    parallel.client_add(&client).expect("add client");

    // Dispatch the job; the worker disconnects without responding.
    assert_eq!(parallel.process().expect("process"), 0);

    // The disconnect must surface as a job error, not a hang. The wait has a timeout so a
    // regression fails instead of blocking the suite.
    let started = Instant::now();
    assert_eq!(parallel.process().expect("process"), 1);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the disconnect must be read, not waited out"
    );

    let job = parallel.result().expect("job4 result");
    assert_eq!(var_str(job.key()).log_text(), "job4");
    assert_eq!(job.error_code(), error_type(name::FORMAT).code);
    assert_eq!(job.error_message(), Some("unexpected EOF"));
    assert!(job.result().is_none(), "a disconnected job has no result");

    assert!(parallel.done(), "the disconnected job is done");

    drop(job);
    drop(parallel);
    drop(client);
    worker.join().expect("join worker").expect("server");
}

/// A closed read descriptor is `POLLNVAL`, which the executor must throw as the upstream
/// `AssertError "invalid read descriptor for parallel client 1"` rather than reading it.
#[test]
fn closed_descriptor_is_invalid_read_descriptor() {
    let (client_stream, server_stream) = UnixStream::pair().expect("socket pair");

    // The read side is a `UnixStream` wrapped in `ManuallyDrop` so it reads the greeting normally
    // but does not close the descriptor on drop; the test closes it explicitly, mirroring
    // upstream's `close(clientReadFd[0])`.
    let read_stream = client_stream.try_clone().expect("clone read stream");
    let read_fd = read_stream.as_raw_fd();

    let read = ReadObject::new_open(ManuallyDropStreamDriver {
        stream: std::mem::ManuallyDrop::new(read_stream),
        eof: false,
    })
    .expect("open raw read");
    let write = WriteObject::new_open(StreamDriver {
        stream: client_stream,
        eof: false,
    })
    .expect("open client write");

    let (server_read, server_write) = server_io(server_stream);
    // The server reads one request and then exits; the client's read descriptor is closed before
    // the executor polls it, so the server's response is irrelevant.
    let worker = thread::spawn(move || -> crate_error::Result<()> {
        let mut server =
            protocol_server(None, ProtocolSocketSession::new(server_read, server_write))?;
        let _request = protocol_server_request(&mut server)?;
        drop(server);
        Ok(())
    });

    let client = ProtocolClient::new(
        "local client 0",
        PROTOCOL_SERVICE_LOCAL,
        Box::new(read),
        Box::new(write),
    )
    .expect("client");

    let jobs = vec![ProtocolParallelJob::new(
        &var_new_str_z(b"job1"),
        c_one(),
        None,
    )];
    let inner = test_jobs(jobs, 1);
    let mut parallel = ProtocolParallel::new(2000, Box::new(TestJobs { inner }));
    parallel.client_add(&client).expect("add client");

    // Dispatch the job so the client is running (and its descriptor is polled).
    assert_eq!(parallel.process().expect("process"), 0);

    // Close the client's read descriptor underneath the executor.
    crate_system::os::close_fd(read_fd);

    let error = parallel
        .process()
        .expect_err("a closed descriptor must error");
    assert_eq!(error.name(), "assert");
    assert_eq!(
        error.message(),
        "invalid read descriptor for parallel client 1"
    );

    drop(parallel);
    drop(client);
    worker.join().expect("join client").expect("server");
}

/// A read driver over a `UnixStream` that does not close the descriptor on drop (the test closes it
/// explicitly), for the closed-descriptor case. It reads normally so the greeting check succeeds.
struct ManuallyDropStreamDriver {
    stream: std::mem::ManuallyDrop<UnixStream>,
    eof: bool,
}

impl IoReadDriver for ManuallyDropStreamDriver {
    fn is_blocking(&self) -> bool {
        true
    }

    fn eof(&mut self) -> bool {
        self.eof
    }

    fn fd(&self) -> Option<i32> {
        Some(self.stream.as_raw_fd())
    }

    fn read(&mut self, buffer: &mut Buffer, _block: bool) -> crate_error::Result<usize> {
        let mut scratch = vec![0u8; buffer.remains()];
        let read = self
            .stream
            .read(&mut scratch)
            .map_err(|error| io_error(error, error_type(name::FILE_READ), "read"))?;
        if read == 0 {
            self.eof = true;
        }
        let _ = buffer.append(&scratch[..read]);
        Ok(read)
    }
}

/// `ProtocolParallel::new` asserts the timeout fits an `int`, matching the upstream
/// `ASSERT(timeout <= INT_MAX)`.
#[test]
fn timeout_must_fit_an_int() {
    let inner = test_jobs(Vec::new(), 0);

    assert_eq!(
        panic_message(|| {
            let _ = ProtocolParallel::new(
                i32::MAX as u64 + 1,
                Box::new(TestJobs {
                    inner: Rc::clone(&inner),
                }),
            );
        }),
        "assertion 'timeout <= INT_MAX' failed"
    );

    // The maximum value is accepted.
    let _parallel = ProtocolParallel::new(i32::MAX as u64, Box::new(TestJobs { inner }));
}
