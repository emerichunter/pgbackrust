//! Unit tests for the protocol parallel job.
//!
//! These mirror the "job state transitions" case of the upstream
//! `test/src/module/protocol/protocolTest.c` and add the error/result/log coverage the executor
//! relies on.

use crate_pack::{PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::string_id::{STRING_ID_SEQ_NONE, StringId, str_id_from_zn};
use crate_types::variant::var_new_str_z;

use super::*;

fn command(name: &[u8]) -> StringId {
    str_id_from_zn(name, name.len(), STRING_ID_SEQ_NONE)
}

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

/// The hard-coded `STRID5` state values agree with the encoder.
#[test]
fn state_ids_match_encoding() {
    assert_eq!(
        str_id_from_zn(b"pending", 7, STRING_ID_SEQ_NONE),
        ProtocolParallelJobState::Pending.str_id()
    );
    assert_eq!(
        str_id_from_zn(b"running", 7, STRING_ID_SEQ_NONE),
        ProtocolParallelJobState::Running.str_id()
    );
    assert_eq!(
        str_id_from_zn(b"done", 4, STRING_ID_SEQ_NONE),
        ProtocolParallelJobState::Done.str_id()
    );

    assert_eq!(ProtocolParallelJobState::Pending.name(), "pending");
    assert_eq!(ProtocolParallelJobState::Running.name(), "running");
    assert_eq!(ProtocolParallelJobState::Done.name(), "done");
}

/// The upstream "job state transitions" case: only `pending -> running -> done` is legal.
#[test]
fn job_state_transitions() {
    let mut job = ProtocolParallelJob::new(&var_new_str_z(b"test"), command(b"c"), None);

    assert_eq!(job.command(), command(b"c"));
    assert_eq!(job.state(), ProtocolParallelJobState::Pending);

    assert_eq!(
        panic_message(|| job.state_set(ProtocolParallelJobState::Done)),
        "invalid state transition from 'pending' to 'done'"
    );

    job.state_set(ProtocolParallelJobState::Running);
    assert_eq!(job.state(), ProtocolParallelJobState::Running);

    assert_eq!(
        panic_message(|| job.state_set(ProtocolParallelJobState::Pending)),
        "invalid state transition from 'running' to 'pending'"
    );

    job.state_set(ProtocolParallelJobState::Done);
    assert_eq!(job.state(), ProtocolParallelJobState::Done);
}

/// Process id is set once and must be positive.
#[test]
fn job_process_id() {
    let mut job = ProtocolParallelJob::new(&var_new_str_z(b"job"), command(b"c"), None);
    assert_eq!(job.process_id(), 0);

    assert_eq!(
        panic_message(|| job.process_id_set(0)),
        "assertion 'processId > 0' failed"
    );

    job.process_id_set(2);
    assert_eq!(job.process_id(), 2);
}

/// A parameter writer is moved into the job and taken out for dispatch.
#[test]
fn job_param_is_moved() {
    let mut param = PackWrite::new(0);
    param
        .write_u32(7, WriteParam::Default)
        .expect("write param");

    let mut job = ProtocolParallelJob::new(&var_new_str_z(b"job"), command(b"c"), Some(param));
    assert!(job.param().is_some(), "param present before dispatch");

    let mut taken = job.take_param().expect("take param");
    assert!(job.param().is_none(), "param taken out for dispatch");

    taken.write_end().expect("end param");
    let mut reader = PackRead::new(taken.result());
    assert_eq!(reader.read_u32(ReadParam::Default).expect("read"), 7);
}

/// The result is the response pack bytes and reads back like a `PackRead`.
#[test]
fn job_result_pack_round_trip() {
    let mut job = ProtocolParallelJob::new(&var_new_str_z(b"job"), command(b"c"), None);
    assert!(job.result().is_none(), "no result before it is set");

    let mut result = PackWrite::new(0);
    result
        .write_u32(42, WriteParam::Default)
        .expect("write result");
    result.write_end().expect("end result");

    job.result_set(Some(result.result().to_vec()));

    let mut reader = job.result().expect("result present");
    assert_eq!(reader.read_u32(ReadParam::Default).expect("read"), 42);
}

/// An error makes the job carry a code and message; a result can no longer be set.
#[test]
fn job_error() {
    let mut job = ProtocolParallelJob::new(&var_new_str_z(b"job"), command(b"c"), None);

    assert_eq!(
        panic_message(|| job.error_set(0, "boom")),
        "assertion 'code != 0' failed"
    );

    job.error_set(39, "very serious error");
    assert_eq!(job.error_code(), 39);
    assert_eq!(job.error_message(), Some("very serious error"));
    assert!(job.result().is_none());

    assert_eq!(
        panic_message(|| job.result_set(Some(vec![1]))),
        "assertion 'protocolParallelJobErrorCode(this) == 0' failed"
    );
}

/// `protocolParallelJobToLog` renders the upstream field order.
#[test]
fn job_to_log() {
    let job = ProtocolParallelJob::new(&var_new_str_z(b"test"), command(b"c"), None);
    let mut out = String::new();
    job.to_log(&mut out);

    assert_eq!(
        out,
        "{state: pending, key: {\"test\"}, command: c, result: {null}, code: 0, message: {null}}"
    );
}

/// The C-named free functions are the declared surface and behave like the methods.
#[test]
fn c_named_free_functions() {
    let mut job = protocol_parallel_job_new(&var_new_str_z(b"k"), command(b"c"), None);
    protocol_parallel_job_process_id_set(&mut job, 1);
    protocol_parallel_job_state_set(&mut job, ProtocolParallelJobState::Running);
    protocol_parallel_job_state_set(&mut job, ProtocolParallelJobState::Done);
    protocol_parallel_job_error_set(&mut job, 25, "assert boom");

    assert_eq!(job.error_code(), 25);
    assert_eq!(job.error_message(), Some("assert boom"));

    let mut out = String::new();
    protocol_parallel_job_to_log(&job, &mut out);
    assert!(out.contains("code: 25"), "rendered: {out}");
}
