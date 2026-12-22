//! The protocol parallel job, ported from `src/protocol/parallelJob.c`.
//!
//! A job is the unit the parallel executor hands to a client: a unique key, a command `StringId`,
//! the command's parameter pack, and — once the client has run it — the process id that ran it,
//! the terminal state, and either a result pack or an error.
//!
//! ## State as a `StringId`
//!
//! Upstream stores the state as a `StringId` (`protocolParallelJobStatePending = STRID5("pending",
//! 0x1dc9238b00)` and friends), so the state has a wire/`to_log` name. The enum below keeps the
//! same numeric discriminants, [`ProtocolParallelJobState::str_id`] returns them, and
//! `state_ids_match_encoding` asserts each against `str_id_from_zn` so the literals cannot drift
//! from the encoder.
//!
//! ## Ownership adaptation
//!
//! The C job moves its `PackWrite` parameter and its `PackRead` result into its own memory context.
//! Rust has neither contexts nor a borrowable `PackRead`, so the job owns the parameter writer and
//! the result **bytes**; [`ProtocolParallelJob::result`] builds a [`PackRead`] over those bytes on
//! demand. The parameter writer is taken out when the job is dispatched (see `parallel.rs`), which
//! mirrors upstream passing the same writer to the session request.

use std::fmt;

use crate_pack::{PackRead, PackWrite};
use crate_types::string_id::StringId;
use crate_types::variant::{Variant, var_dup, var_to_log};

/// Job state (`ProtocolParallelJobState`).
///
/// The discriminants are the upstream `STRID5` values, not an arbitrary ord: they are what
/// `strIdToLog` and a protocol result would render, so they must stay put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ProtocolParallelJobState {
    /// Job has been created but not dispatched (`protocolParallelJobStatePending`).
    Pending = 0x1dc9238b00,
    /// Job has been handed to a client and is in flight (`protocolParallelJobStateRunning`).
    Running = 0x1dc973ab20,
    /// Job finished, successfully or with an error (`protocolParallelJobStateDone`).
    Done = 0x2b9e40,
}

impl ProtocolParallelJobState {
    /// The text name the state renders to (`zNewStrId(protocolParallelJobState)`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Done => "done",
        }
    }

    /// The `StringId` value of the state.
    #[must_use]
    pub const fn str_id(self) -> StringId {
        self as StringId
    }
}

/// A protocol parallel job (`ProtocolParallelJob`).
pub struct ProtocolParallelJob {
    /// Unique key used to identify the job (`key`).
    key: Variant,
    /// Command to be executed (`command`).
    command: StringId,
    /// Command parameters (`param`); taken by the session request when the job is dispatched.
    param: Option<PackWrite<'static>>,
    /// Process that executed this job (`processId`).
    process_id: u32,
    /// Current state of the job (`state`).
    state: ProtocolParallelJobState,
    /// Non-zero result indicates an error (`code`).
    code: i32,
    /// Message if there was an error (`message`).
    message: Option<String>,
    /// Result if the job was successful (`result`), as the response pack bytes.
    result: Option<Vec<u8>>,
}

impl fmt::Debug for ProtocolParallelJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.to_log(&mut out);
        f.write_str(&out)
    }
}

impl ProtocolParallelJob {
    /// New job (`protocolParallelJobNew`).
    ///
    /// The key is duplicated (upstream `varDup`) and the parameter writer is moved in; the state
    /// starts `pending`.
    #[must_use]
    pub fn new(key: &Variant, command: StringId, param: Option<PackWrite<'static>>) -> Self {
        Self {
            key: var_dup(key),
            command,
            param,
            process_id: 0,
            state: ProtocolParallelJobState::Pending,
            code: 0,
            message: None,
            result: None,
        }
    }

    /// Job key (`protocolParallelJobKey`).
    #[must_use]
    pub fn key(&self) -> &Variant {
        &self.key
    }

    /// Job command (`protocolParallelJobCommand`).
    #[must_use]
    pub fn command(&self) -> StringId {
        self.command
    }

    /// Job command parameters (`protocolParallelJobParam`).
    #[must_use]
    pub fn param(&self) -> Option<&PackWrite<'static>> {
        self.param.as_ref()
    }

    /// Take the parameter writer out for dispatch; the session request consumes it, exactly as
    /// upstream hands the same writer to `protocolClientSessionRequestAsync`.
    pub(crate) fn take_param(&mut self) -> Option<PackWrite<'static>> {
        self.param.take()
    }

    /// Job error code (`protocolParallelJobErrorCode`), `0` when there was no error.
    #[must_use]
    pub fn error_code(&self) -> i32 {
        self.code
    }

    /// Job error message (`protocolParallelJobErrorMessage`), or `None` when there was no error.
    #[must_use]
    pub fn error_message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Set the job error (`protocolParallelJobErrorSet`).
    ///
    /// The C asserts `code != 0` and `message != NULL`; Rust cannot carry a null message, so only
    /// the code is asserted.
    ///
    /// # Panics
    /// If `code == 0`, matching the upstream `ASSERT(code != 0)`.
    pub fn error_set(&mut self, code: i32, message: &str) {
        assert!(code != 0, "assertion 'code != 0' failed");

        self.code = code;
        self.message = Some(message.to_string());
    }

    /// Process id (`protocolParallelJobProcessId`).
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Set the process id that ran the job (`protocolParallelJobProcessIdSet`).
    ///
    /// # Panics
    /// If `process_id == 0`, matching the upstream `ASSERT(processId > 0)`.
    pub fn process_id_set(&mut self, process_id: u32) {
        assert!(process_id > 0, "assertion 'processId > 0' failed");

        self.process_id = process_id;
    }

    /// Job result pack (`protocolParallelJobResult`), or `None` if there is no result.
    #[must_use]
    pub fn result(&self) -> Option<PackRead<'_>> {
        self.result.as_deref().map(PackRead::new)
    }

    /// Set the job result (`protocolParallelJobResultSet`).
    ///
    /// # Panics
    /// If the job already carries an error, matching the upstream
    /// `ASSERT(protocolParallelJobErrorCode(this) == 0)`.
    pub fn result_set(&mut self, result: Option<Vec<u8>>) {
        assert!(
            self.code == 0,
            "assertion 'protocolParallelJobErrorCode(this) == 0' failed"
        );

        self.result = result;
    }

    /// Job state (`protocolParallelJobState`).
    #[must_use]
    pub fn state(&self) -> ProtocolParallelJobState {
        self.state
    }

    /// Transition the job state (`protocolParallelJobStateSet`).
    ///
    /// Only `pending -> running` and `running -> done` are legal; anything else is the upstream
    /// `AssertError` with the same message.
    ///
    /// # Panics
    /// On an illegal transition, matching the upstream `THROW_FMT(AssertError, ...)`.
    pub fn state_set(&mut self, state: ProtocolParallelJobState) {
        if self.state == ProtocolParallelJobState::Pending
            && state == ProtocolParallelJobState::Running
        {
            self.state = ProtocolParallelJobState::Running;
        } else if self.state == ProtocolParallelJobState::Running
            && state == ProtocolParallelJobState::Done
        {
            self.state = ProtocolParallelJobState::Done;
        } else {
            panic!(
                "invalid state transition from '{}' to '{}'",
                self.state.name(),
                state.name()
            );
        }
    }

    /// Render the job for logging (`protocolParallelJobToLog`).
    pub fn to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;

        let _ = write!(debug_log, "{{state: {}", self.state.name());

        let _ = write!(debug_log, ", key: {}", var_to_log(&self.key).log_text());

        let _ = write!(
            debug_log,
            ", command: {}",
            String::from_utf8_lossy(&crate_types::string_id::str_id_to_bytes(self.command))
        );

        let _ = write!(
            debug_log,
            ", result: {}",
            match &self.result {
                Some(bytes) => format!("{{size: {}}}", bytes.len()),
                None => "{null}".to_string(),
            }
        );

        let _ = write!(debug_log, ", code: {}, message: ", self.code);

        match &self.message {
            Some(message) => {
                let _ = write!(debug_log, "{{\"{message}\"}}");
            }
            None => debug_log.push_str("{null}"),
        }

        debug_log.push('}');
    }
}

// ---------------------------------------------------------------------------
// C-named free functions
// ---------------------------------------------------------------------------
//
// `parallelJob.h` declares `protocolParallelJob*` functions in a file whose module name is
// `parallelJob`, which is not a prefix of the function names, so the parity checker maps each to its
// full snake_case name (`protocolParallelJobNew` -> `protocol_parallel_job_new`). These free
// functions are the C surface; the `ProtocolParallelJob::*` methods are the same behaviour.

/// New job (`protocolParallelJobNew`). See [`ProtocolParallelJob::new`].
#[must_use]
pub fn protocol_parallel_job_new(
    key: &Variant,
    command: StringId,
    param: Option<PackWrite<'static>>,
) -> ProtocolParallelJob {
    ProtocolParallelJob::new(key, command, param)
}

/// Set the job error (`protocolParallelJobErrorSet`). See [`ProtocolParallelJob::error_set`].
///
/// # Panics
/// If `code == 0`, matching the upstream `ASSERT`.
pub fn protocol_parallel_job_error_set(this: &mut ProtocolParallelJob, code: i32, message: &str) {
    this.error_set(code, message);
}

/// Set the process id (`protocolParallelJobProcessIdSet`). See
/// [`ProtocolParallelJob::process_id_set`].
///
/// # Panics
/// If `process_id == 0`, matching the upstream `ASSERT`.
pub fn protocol_parallel_job_process_id_set(this: &mut ProtocolParallelJob, process_id: u32) {
    this.process_id_set(process_id);
}

/// Set the job result (`protocolParallelJobResultSet`). See [`ProtocolParallelJob::result_set`].
///
/// # Panics
/// If the job already carries an error, matching the upstream `ASSERT`.
pub fn protocol_parallel_job_result_set(this: &mut ProtocolParallelJob, result: Option<Vec<u8>>) {
    this.result_set(result);
}

/// Transition the job state (`protocolParallelJobStateSet`). See
/// [`ProtocolParallelJob::state_set`].
///
/// # Panics
/// On an illegal transition, matching the upstream `AssertError`.
pub fn protocol_parallel_job_state_set(
    this: &mut ProtocolParallelJob,
    state: ProtocolParallelJobState,
) {
    this.state_set(state);
}

/// Render the job for logging (`protocolParallelJobToLog`). See [`ProtocolParallelJob::to_log`].
pub fn protocol_parallel_job_to_log(this: &ProtocolParallelJob, debug_log: &mut String) {
    this.to_log(debug_log);
}

#[cfg(test)]
mod tests;
