//! The protocol parallel executor, ported from `src/protocol/parallel.c`.
//!
//! The executor owns a list of clients and a job provider. [`ProtocolParallel::process`] asks the
//! provider for a job for every idle client, sends each job asynchronously over its client, waits on
//! the clients' read descriptors with the timeout, reads the responses that are ready, and returns
//! the number of jobs completed by that call. [`ProtocolParallel::result`] hands back the next
//! finished job and [`ProtocolParallel::done`] reports when nothing is left in flight.
//!
//! ## The callback is a trait
//!
//! Upstream takes a C function pointer plus a `void *data`
//! (`ParallelJobCallback(void *data, unsigned int clientIdx)`). Rust cannot carry that pair safely,
//! so the port models it as the [`ProtocolParallelJobProvider`] trait: the caller's `void *data`
//! becomes the implementor's own state and the function pointer becomes
//! [`ProtocolParallelJobProvider::job`]. This is the one place the port deliberately does not mirror
//! C, and the mapping is the same object the C callback reaches through `callbackData`.
//!
//! ## The wait is `poll(2)`
//!
//! Like upstream, `process` builds the set of read descriptors for the clients that are running a
//! job and waits for any of them with a timeout, instead of busy-waiting or spawning a thread per
//! job. The syscall lives in `crate_system::os` (the designated `unsafe` module); this module only
//! calls its safe [`crate_system::os::poll_read`], which returns the raw `revents` so the executor
//! can read on any event (a closed connection may be `POLLHUP` without `POLLIN`) and throw on
//! `POLLNVAL`.

use std::fmt;

use crate_error::{Error, error_type, name};
use crate_system::os;

use crate::client::{ProtocolClient, ProtocolClientSession};
use crate::helper::protocol_helper_free;
use crate::parallel_job::{ProtocolParallelJob, ProtocolParallelJobState};

/// The callback that produces a job for a client (`ParallelJobCallback`).
///
/// Called whenever a client is idle. `client_idx` is the zero-based client slot, so a provider whose
/// distribution varies by client can return different jobs (or `None`) per slot. `None` means the
/// client has no more work and the executor frees it.
///
/// The upstream `void *data` is the implementor's own state; see the module docs.
pub trait ProtocolParallelJobProvider {
    /// Return the next job for `client_idx`, or `None` when there are no more jobs for it.
    fn job(&mut self, client_idx: u32) -> Option<ProtocolParallelJob>;
}

/// The job and session a client is currently running (`ProtocolParallelJobData`).
enum ClientJob {
    /// Client is idle.
    Idle,
    /// Client is running the job at this index into the executor's job list, over this session.
    Running {
        /// Index into `job_list`.
        job_idx: usize,
        /// Protocol session for the job.
        session: ProtocolClientSession,
    },
}

/// Protocol parallel executor (`ProtocolParallel`).
pub struct ProtocolParallel {
    /// Max time to wait for jobs before returning (`timeout`).
    timeout: u64,
    /// Provider that returns new jobs (`callbackFunction` + `callbackData`).
    provider: Box<dyn ProtocolParallelJobProvider>,
    /// Clients available to process jobs (`clientList`); `None` marks a freed slot.
    client_list: Vec<Option<ProtocolClient>>,
    /// Jobs dispatched and not yet returned by [`ProtocolParallel::result`] (`jobList`), in
    /// dispatch order; `None` marks a job that has been returned.
    job_list: Vec<Option<ProtocolParallelJob>>,
    /// Job running per client (`clientJobList`).
    client_job_list: Vec<ClientJob>,
    /// Overall state of job processing (`state`).
    state: ProtocolParallelJobState,
}

impl fmt::Debug for ProtocolParallel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.to_log(&mut out);
        f.write_str(&out)
    }
}

impl ProtocolParallel {
    /// New parallel executor (`protocolParallelNew`).
    ///
    /// # Panics
    /// If `timeout` does not fit an `int`, matching the upstream `ASSERT(timeout <= INT_MAX)`.
    #[must_use]
    pub fn new(timeout: u64, provider: Box<dyn ProtocolParallelJobProvider>) -> Self {
        assert!(
            timeout <= i32::MAX as u64,
            "assertion 'timeout <= INT_MAX' failed"
        );

        Self {
            timeout,
            provider,
            client_list: Vec::new(),
            job_list: Vec::new(),
            client_job_list: Vec::new(),
            state: ProtocolParallelJobState::Pending,
        }
    }

    /// Add a client (`protocolParallelClientAdd`).
    ///
    /// A read descriptor is required so the executor can `poll(2)` on it; a client whose read
    /// interface has no descriptor is rejected with the upstream `AssertError`.
    ///
    /// # Errors
    /// `AssertError` "client with read fd is required" when the client's read interface has no
    /// descriptor.
    ///
    /// # Panics
    /// If the executor has already started processing, matching the upstream
    /// `ASSERT(state == pending)`.
    pub fn client_add(&mut self, client: &ProtocolClient) -> crate_error::Result<()> {
        assert!(
            self.state == ProtocolParallelJobState::Pending,
            "assertion 'state == protocolParallelJobStatePending' failed"
        );

        if client.io_read_fd().is_none() {
            return Err(Error::throw(
                error_type(name::ASSERT),
                "client with read fd is required",
            ));
        }

        self.client_list.push(Some(client.share()));

        Ok(())
    }

    /// Process jobs (`protocolParallelProcess`).
    ///
    /// Waits up to the configured timeout for any running job to finish, records the finished jobs,
    /// then hands new jobs to every idle client. Returns the number of jobs completed by this call
    /// (the count of jobs actually read, incremented per job), exactly as upstream increments
    /// `result` per job read rather than returning `poll`'s ready-descriptor count.
    ///
    /// # Errors
    /// The `AssertError` for a failed `poll(2)` or an invalid read descriptor, or a fatal job error
    /// that a C `CATCH_ANY` would not have caught.
    ///
    /// # Panics
    /// If the executor is already done, matching the upstream `ASSERT(state != done)`.
    pub fn process(&mut self) -> crate_error::Result<u32> {
        assert!(
            self.state != ProtocolParallelJobState::Done,
            "assertion 'state != protocolParallelJobStateDone' failed"
        );

        let mut result: u32 = 0;

        // First call: size the per-client job table and move to running.
        if self.state == ProtocolParallelJobState::Pending {
            self.client_job_list = (0..self.client_list.len())
                .map(|_| ClientJob::Idle)
                .collect();
            self.state = ProtocolParallelJobState::Running;
        }

        // Descriptors of the clients that are running a job.
        let mut busy: Vec<(usize, i32)> = Vec::new();

        for (client_idx, client) in self.client_list.iter().enumerate() {
            if matches!(self.client_job_list[client_idx], ClientJob::Running { .. })
                && let Some(fd) = client.as_ref().and_then(ProtocolClient::io_read_fd)
            {
                busy.push((client_idx, fd));
            }
        }

        // Wait for one of the running jobs to finish.
        if !busy.is_empty() {
            let fds: Vec<i32> = busy.iter().map(|(_, fd)| *fd).collect();

            let events = os::poll_read(&fds, self.timeout).map_err(|error| {
                Error::throw_sys(
                    error_type(name::ASSERT),
                    error.raw_os_error().unwrap_or(0),
                    "unable to poll parallel client(s)",
                )
            })?;

            for event in &events {
                let client_idx = busy[event.index].0;

                // An invalid descriptor is not readable; upstream throws rather than reading it.
                if event.flags.contains(os::PollFlags::NVAL) {
                    return Err(Error::throw(
                        error_type(name::ASSERT),
                        format!(
                            "invalid read descriptor for parallel client {}",
                            client_idx + 1
                        ),
                    ));
                }

                // Read the result on any event: poll may report a closed connection as POLLHUP
                // without POLLIN, and the read then surfaces the EOF.
                self.complete_job(client_idx)?;
                result += 1;
            }
        }

        // Hand new jobs to idle clients; free a client once it has no more work.
        for client_idx in 0..self.client_list.len() {
            if matches!(self.client_job_list[client_idx], ClientJob::Running { .. })
                || self.client_list[client_idx].is_none()
            {
                continue;
            }

            let Some(mut job) = self.provider.job(client_idx as u32) else {
                if let Some(client) = &self.client_list[client_idx] {
                    protocol_helper_free(client);
                }
                self.client_list[client_idx] = None;
                continue;
            };

            let session = {
                let client = self.client_list[client_idx]
                    .as_ref()
                    .expect("client checked present above");
                let session = client.session_new(job.command(), true);
                session.session_request_async(job.take_param())?;
                session
            };

            job.process_id_set(client_idx as u32 + 1);
            job.state_set(ProtocolParallelJobState::Running);

            self.job_list.push(Some(job));
            let job_idx = self.job_list.len() - 1;
            self.client_job_list[client_idx] = ClientJob::Running { job_idx, session };
        }

        Ok(result)
    }

    /// Read the response for the client's running job and mark it done
    /// (`protocolParallelProcess` response block).
    fn complete_job(&mut self, client_idx: usize) -> crate_error::Result<()> {
        let ClientJob::Running { job_idx, session } =
            std::mem::replace(&mut self.client_job_list[client_idx], ClientJob::Idle)
        else {
            return Ok(());
        };

        let job = self.job_list[job_idx]
            .as_mut()
            .expect("a running job is present in the job list");

        match session.session_response() {
            Ok(result) => job.result_set(result),
            Err(error) => {
                // A C `CATCH_ANY` does not catch fatal errors, so neither does this.
                if error.fatal() {
                    return Err(error);
                }
                job.error_set(error.code(), error.message());
            }
        }

        job.state_set(ProtocolParallelJobState::Done);

        Ok(())
    }

    /// The next finished job (`protocolParallelResult`), or `None` when none is finished.
    ///
    /// The job is moved out of the executor and removed from the job list, so it is no longer in
    /// flight.
    ///
    /// # Panics
    /// If the executor has not started processing, matching the upstream
    /// `ASSERT(state == running)`.
    pub fn result(&mut self) -> Option<ProtocolParallelJob> {
        assert!(
            self.state == ProtocolParallelJobState::Running,
            "assertion 'state == protocolParallelJobStateRunning' failed"
        );

        let job_idx = self.job_list.iter().position(
            |slot| matches!(slot, Some(job) if job.state() == ProtocolParallelJobState::Done),
        )?;

        self.job_list[job_idx].take()
    }

    /// Are all jobs done? (`protocolParallelDone`).
    ///
    /// True only when no job is in flight and every finished job has been returned by
    /// [`ProtocolParallel::result`].
    ///
    /// # Panics
    /// If the executor has not started processing, matching the upstream
    /// `ASSERT(state != pending)`.
    pub fn done(&mut self) -> bool {
        assert!(
            self.state != ProtocolParallelJobState::Pending,
            "assertion 'state != protocolParallelJobStatePending' failed"
        );

        if self.state != ProtocolParallelJobState::Done && self.job_list.iter().all(Option::is_none)
        {
            self.state = ProtocolParallelJobState::Done;
        }

        self.state == ProtocolParallelJobState::Done
    }

    /// Render the executor for logging (`protocolParallelToLog`).
    pub fn to_log(&self, debug_log: &mut String) {
        use std::fmt::Write as _;

        let job_total = self.job_list.iter().filter(|slot| slot.is_some()).count();

        let _ = write!(
            debug_log,
            "{{state: {}, clientTotal: {}, jobTotal: {}}}",
            self.state.name(),
            self.client_list.len(),
            job_total
        );
    }
}

// ---------------------------------------------------------------------------
// C-named free functions
// ---------------------------------------------------------------------------
//
// The checker maps each `parallel.h` `FN_EXTERN` to its full snake_case name (the module name
// `parallel` is not a prefix of `protocolParallelNew`, so the short form does not apply). These free
// functions are the C surface; the `ProtocolParallel::*` methods are the same behaviour.

/// New parallel executor (`protocolParallelNew`). See [`ProtocolParallel::new`].
#[must_use]
pub fn protocol_parallel_new(
    timeout: u64,
    provider: Box<dyn ProtocolParallelJobProvider>,
) -> ProtocolParallel {
    ProtocolParallel::new(timeout, provider)
}

/// Add a client (`protocolParallelClientAdd`). See [`ProtocolParallel::client_add`].
///
/// # Errors
/// `AssertError` when the client's read interface has no descriptor.
///
/// # Panics
/// If the executor has already started processing.
pub fn protocol_parallel_client_add(
    this: &mut ProtocolParallel,
    client: &ProtocolClient,
) -> crate_error::Result<()> {
    this.client_add(client)
}

/// Process jobs (`protocolParallelProcess`). See [`ProtocolParallel::process`].
///
/// # Errors
/// The `AssertError` for a failed `poll(2)` or an invalid read descriptor, or a fatal job error.
///
/// # Panics
/// If the executor is already done.
pub fn protocol_parallel_process(this: &mut ProtocolParallel) -> crate_error::Result<u32> {
    this.process()
}

/// The next finished job (`protocolParallelResult`). See [`ProtocolParallel::result`].
///
/// # Panics
/// If the executor has not started processing.
pub fn protocol_parallel_result(this: &mut ProtocolParallel) -> Option<ProtocolParallelJob> {
    this.result()
}

/// Are all jobs done? (`protocolParallelDone`). See [`ProtocolParallel::done`].
///
/// # Panics
/// If the executor has not started processing.
pub fn protocol_parallel_done(this: &mut ProtocolParallel) -> bool {
    this.done()
}

/// Render the executor for logging (`protocolParallelToLog`). See [`ProtocolParallel::to_log`].
pub fn protocol_parallel_to_log(this: &ProtocolParallel, debug_log: &mut String) {
    this.to_log(debug_log);
}

#[cfg(test)]
mod tests;
