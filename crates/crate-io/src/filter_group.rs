//! Filter group — port of `src/common/io/filter/group.c`.
//!
//! The group owns an ordered chain of filters and drives them as one unit: bytes go in at the
//! front, come out at the back, and filters that only produce a result observe the stream without
//! changing it.
//!
//! ## Wire format (compatibility surface)
//!
//! `param_all()` must match `ioFilterGroupParamAll()` byte for byte, and `result_all()` must
//! match `ioFilterGroupResultAll()`. Both write, for every filter in order:
//!
//! ```text
//! strid filterType
//! pack  paramList | result      (null pack when the filter has none)
//! ```
//!
//! The null pack matters: it still consumes a field id. Upstream's expectation string from
//! `ioTest.c:429` shows the effect — `1:strid:size, 3:strid:double, 4:pack:<...>` — the size
//! filter's absent parameter list occupies field 2. Dropping the null would shift every following
//! field id and break protocol compatibility.
//!
//! ## Processing contract
//!
//! `process(Some(input), out)` passes the input through the chain once and appends what fits into
//! `out`; anything left over is held in `pending` and reported by `input_same()`. A filter that
//! signals `input_same()` is called again with `None`, meaning "continue emitting held data" —
//! the group never replays the input, so filters cannot double-count.

use crate_error::Result;
use crate_pack::{IdParam, PackRead, PackWrite, ReadParam, WriteParam};
use crate_types::Buffer;

use crate::filter::Filter;

/// One filter in the chain.
struct Stage {
    filter: Box<dyn Filter>,
}

impl std::fmt::Debug for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stage")
            .field("filter", &self.filter)
            .finish()
    }
}

/// An ordered chain of filters, mirroring `IoFilterGroup`.
#[derive(Debug, Default)]
pub struct FilterGroup {
    stages: Vec<Stage>,
    /// One entry per filter after `close()`: its type and its result pack (if any).
    results: Vec<(u64, Option<Vec<u8>>)>,
    /// Processed output that did not fit in the caller's buffer.
    pending: Vec<u8>,
    opened: bool,
    closed: bool,
    flushing: bool,
}

impl FilterGroup {
    /// Create an empty group, mirroring `ioFilterGroupNew()`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a filter, mirroring `ioFilterGroupAdd()`.
    pub fn add(&mut self, filter: Box<dyn Filter>) {
        self.stages.push(Stage { filter });
    }

    /// Insert a filter at `idx`, mirroring `ioFilterGroupInsert()`.
    ///
    /// # Panics
    /// When `idx` is past the end of the chain.
    pub fn insert(&mut self, idx: usize, filter: Box<dyn Filter>) {
        assert!(idx <= self.stages.len(), "filter index {idx} out of range");
        self.stages.insert(idx, Stage { filter });
    }

    /// Remove every filter, mirroring `ioFilterGroupClear()`.
    pub fn clear(&mut self) {
        self.stages.clear();
        self.results.clear();
    }

    /// Number of filters in the chain.
    #[must_use]
    pub fn len(&self) -> usize {
        self.stages.len()
    }

    /// Whether the chain is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }

    /// Mark the group open, mirroring `ioFilterGroupOpen()`.
    ///
    /// # Panics
    /// When the group is already open.
    pub fn open(&mut self) {
        assert!(!self.opened, "filter group already open");
        self.opened = true;
    }

    /// Whether the group is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.opened
    }

    /// Whether the group is closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Process input through the chain, appending output to `output` (upstream
    /// `ioFilterGroupProcess`).
    ///
    /// `input` is `None` once the driver is exhausted, which starts the flush.
    ///
    /// # Errors
    /// Propagates filter errors.
    ///
    /// # Panics
    /// When the group is not open, is already closed, or output has no room.
    pub fn process(&mut self, input: Option<&Buffer>, output: &mut Buffer) -> Result<()> {
        assert!(self.opened && !self.closed, "filter group must be open");
        assert!(
            input.is_none_or(|buffer| !buffer.is_empty()),
            "input must not be empty"
        );
        assert!(!output.is_full(), "output buffer must have room");

        if input.is_none() {
            self.flushing = true;
        }

        self.drain_pending(output);

        if let Some(input) = input {
            let mut data = input.bytes().to_vec();
            self.run_chain(&mut data, output)?;
        }

        if self.flushing {
            self.flush(output)?;
        }

        Ok(())
    }

    /// Append held output to `output`. Returns true when nothing is left.
    pub fn drain_pending(&mut self, output: &mut Buffer) -> bool {
        if self.pending.is_empty() {
            return true;
        }

        let take = output.remains().min(self.pending.len());
        if take > 0 {
            let _ = output.append(&self.pending[..take]);
            self.pending.drain(..take);
        }
        self.pending.is_empty()
    }

    /// Whether the caller must drain before supplying more input.
    #[must_use]
    pub fn input_same(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether every filter has flushed and no output is held back.
    #[must_use]
    pub fn done(&self) -> bool {
        self.pending.is_empty() && self.stages.iter().all(|stage| stage.filter.done())
    }

    /// Close the group and collect one result per filter, mirroring `ioFilterGroupClose()`.
    ///
    /// # Panics
    /// When the group was never opened.
    pub fn close(&mut self) {
        assert!(self.opened, "filter group must be open before close");
        assert!(!self.closed, "filter group already closed");

        self.results = self
            .stages
            .iter_mut()
            .map(|stage| (stage.filter.filter_type(), stage.filter.result()))
            .collect();

        self.closed = true;
    }

    /// Pack every filter's type and parameter list, mirroring `ioFilterGroupParamAll()`.
    ///
    /// # Errors
    /// Propagates pack write errors.
    ///
    /// # Panics
    /// When the group is open, matching upstream's assert.
    #[must_use = "the parameter pack is the wire representation"]
    pub fn param_all(&self) -> Result<Vec<u8>> {
        assert!(!self.opened, "filter group must be closed to read params");

        let mut writer = PackWrite::new(64);

        for stage in &self.stages {
            writer.write_str_id(stage.filter.filter_type(), WriteParam::Default)?;
            writer.write_pack(stage.filter.param_list(), IdParam::Default)?;
        }

        writer.write_end()?;
        Ok(writer.result().to_vec())
    }

    /// Pack every filter's type and result, mirroring `ioFilterGroupResultAll()`.
    ///
    /// # Errors
    /// Propagates pack write errors.
    ///
    /// # Panics
    /// When the group is not closed.
    #[must_use = "the result pack is the wire representation"]
    pub fn result_all(&self) -> Result<Vec<u8>> {
        assert!(self.closed, "filter group must be closed to read results");

        let mut writer = PackWrite::new(64);

        for (filter_type, result) in &self.results {
            writer.write_str_id(*filter_type, WriteParam::Default)?;
            writer.write_pack(result.as_deref(), IdParam::Default)?;
        }

        writer.write_end()?;
        Ok(writer.result().to_vec())
    }

    /// Result for `filter_type`, skipping `idx` earlier matches (upstream
    /// `ioFilterGroupResultPack`).
    #[must_use]
    pub fn result(&self, filter_type: u64, idx: usize) -> Option<&[u8]> {
        let mut found = 0usize;

        for (kind, result) in &self.results {
            if *kind == filter_type {
                if found == idx {
                    return result.as_deref();
                }

                found += 1;
            }
        }

        None
    }

    /// Replace the results from a pack produced by another process, mirroring
    /// `ioFilterGroupResultAllSet()`.
    ///
    /// # Errors
    /// FormatError when the pack is malformed.
    ///
    /// # Panics
    /// When the group is not closed.
    pub fn result_all_set(&mut self, data: &[u8]) -> Result<()> {
        assert!(self.closed, "filter group must be closed to set results");

        let mut reader = PackRead::new(data);
        let mut results = Vec::new();

        while reader.read_next()? {
            let filter_type = reader.read_str_id(ReadParam::Default)?;
            let result = reader.read_pack(IdParam::Default)?;
            results.push((filter_type, result));
        }

        self.results = results;
        Ok(())
    }

    /// Run `data` through every stage, replacing it with each filter's output.
    fn run_chain(&mut self, data: &mut Vec<u8>, output: &mut Buffer) -> Result<()> {
        for stage in &mut self.stages {
            if stage.filter.produces_output() {
                let mut stage_out = Buffer::new(data.len().saturating_mul(2).saturating_add(64));
                let input = Buffer::from_bytes(data);

                stage.filter.process_in_out(Some(&input), &mut stage_out);

                // A filter that still holds data emits it on a None call. The input is never
                // replayed, so no filter can count or emit the same bytes twice.
                while stage.filter.input_same() {
                    let mut more = Buffer::new(data.len().saturating_add(64));
                    stage.filter.process_in_out(None, &mut more);
                    let produced = more.used();
                    if produced == 0 {
                        break;
                    }
                    let _ = stage_out.append(more.bytes());
                }

                *data = stage_out.bytes().to_vec();
            } else {
                let input = Buffer::from_bytes(data);
                stage.filter.process_in(&input);
            }
        }

        // Hand the tail to the caller, keeping whatever does not fit for the next call.
        let take = output.remains().min(data.len());
        if take > 0 {
            let _ = output.append(&data[..take]);
        }
        if take < data.len() {
            self.pending.extend_from_slice(&data[take..]);
        }

        Ok(())
    }

    /// Flush every stage with `None` until all are done.
    fn flush(&mut self, output: &mut Buffer) -> Result<()> {
        for stage in &mut self.stages {
            if !stage.filter.produces_output() {
                continue;
            }

            while !stage.filter.done() {
                let mut stage_out = Buffer::new(1024);
                stage.filter.process_in_out(None, &mut stage_out);
                let produced = stage_out.used();

                if produced == 0 {
                    break;
                }

                let data = stage_out.bytes().to_vec();
                let take = output.remains().min(data.len());
                if take > 0 {
                    let _ = output.append(&data[..take]);
                }
                if take < data.len() {
                    self.pending.extend_from_slice(&data[take..]);
                }
            }
        }

        Ok(())
    }
}
