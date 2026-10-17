//! Filter framework tests.
//!
//! The parameter and result packs are a wire format: these tests decode what the group writes and
//! compare the field sequence against upstream's expectation strings from
//! `/root/pgbackrest/test/src/module/common/io/ioTest.c:429` and `:458`.
//!
//! Upstream prints, for a group of [size, double, size, buffer]:
//!
//! ```text
//! param : 1:strid:size, 3:strid:double, 4:pack:<...>, 5:strid:size, 7:strid:buffer
//! result: 1:strid:size, 2:pack:<1:u64:3>, 3:strid:double, 5:strid:size, 6:pack:<1:u64:9>, 7:strid:buffer
//! ```
//!
//! The gaps (2, 6) are the null packs of filters without parameters or results. They still consume
//! a field id, so they must be written.

use crate_io::filter::{BUFFER_FILTER_TYPE, Filter, SIZE_FILTER_TYPE};
use crate_io::filter_buffer::BufferFilter;
use crate_io::filter_group::FilterGroup;
use crate_io::filter_sink::SinkFilter;
use crate_io::filter_size::SizeFilter;
use crate_pack::{IdParam, PackRead, ReadParam};
use crate_types::Buffer;

/// Decode a pack into (strid value, pack-or-none) pairs.
fn decode_pairs(data: &[u8]) -> Vec<(u64, Option<Vec<u8>>)> {
    let mut reader = PackRead::new(data);
    let mut pairs = Vec::new();

    while reader.read_next().expect("next field") {
        let filter_type = reader.read_str_id(ReadParam::Default).expect("strid");
        let pack = reader.read_pack(IdParam::Default).expect("pack");
        pairs.push((filter_type, pack));
    }

    pairs
}

fn decode_u64(pack: &[u8]) -> u64 {
    let mut reader = PackRead::new(pack);
    assert!(reader.read_next().expect("next"));
    reader.read_u64(ReadParam::Default).expect("u64")
}

#[test]
fn size_filter_counts_bytes() {
    let mut filter = SizeFilter::new();
    filter.process_in(&Buffer::from_bytes(b"abc"));
    filter.process_in(&Buffer::from_bytes(b"defghijkl"));

    assert_eq!(filter.size(), 12);

    let result = filter.result().expect("size filter produces a result");
    assert_eq!(decode_u64(&result), 12);
    assert_eq!(filter.filter_type(), SIZE_FILTER_TYPE);
}

#[test]
fn buffer_filter_copies_and_holds_the_overflow() {
    let mut filter = BufferFilter::new();

    // A four byte output buffer cannot take ten bytes.
    let mut output = Buffer::new(4);
    filter.process_in_out(Some(&Buffer::from_bytes(b"0123456789")), &mut output);

    assert_eq!(output.bytes(), b"0123");
    assert_eq!(filter.pending_len(), 6);
    assert!(filter.input_same());

    // Draining is driven by None calls, never by replaying the input.
    let mut drain = Buffer::new(6);
    filter.process_in_out(None, &mut drain);
    assert_eq!(drain.bytes(), b"456789");
    assert_eq!(filter.pending_len(), 0);
    assert!(!filter.input_same());
}

#[test]
fn sink_filter_discards_everything() {
    let mut filter = SinkFilter::new();
    let mut output = Buffer::new(64);

    filter.process_in_out(Some(&Buffer::from_bytes(b"discard me")), &mut output);

    assert_eq!(output.used(), 0);
    assert!(filter.done());
    assert_eq!(filter.filter_type(), crate_io::filter::SINK_FILTER_TYPE);
}

#[test]
fn group_passes_input_through_an_in_filter() {
    let mut group = FilterGroup::new();
    group.add(Box::new(SizeFilter::new()));
    group.add(Box::new(BufferFilter::new()));
    group.open();

    let mut output = Buffer::new(64);
    group
        .process(Some(&Buffer::from_bytes(b"hello world")), &mut output)
        .expect("process");

    // The size filter observes but does not alter the stream.
    assert_eq!(output.bytes(), b"hello world");
    assert!(!group.input_same());

    group.close();
    assert_eq!(group.result(SIZE_FILTER_TYPE, 0).map(decode_u64), Some(11));
}

#[test]
fn group_param_all_writes_a_null_pack_for_filters_without_params() {
    let mut group = FilterGroup::new();
    group.add(Box::new(SizeFilter::new()));
    group.add(Box::new(BufferFilter::new()));

    let pack = group.param_all().expect("param pack");
    let pairs = decode_pairs(&pack);

    // Four fields: strid+null for each filter, exactly like upstream.
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0].0, SIZE_FILTER_TYPE);
    assert!(pairs[0].1.is_none(), "size filter has no params");
    assert_eq!(pairs[1].0, BUFFER_FILTER_TYPE);
    assert!(pairs[1].1.is_none(), "buffer filter has no params");
}

#[test]
fn group_result_all_includes_filters_without_results() {
    let mut group = FilterGroup::new();
    group.add(Box::new(SizeFilter::new()));
    group.add(Box::new(BufferFilter::new()));
    group.open();

    let mut output = Buffer::new(64);
    group
        .process(Some(&Buffer::from_bytes(b"abc")), &mut output)
        .expect("process");
    group.close();

    let pack = group.result_all().expect("result pack");
    let pairs = decode_pairs(&pack);

    // Upstream keeps a result slot per filter; the buffer filter's slot is a null pack.
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0].0, SIZE_FILTER_TYPE);
    assert_eq!(decode_u64(pairs[0].1.as_deref().expect("size result")), 3);
    assert_eq!(pairs[1].0, BUFFER_FILTER_TYPE);
    assert!(pairs[1].1.is_none());
}

#[test]
fn group_result_lookup_uses_the_index() {
    let mut group = FilterGroup::new();
    group.add(Box::new(SizeFilter::new()));
    group.add(Box::new(SizeFilter::new()));
    group.open();

    let mut output = Buffer::new(64);
    group
        .process(Some(&Buffer::from_bytes(b"123")), &mut output)
        .expect("first");
    let mut output2 = Buffer::new(64);
    group
        .process(Some(&Buffer::from_bytes(b"456789")), &mut output2)
        .expect("second");
    group.close();

    // Both size filters saw the same total, so distinguish them by index.
    assert_eq!(group.result(SIZE_FILTER_TYPE, 0).map(decode_u64), Some(9));
    assert_eq!(group.result(SIZE_FILTER_TYPE, 1).map(decode_u64), Some(9));
    assert!(group.result(SIZE_FILTER_TYPE, 2).is_none());
    assert!(group.result(BUFFER_FILTER_TYPE, 0).is_none());
}

#[test]
fn group_result_all_set_round_trips() {
    let mut source = FilterGroup::new();
    source.add(Box::new(SizeFilter::new()));
    source.open();
    let mut output = Buffer::new(64);
    source
        .process(Some(&Buffer::from_bytes(b"0123456789")), &mut output)
        .expect("process");
    source.close();

    let packed = source.result_all().expect("pack");

    // A closed group accepts results produced elsewhere (upstream ioFilterGroupResultAllSet).
    let mut target = FilterGroup::new();
    target.add(Box::new(SizeFilter::new()));
    target.open();
    let mut sink = Buffer::new(64);
    target
        .process(Some(&Buffer::from_bytes(b"x")), &mut sink)
        .expect("process");
    target.close();
    target.result_all_set(&packed).expect("set");

    assert_eq!(target.result(SIZE_FILTER_TYPE, 0).map(decode_u64), Some(10));
}

#[test]
fn group_insert_and_clear() {
    let mut group = FilterGroup::new();
    group.add(Box::new(SizeFilter::new()));
    group.insert(0, Box::new(BufferFilter::new()));

    assert_eq!(group.len(), 2);

    let pack = group.param_all().expect("pack");
    let pairs = decode_pairs(&pack);
    assert_eq!(pairs[0].0, BUFFER_FILTER_TYPE, "insert at index 0");
    assert_eq!(pairs[1].0, SIZE_FILTER_TYPE);

    group.clear();
    assert!(group.is_empty());
}
