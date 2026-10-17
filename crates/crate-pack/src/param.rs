//! Parameter enums for the pack reader and writer.
//!
//! # The upstream var-param idiom
//!
//! The C API expresses field id, default value and write policy as var-param structs, one per
//! function type: `PckWriteBoolParam { id, defaultWrite, defaultValue }`, `PckWriteU64Param`,
//! `PckReadU64Param { id, defaultValue }`, `PckReadBinParam { id }`, and so on. A call such as
//!
//! ```c
//! pckWriteU64P(packWrite, 7, .id = 10, .defaultWrite = true, .defaultValue = 1)
//! pckReadU64P(packRead, .id = 10, .defaultValue = 1)
//! ```
//!
//! is equivalent to
//!
//! ```
//! # use crate_pack::{PackWrite, WriteParam, PackRead, ReadParam};
//! # fn f(w: &mut PackWrite<'_>, r: &mut PackRead<'_>) {
//! w.write_u64(7, WriteParam::IdDefaultWriteDefaultValue(10, 1));
//! r.read_u64(ReadParam::IdDefaultValue(10, 1));
//! # }
//! ```
//!
//! The Rust mapping is one enum per C struct: [`WriteParam`] covers every combination of the three
//! `PckWriteXxxParam` fields, [`ReadParam`] covers `id` + `defaultValue`, and [`IdParam`] covers
//! the structs that carry only `id` (`PckReadBinParam`, `PckReadPackParam`,
//! `PckWriteArrayBeginParam`, ...). Field order in the enum variants follows the declaration
//! order of the C struct fields. The type parameter `T` is the value type of the field, so the
//! default value type is `T` for scalars and `Option<&[u8]>` for strings.
//!
//! Semantics of the C fields, reproduced exactly:
//!
//! - `id` `0` (the `Default` variants) means "use the next field id after the last one
//!   written/read", with an explicit `id` requiring the id to be greater than the last one.
//! - `defaultValue` is the value returned (read) or the value compared against (write) when the
//!   field is missing. For reads the default is `T::default()` when not specified.
//! - `defaultWrite` `false` (the default) means the field is not written when the value equals
//!   the default value; `true` forces the write. The field is counted as null either way.
//!
//! The write functions for `NULL`-able values ([`crate::PackWrite::write_bin`],
//! [`crate::PackWrite::write_pack`], [`crate::PackWrite::write_str_lst`]) carry only `id`
//! upstream and therefore take [`IdParam`] with the value expressed as `Option<_>`.

/// Field id parameter, the `id` field of the upstream var-param structs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdParam {
    /// No explicit id: use the next id after the last one written/read.
    #[default]
    Default,
    /// The explicit field id.
    Id(u32),
}

impl IdParam {
    /// The id to pass to the shared tag machinery; `0` means "not specified" like the C default.
    #[must_use]
    pub(crate) const fn id(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Id(id) => id,
        }
    }
}

/// Read parameters mirroring the `PckReadXxxParam` var-param structs (`id` + `defaultValue`).
///
/// The `Default` variant corresponds to no parameters; `T::default()` is used as the default
/// value, which matches the C default of `0`/`false`/`NULL` for every pack type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadParam<T> {
    /// No parameters: id is auto-advanced and the missing-field default is `T::default()`.
    Default,
    /// `.id = n`.
    Id(u32),
    /// `.defaultValue = value`.
    DefaultValue(T),
    /// `.id = n, .defaultValue = value`.
    IdDefaultValue(u32, T),
}

impl<T> ReadParam<T> {
    /// The id to pass to the shared tag machinery; `0` means "not specified".
    #[must_use]
    pub(crate) fn id(&self) -> u32 {
        match self {
            Self::Default | Self::DefaultValue(_) => 0,
            Self::Id(id) | Self::IdDefaultValue(id, _) => *id,
        }
    }
}

impl<T: Default + Copy> ReadParam<T> {
    /// The default value returned when the field is missing.
    #[must_use]
    pub(crate) fn default_value(&self) -> T {
        match self {
            Self::Default | Self::Id(_) => T::default(),
            Self::DefaultValue(value) | Self::IdDefaultValue(_, value) => *value,
        }
    }
}

/// Write parameters mirroring the `PckWriteXxxParam` var-param structs (`id` + `defaultWrite` +
/// `defaultValue`).
///
/// Every combination of the three C fields is a distinct variant, with field order matching the
/// C struct declaration order. `WriteParam::Default` corresponds to no parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteParam<T> {
    /// No parameters: id `0`, `defaultWrite` `false`, default value `T::default()`.
    Default,
    /// `.id = n`.
    Id(u32),
    /// `.defaultWrite = true`: write the value even when it equals the default.
    DefaultWrite,
    /// `.id = n, .defaultWrite = true`.
    IdDefaultWrite(u32),
    /// `.defaultValue = value`.
    DefaultValue(T),
    /// `.id = n, .defaultValue = value`.
    IdDefaultValue(u32, T),
    /// `.defaultWrite = true, .defaultValue = value`.
    DefaultWriteDefaultValue(T),
    /// `.id = n, .defaultWrite = true, .defaultValue = value`.
    IdDefaultWriteDefaultValue(u32, T),
}

impl<T: Default + Copy> WriteParam<T> {
    /// The id to pass to the shared tag machinery; `0` means "not specified".
    #[must_use]
    pub(crate) fn id(&self) -> u32 {
        match self {
            Self::Default
            | Self::DefaultWrite
            | Self::DefaultValue(_)
            | Self::DefaultWriteDefaultValue(_) => 0,
            Self::Id(id)
            | Self::IdDefaultWrite(id)
            | Self::IdDefaultValue(id, _)
            | Self::IdDefaultWriteDefaultValue(id, _) => *id,
        }
    }

    /// Whether the value must be written even when it equals the default (`defaultWrite`).
    #[must_use]
    pub(crate) fn default_write(&self) -> bool {
        matches!(
            self,
            Self::DefaultWrite
                | Self::IdDefaultWrite(_)
                | Self::DefaultWriteDefaultValue(_)
                | Self::IdDefaultWriteDefaultValue(_, _)
        )
    }

    /// The default value the write value is compared against.
    #[must_use]
    pub(crate) fn default_value(&self) -> T {
        match self {
            Self::Default | Self::Id(_) | Self::DefaultWrite | Self::IdDefaultWrite(_) => {
                T::default()
            }
            Self::DefaultValue(value)
            | Self::IdDefaultValue(_, value)
            | Self::DefaultWriteDefaultValue(value)
            | Self::IdDefaultWriteDefaultValue(_, value) => *value,
        }
    }
}
