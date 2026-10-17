//! Pack data types and the tag type map.
//!
//! [`PackType`] is the public type surface, byte-identical to the `PackType` enum in
//! `src/common/type/pack.h`. The values are precomputed StringIds (via the upstream `bldStrId()`
//! tool), copied verbatim so that a `strid` field written by PgBackRust equals the constant
//! upstream writes for the same type.
//!
//! [`TypeMap`] is the internal tag encoding (`PackTypeMap` in pack.c): the four high bits of a tag
//! byte hold a type map id, not the public `PackType` — the mapping is one-directional (map id →
//! type) and the IDs are chosen so most types fit in the tag while `Time`/`Bin`/`Pack`/`Mode`
//! (map ids 15-18) spill into an extra varint byte.

/// Pack data type, i.e. the `PackType` enum from `src/common/type/pack.h`.
///
/// The discriminant is the upstream StringId for the type name (e.g. `PackType::Time` =
/// `STRID5("time", 0x2b5340)`), which is exactly the value stored by a `strid` field, so
/// `tag()` can be passed straight to [`crate::PackWrite::write_str_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum PackType {
    /// `STRID5("array", 0x190ca410)`.
    Array = 0x190ca410,
    /// `STRID5("bin", 0x39220)`.
    Bin = 0x39220,
    /// `STRID5("bool", 0x63de20)`.
    Bool = 0x63de20,
    /// `STRID6("i32", 0x1e7c91)`.
    I32 = 0x1e7c91,
    /// `STRID6("i64", 0x208891)`.
    I64 = 0x208891,
    /// `STRID5("obj", 0x284f0)`.
    Obj = 0x284f0,
    /// `STRID5("mode", 0x291ed0)`.
    Mode = 0x291ed0,
    /// `STRID5("pack", 0x58c300)`.
    Pack = 0x58c300,
    /// `STRID5("str", 0x4a930)`.
    Str = 0x4a930,
    /// `STRID5("strid", 0x44ca930)`.
    StrId = 0x44ca930,
    /// `STRID5("time", 0x2b5340)`.
    Time = 0x2b5340,
    /// `STRID6("u32", 0x1e7d51)`.
    U32 = 0x1e7d51,
    /// `STRID6("u64", 0x208951)`.
    U64 = 0x208951,
}

impl PackType {
    /// The type tag written to the wire, i.e. the upstream StringId constant.
    #[must_use]
    pub const fn tag(self) -> u64 {
        self as u64
    }

    /// The type name as upstream `strIdToZ()` renders it, e.g. `"u64"` or `"strid"`.
    ///
    /// Used for error messages (`"field 7 is type 'u64' but expected 'u32'"`) and for the
    /// string representation of a pack.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Array => "array",
            Self::Bin => "bin",
            Self::Bool => "bool",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::Obj => "obj",
            Self::Mode => "mode",
            Self::Pack => "pack",
            Self::Str => "str",
            Self::StrId => "strid",
            Self::Time => "time",
            Self::U32 => "u32",
            Self::U64 => "u64",
        }
    }

    /// Look up a `PackType` by its wire tag (StringId) value.
    ///
    /// Mirrors the reverse direction of upstream's `strIdToZ()` for the pack type constants; used
    /// by the string representation to render a `strid` field value that happens to be a pack
    /// type (e.g. `5:strid:time`).
    #[must_use]
    pub const fn from_tag(tag: u64) -> Option<Self> {
        match tag {
            0x190ca410 => Some(Self::Array),
            0x39220 => Some(Self::Bin),
            0x63de20 => Some(Self::Bool),
            0x1e7c91 => Some(Self::I32),
            0x208891 => Some(Self::I64),
            0x284f0 => Some(Self::Obj),
            0x291ed0 => Some(Self::Mode),
            0x58c300 => Some(Self::Pack),
            0x4a930 => Some(Self::Str),
            0x44ca930 => Some(Self::StrId),
            0x2b5340 => Some(Self::Time),
            0x1e7d51 => Some(Self::U32),
            0x208951 => Some(Self::U64),
            _ => None,
        }
    }
}

/// Internal tag type map, i.e. `PackTypeMap` from pack.c.
///
/// The map id occupies the four high bits of the tag byte. Map ids 0-14 are encoded entirely in
/// the tag; map ids >= 15 set the high nibble to `0xF` and store `id - 0xF` as a varint byte
/// immediately after the tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum TypeMap {
    /// Internal sentinel: no tag has been read, or the id encodes no type.
    Unknown = 0,
    /// Maps to [`PackType::Array`].
    Array = 1,
    /// Maps to [`PackType::Bool`].
    Bool = 2,
    /// Maps to [`PackType::I32`].
    I32 = 3,
    /// Maps to [`PackType::I64`].
    I64 = 4,
    /// Maps to [`PackType::Obj`].
    Obj = 5,
    /// Maps to [`PackType::Str`].
    Str = 7,
    /// Maps to [`PackType::U32`].
    U32 = 8,
    /// Maps to [`PackType::U64`].
    U64 = 9,
    /// Maps to [`PackType::StrId`].
    StrId = 10,
    /// Maps to [`PackType::Time`]; encoded with the extended type byte.
    Time = 15,
    /// Maps to [`PackType::Bin`]; encoded with the extended type byte.
    Bin = 16,
    /// Maps to [`PackType::Pack`]; encoded with the extended type byte.
    Pack = 17,
    /// Maps to [`PackType::Mode`]; encoded with the extended type byte.
    Mode = 18,
}

impl TypeMap {
    /// Build a `TypeMap` from a decoded map id, or `None` when the id is not assigned.
    ///
    /// Map id 6 and ids 11-14 are empty in the upstream table and must error as `invalid tag
    /// type`.
    #[must_use]
    pub(crate) const fn from_id(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Unknown),
            1 => Some(Self::Array),
            2 => Some(Self::Bool),
            3 => Some(Self::I32),
            4 => Some(Self::I64),
            5 => Some(Self::Obj),
            7 => Some(Self::Str),
            8 => Some(Self::U32),
            9 => Some(Self::U64),
            10 => Some(Self::StrId),
            15 => Some(Self::Time),
            16 => Some(Self::Bin),
            17 => Some(Self::Pack),
            18 => Some(Self::Mode),
            _ => None,
        }
    }

    /// Whether the type map id needs the extended type byte (id >= 15).
    #[must_use]
    pub(crate) const fn is_extended(self) -> bool {
        self as u8 >= 0xF
    }
}

/// Static properties of a type map entry.
///
/// Mirrors `PackTypeMapData` in pack.c: `valueSingleBit` types store their value in one tag bit
/// (bool, and the size-present flag of str/bin), `valueMultiBit` types store an integer value,
/// and `size` types store a varint length when data follows.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TypeMapData {
    pack_type: Option<PackType>,
    value_single_bit: bool,
    value_multi_bit: bool,
    size: bool,
}

/// The type map data table, indexed by map id, i.e. `packTypeMapData[]` in pack.c:58-132.
///
/// The table mirrors upstream exactly, including the empty positions (6 and 11-14) which must
/// fail the `invalid tag type` check on read.
const TYPE_MAP_DATA: [TypeMapData; 19] = [
    // Unknown type map data should not be used
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    // Types that can be encoded entirely in the tag
    TypeMapData {
        pack_type: Some(PackType::Array),
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::Bool),
        value_single_bit: true,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::I32),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::I64),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::Obj),
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::Str),
        value_single_bit: true,
        value_multi_bit: false,
        size: true,
    },
    TypeMapData {
        pack_type: Some(PackType::U32),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::U64),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::StrId),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    // The empty positions before 15 can be used for new types that will be encoded entirely in the tag
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    TypeMapData {
        pack_type: None,
        value_single_bit: false,
        value_multi_bit: false,
        size: false,
    },
    // Types that require an extra byte to encode
    TypeMapData {
        pack_type: Some(PackType::Time),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
    TypeMapData {
        pack_type: Some(PackType::Bin),
        value_single_bit: true,
        value_multi_bit: false,
        size: true,
    },
    TypeMapData {
        pack_type: Some(PackType::Pack),
        value_single_bit: false,
        value_multi_bit: false,
        size: true,
    },
    TypeMapData {
        pack_type: Some(PackType::Mode),
        value_single_bit: false,
        value_multi_bit: true,
        size: false,
    },
];

impl TypeMap {
    /// Static data for this type map id, i.e. `packTypeMapData[typeMap]`.
    #[must_use]
    pub(crate) const fn data(self) -> &'static TypeMapData {
        &TYPE_MAP_DATA[self as u8 as usize]
    }

    /// The public type this map id encodes; `None` for unassigned ids.
    #[must_use]
    pub(crate) const fn pack_type(self) -> Option<PackType> {
        self.data().pack_type
    }

    /// Whether a field of this type carries a varint size.
    #[must_use]
    pub(crate) const fn has_size(self) -> bool {
        self.data().size
    }

    /// Whether the value is stored as a single tag bit.
    #[must_use]
    pub(crate) const fn value_single_bit(self) -> bool {
        self.data().value_single_bit
    }

    /// Whether the value is a multi-bit integer.
    #[must_use]
    pub(crate) const fn value_multi_bit(self) -> bool {
        self.data().value_multi_bit
    }
}
