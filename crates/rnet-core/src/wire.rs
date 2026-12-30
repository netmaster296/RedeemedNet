//! Strict, bounded, big-endian binary wire reader and writer (`SEC-CORE-04`).
//!
//! Guarantees:
//! - Network byte order (big-endian) for all integers and typed IDs.
//! - Every length check validates `len <= max_len` AND `len <= remaining` BEFORE
//!   slicing or allocating — immune to `u32::MAX`/`u64::MAX` length-prefix OOMs.
//! - Zero `.unwrap()`, zero `.expect()`, zero unchecked indexing, zero integer
//!   overflow on untrusted wire input.

use core::fmt;

use crate::types::{AsId, Epoch, InterfaceId, JurisdictionTag, LinkId, NodeId};

/// Errors produced by strict bounded wire decoding or encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before the requested number of bytes could be read.
    UnexpectedEof { needed: usize, remaining: usize },
    /// A wire length prefix exceeded the caller's hard maximum bound.
    LengthLimitExceeded { requested: usize, max: usize },
    /// `WireWriter` reached its configured hard maximum byte capacity.
    BufferOverflow { needed: usize, capacity: usize },
    /// Leading 4-byte protocol magic did not match the expected layer magic.
    InvalidMagic { expected: [u8; 4], got: [u8; 4] },
    /// Length-prefixed string was not valid UTF-8.
    InvalidUtf8,
    /// Trailing unparsed bytes remained when `finish()` was called.
    TrailingBytes(usize),
    /// A protocol field failed semantic validation.
    InvalidValue(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::UnexpectedEof { needed, remaining } => {
                write!(f, "unexpected EOF: needed {needed} bytes, {remaining} remaining")
            }
            WireError::LengthLimitExceeded { requested, max } => {
                write!(f, "length {requested} exceeds bound {max}")
            }
            WireError::BufferOverflow { needed, capacity } => {
                write!(f, "wire buffer overflow: needed {needed}, max capacity {capacity}")
            }
            WireError::InvalidMagic { expected, got } => {
                write!(f, "invalid wire magic: expected {expected:?}, got {got:?}")
            }
            WireError::InvalidUtf8 => write!(f, "invalid UTF-8 on wire"),
            WireError::TrailingBytes(n) => write!(f, "{n} unexpected trailing bytes on wire"),
            WireError::InvalidValue(msg) => write!(f, "invalid wire value: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Zero-copy, zero-panic, big-endian binary reader over an untrusted byte slice.
#[derive(Debug, Clone)]
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    /// Wrap an untrusted wire byte slice.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current read cursor offset in bytes.
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns `true` if all bytes have been consumed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Borrow all remaining unread bytes without advancing the cursor.
    #[inline]
    pub fn peek_remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Read exactly `len` bytes without allocating, using checked arithmetic.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let rem = self.remaining();
        if len > rem {
            return Err(WireError::UnexpectedEof {
                needed: len,
                remaining: rem,
            });
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(WireError::UnexpectedEof {
                needed: len,
                remaining: rem,
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(WireError::UnexpectedEof {
                needed: len,
                remaining: rem,
            })?;
        self.pos = end;
        Ok(slice)
    }

    /// Read a fixed-size `[u8; N]` array.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let s = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    /// Read and assert a 4-byte protocol magic header.
    pub fn expect_magic(&mut self, expected: [u8; 4]) -> Result<(), WireError> {
        let got = self.read_array::<4>()?;
        if got != expected {
            return Err(WireError::InvalidMagic { expected, got });
        }
        Ok(())
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    /// Read a `u8`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_len_prefixed_u8(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let len = self.read_u8()? as usize;
        if len > max_len {
            return Err(WireError::LengthLimitExceeded {
                requested: len,
                max: max_len,
            });
        }
        self.read_bytes(len)
    }

    /// Read a `u16`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_len_prefixed_u16(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let len = self.read_u16()? as usize;
        if len > max_len {
            return Err(WireError::LengthLimitExceeded {
                requested: len,
                max: max_len,
            });
        }
        self.read_bytes(len)
    }

    /// Read a `u32`-length-prefixed byte slice bounded by `max_len`.
    /// Validates `len <= max_len` AND `len <= remaining` before slicing.
    pub fn read_len_prefixed_u32(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let raw = self.read_u32()?;
        let len = usize::try_from(raw).map_err(|_| WireError::LengthLimitExceeded {
            requested: usize::MAX,
            max: max_len,
        })?;
        if len > max_len {
            return Err(WireError::LengthLimitExceeded {
                requested: len,
                max: max_len,
            });
        }
        self.read_bytes(len)
    }

    /// Read a `u16`-length-prefixed UTF-8 string bounded by `max_len`.
    pub fn read_str_u16(&mut self, max_len: usize) -> Result<&'a str, WireError> {
        let raw = self.read_len_prefixed_u16(max_len)?;
        core::str::from_utf8(raw).map_err(|_| WireError::InvalidUtf8)
    }

    pub fn read_node_id(&mut self) -> Result<NodeId, WireError> {
        Ok(NodeId(self.read_array::<32>()?))
    }

    pub fn read_as_id(&mut self) -> Result<AsId, WireError> {
        Ok(AsId(self.read_u32()?))
    }

    pub fn read_link_id(&mut self) -> Result<LinkId, WireError> {
        Ok(LinkId(self.read_u64()?))
    }

    pub fn read_interface_id(&mut self) -> Result<InterfaceId, WireError> {
        Ok(InterfaceId(self.read_u16()?))
    }

    pub fn read_epoch(&mut self) -> Result<Epoch, WireError> {
        Ok(Epoch(self.read_u64()?))
    }

    pub fn read_jurisdiction(&mut self) -> Result<JurisdictionTag, WireError> {
        Ok(JurisdictionTag(self.read_u16()?))
    }

    /// Assert that zero unparsed trailing bytes remain (prevents frame smuggling).
    pub fn finish(&self) -> Result<(), WireError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(WireError::TrailingBytes(rem));
        }
        Ok(())
    }
}

/// Strictly bounded, big-endian binary writer that never exceeds `max_len`.
#[derive(Debug, Clone)]
pub struct WireWriter {
    buf: Vec<u8>,
    max_len: usize,
}

impl WireWriter {
    /// Create a bounded wire writer capped at `max_len` bytes.
    /// Pre-allocation is capped at `4096` bytes so large max limits do not
    /// eagerly allocate unused RAM.
    pub fn with_max_len(max_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_len.min(4096)),
            max_len,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    #[inline]
    pub fn remaining_capacity(&self) -> usize {
        self.max_len.saturating_sub(self.buf.len())
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    fn ensure_space(&self, add: usize) -> Result<(), WireError> {
        let needed = self
            .buf
            .len()
            .checked_add(add)
            .ok_or(WireError::BufferOverflow {
                needed: usize::MAX,
                capacity: self.max_len,
            })?;
        if needed > self.max_len {
            return Err(WireError::BufferOverflow {
                needed,
                capacity: self.max_len,
            });
        }
        Ok(())
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), WireError> {
        self.ensure_space(data.len())?;
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn write_magic(&mut self, magic: [u8; 4]) -> Result<(), WireError> {
        self.write_bytes(&magic)
    }

    pub fn write_u8(&mut self, v: u8) -> Result<(), WireError> {
        self.ensure_space(1)?;
        self.buf.push(v);
        Ok(())
    }

    pub fn write_u16(&mut self, v: u16) -> Result<(), WireError> {
        self.write_bytes(&v.to_be_bytes())
    }

    pub fn write_u32(&mut self, v: u32) -> Result<(), WireError> {
        self.write_bytes(&v.to_be_bytes())
    }

    pub fn write_u64(&mut self, v: u64) -> Result<(), WireError> {
        self.write_bytes(&v.to_be_bytes())
    }

    pub fn write_len_prefixed_u8(&mut self, data: &[u8]) -> Result<(), WireError> {
        let len = u8::try_from(data.len()).map_err(|_| WireError::LengthLimitExceeded {
            requested: data.len(),
            max: u8::MAX as usize,
        })?;
        self.ensure_space(1 + data.len())?;
        self.buf.push(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn write_len_prefixed_u16(&mut self, data: &[u8]) -> Result<(), WireError> {
        let len = u16::try_from(data.len()).map_err(|_| WireError::LengthLimitExceeded {
            requested: data.len(),
            max: u16::MAX as usize,
        })?;
        self.ensure_space(2 + data.len())?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn write_len_prefixed_u32(&mut self, data: &[u8]) -> Result<(), WireError> {
        let len = u32::try_from(data.len()).map_err(|_| WireError::LengthLimitExceeded {
            requested: data.len(),
            max: u32::MAX as usize,
        })?;
        self.ensure_space(4 + data.len())?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn write_str_u16(&mut self, s: &str) -> Result<(), WireError> {
        self.write_len_prefixed_u16(s.as_bytes())
    }

    pub fn write_node_id(&mut self, id: &NodeId) -> Result<(), WireError> {
        self.write_bytes(id.as_bytes())
    }

    pub fn write_as_id(&mut self, id: AsId) -> Result<(), WireError> {
        self.write_u32(id.0)
    }

    pub fn write_link_id(&mut self, id: LinkId) -> Result<(), WireError> {
        self.write_u64(id.0)
    }

    pub fn write_interface_id(&mut self, id: InterfaceId) -> Result<(), WireError> {
        self.write_u16(id.0)
    }

    pub fn write_epoch(&mut self, epoch: Epoch) -> Result<(), WireError> {
        self.write_u64(epoch.0)
    }

    pub fn write_jurisdiction(&mut self, jur: JurisdictionTag) -> Result<(), WireError> {
        self.write_u16(jur.0)
    }
}
