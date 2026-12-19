//! UniFFI conversion for secret byte strings (`Zeroizing<Vec<u8>>`).
//!
//! UniFFI's own `Vec<u8>` conversion copies arguments out of the incoming
//! `RustBuffer` and frees it without wiping, and builds return buffers by
//! growing a `Vec`, which leaves unwiped copies behind on every
//! reallocation (security review of PR 8, M3 and L2). This converter is the
//! same on the wire (foreign code still sees `Data` / `ByteArray`), but
//! wipes the incoming buffer after reading it and writes return values
//! into a buffer allocated at its final size.
//!
//! What it cannot do: wipe the buffer returned to Swift or Kotlin, which
//! the foreign side frees (`rustbuffer_free`) after copying the bytes into
//! its own heap. UniFFI frees every buffer with the same function, so no
//! converter sees that free; `cryptarch-uniffi`'s `wipe-on-free` allocator
//! (on by default) wipes it instead (issue #33).

// UniFFI's converter traits are `unsafe` to implement: the implementation
// must agree with the foreign side's reading of the buffer, which it does
// by using exactly the `Vec<u8>` layout (i32 length, then the bytes).
#![allow(unsafe_code)]

use uniffi::deps::anyhow::{Result, bail};
use uniffi::deps::bytes::{Buf, BufMut};
use uniffi::{MetadataBuffer, RustBuffer, TypeId};
use zeroize::Zeroizing;

use crate::UniFfiTag;

unsafe impl uniffi::FfiConverter<UniFfiTag> for Zeroizing<Vec<u8>> {
    type FfiType = RustBuffer;

    fn lower(obj: Self) -> RustBuffer {
        let mut buf = Vec::with_capacity(4 + obj.len());
        <Self as uniffi::FfiConverter<UniFfiTag>>::write(obj, &mut buf);
        RustBuffer::from_vec(buf)
    }

    fn try_lift(v: RustBuffer) -> Result<Self> {
        let incoming = Zeroizing::new(v.destroy_into_vec());
        let mut slice = incoming.as_slice();
        let value = <Self as uniffi::FfiConverter<UniFfiTag>>::try_read(&mut slice)?;
        if slice.has_remaining() {
            bail!("junk data left in buffer after lifting");
        }
        Ok(value)
    }

    fn write(obj: Self, buf: &mut Vec<u8>) {
        // Grow `buf` once, before any secret byte is in it, so no copy of
        // the secret is left behind by a reallocation. (Inside a record the
        // earlier fields may move; secrets are the last field of every
        // record for that reason.)
        buf.reserve(4 + obj.len());
        // UniFFI limits sequences to i32::MAX items; core messages are far smaller.
        let len = i32::try_from(obj.len()).unwrap_or(i32::MAX);
        buf.put_i32(len);
        buf.extend_from_slice(&obj);
    }

    fn try_read(buf: &mut &[u8]) -> Result<Self> {
        if buf.remaining() < 4 {
            bail!("not enough bytes for a length");
        }
        let len = usize::try_from(buf.get_i32())?;
        if buf.remaining() < len {
            bail!("not enough bytes for the data");
        }
        let value = Zeroizing::new(buf[..len].to_vec());
        buf.advance(len);
        Ok(value)
    }

    const TYPE_ID_META: MetadataBuffer = <Vec<u8> as TypeId<UniFfiTag>>::TYPE_ID_META;
}

uniffi::derive_ffi_traits!(impl Lower<UniFfiTag> for Zeroizing<Vec<u8>>);
uniffi::derive_ffi_traits!(impl Lift<UniFfiTag> for Zeroizing<Vec<u8>>);
uniffi::derive_ffi_traits!(impl LowerReturn<UniFfiTag> for Zeroizing<Vec<u8>>);
uniffi::derive_ffi_traits!(impl LiftReturn<UniFfiTag> for Zeroizing<Vec<u8>>);
uniffi::derive_ffi_traits!(impl LiftRef<UniFfiTag> for Zeroizing<Vec<u8>>);
uniffi::derive_ffi_traits!(impl TypeId<UniFfiTag> for Zeroizing<Vec<u8>>);
