//! Entry points for fuzz targets over internals that the public API does not expose.

use crate::fragment_buffer::FragmentBuffer;

/// Feed a fragment buffer a sequence of handshake fragments and drain it after every push, the
/// way a connection does as records arrive.
///
/// `data` holds the fragments, each behind a one-byte length prefix (clamped to what is left).
pub fn fragment_buffer_push_pop(data: &[u8]) {
    let mut buffer = FragmentBuffer::new();
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len).min(tail.len());
        let (fragment, tail) = tail.split_at(len);
        rest = tail;
        if buffer.push(fragment).is_ok() {
            while buffer.pop().is_ok() {}
        }
    }
}
