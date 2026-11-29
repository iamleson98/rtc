#![no_main]

use libfuzzer_sys::fuzz_target;
use rtc_sctp::fuzzing::{packet_marshal, packet_unmarshal};

fuzz_target!(|data: &[u8]| {
    if let Ok(wire) = packet_marshal(data) {
        // What this crate wrote it must be able to read back.
        packet_unmarshal(&wire).expect("a marshalled packet unmarshals");
    }
});
