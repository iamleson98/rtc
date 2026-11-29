#![no_main]

use libfuzzer_sys::fuzz_target;
use rtc_sctp::fuzzing::association_server_datagrams;
use std::time::Instant;

fuzz_target!(|data: &[u8]| {
    association_server_datagrams(data, Instant::now());
});
