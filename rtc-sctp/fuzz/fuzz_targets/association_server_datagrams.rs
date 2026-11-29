#![no_main]

use libfuzzer_sys::fuzz_target;
use rtc_sctp::fuzzing::association_server_datagrams;

fuzz_target!(|data: &[u8]| {
    association_server_datagrams(data);
});
