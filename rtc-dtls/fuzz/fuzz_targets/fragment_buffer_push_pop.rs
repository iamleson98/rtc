#![no_main]
use libfuzzer_sys::fuzz_target;
use rtc_dtls::fuzzing::fragment_buffer_push_pop;

fuzz_target!(|data: &[u8]| {
    fragment_buffer_push_pop(data);
});
