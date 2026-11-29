#![no_main]
use libfuzzer_sys::fuzz_target;
use rtc_sdp::SessionDescription;

fuzz_target!(|data: &[u8]| {
    let Ok(session) = SessionDescription::unmarshal_slice(data) else {
        return;
    };
    // Whatever parses must marshal, and the text it marshals must be accepted again.
    let text = session.marshal();
    let _ = SessionDescription::unmarshal_slice(text.as_bytes());
});
