//! A browser's offer lists only what it can send, and Chrome cannot send `flexfec-03` though it
//! receives it. Once such an offer is applied, a later offer for a new video section must still
//! list a registered FlexFEC codec, unless its payload type is already taken; an answer must
//! never add a codec the offer did not list.

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::RTCPeerConnection;
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_FLEX_FEC03, MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RTCRtpFecParameters, RtpCodecKind,
};
use std::time::Instant;

const FLEX_FEC_PT: u8 = 35;

fn codec(mime: &str, payload_type: u8, fmtp: &str) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: mime.to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: fmtp.to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type,
    }
}

fn peer(codecs: &[RTCRtpCodecParameters]) -> RTCPeerConnection {
    let mut engine = MediaEngine::default();
    for c in codecs {
        engine
            .register_codec(c.clone(), RtpCodecKind::Video)
            .expect("register codec");
    }
    RTCPeerConnectionBuilder::new()
        .with_media_engine(engine)
        .build(Instant::now())
        .expect("build peer connection")
}

fn sfu_codecs() -> [RTCRtpCodecParameters; 3] {
    [
        codec(MIME_TYPE_VP8, 96, ""),
        codec(MIME_TYPE_RTX, 97, "apt=96"),
        codec(MIME_TYPE_FLEX_FEC03, FLEX_FEC_PT, ""),
    ]
}

/// The "browser" offers one video section, the "SFU" applies it; returns the SFU and its answer.
fn negotiate(browser_codecs: &[RTCRtpCodecParameters]) -> (RTCPeerConnection, String) {
    let mut browser = peer(browser_codecs);
    let mut sfu = peer(&sfu_codecs());
    browser
        .add_transceiver_from_kind(RtpCodecKind::Video, None)
        .expect("transceiver");
    let offer = browser.create_offer(None).expect("offer");
    browser
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local");
    sfu.set_remote_description(Instant::now(), offer)
        .expect("set remote");
    let answer = sfu.create_answer(None).expect("answer");
    sfu.set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    (sfu, answer.sdp)
}

/// The SFU's offer after adding a video track with a FEC flow, as rtcd does.
fn sfu_offer_with_fec_track(sfu: &mut RTCPeerConnection) -> String {
    let track = MediaStreamTrack::new(
        "stream".to_string(),
        "video".to_string(),
        "video".to_string(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(0x1111_1111),
                fec: Some(RTCRtpFecParameters { ssrc: 0x3333_3333 }),
                ..Default::default()
            },
            codec: codec(MIME_TYPE_VP8, 96, "").rtp_codec,
            ..Default::default()
        }],
    );
    sfu.add_transceiver_from_track(track, None)
        .expect("add transceiver");
    sfu.create_offer(None).expect("offer").sdp
}

/// The `m=video` section that carries `a=ssrc` lines, i.e. the new sending one.
fn last_video_section(sdp: &str) -> &str {
    let at = sdp.rfind("m=video").expect("video section");
    &sdp[at..]
}

#[test]
fn unlisted_flexfec_is_offered_on_a_new_section() {
    let (mut sfu, _) = negotiate(&[
        codec(MIME_TYPE_VP8, 96, ""),
        codec(MIME_TYPE_RTX, 97, "apt=96"),
    ]);
    let offer = sfu_offer_with_fec_track(&mut sfu);
    let section = last_video_section(&offer);
    assert!(
        section.contains(&format!("a=rtpmap:{FLEX_FEC_PT} flexfec-03/90000")),
        "{offer}"
    );
    assert!(section.contains("a=ssrc-group:FEC-FR"), "{offer}");
}

#[test]
fn flexfec_is_not_offered_where_its_payload_type_is_taken() {
    let (mut sfu, _) = negotiate(&[codec(MIME_TYPE_VP8, FLEX_FEC_PT, "")]);
    let offer = sfu_offer_with_fec_track(&mut sfu);
    assert!(
        !last_video_section(&offer).contains("flexfec-03"),
        "{offer}"
    );
}

#[test]
fn an_answer_does_not_add_flexfec() {
    let (_, answer) = negotiate(&[
        codec(MIME_TYPE_VP8, 96, ""),
        codec(MIME_TYPE_RTX, 97, "apt=96"),
    ]);
    assert!(!answer.contains("flexfec"), "{answer}");
}
