mod codec_crypto;
mod connect;
mod stream;

#[cfg(test)]
mod tests;

pub use codec_crypto::{
    decode_xdrive_frame, encode_xdrive_frame, expand_xdrive_url_template,
    expand_xdrive_url_template_with_sid, open_xdrive_e2e_payload, open_xdrive_e2e_payload_ctx,
    seal_xdrive_e2e_payload, seal_xdrive_e2e_payload_ctx, sign_s3_sigv4_headers, S3SigV4SignReq,
    XdriveFrame,
};
pub use connect::{
    connect_xdrive_relay, connect_xdrive_relay_with_options, connect_xdrive_relay_with_secrets,
    probe_xdrive_relay, probe_xdrive_relay_with_secrets, XdriveRelayConnectReq,
};
pub use stream::XdriveTunnelStream;
