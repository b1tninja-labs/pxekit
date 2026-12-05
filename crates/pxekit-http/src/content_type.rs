//! `Content-Type` selection for boot artifacts.
//!
//! The UEFI specification's HTTP Boot chapter, as read for this crate, says nothing about
//! `Content-Type`, `Content-Length`, chunking or `Range` (see the crate README). The default is
//! therefore the one value that is always valid HTTP and carries no claim: `application/octet-stream`.
//! [`ContentTypePolicy::Uefi`] is an opt-in for firmware that is reported (unverified here) to
//! look at specific media types; do not enable it without testing the target firmware.

use httpkit::SafePath;

/// How to label files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContentTypePolicy {
    /// Everything is `application/octet-stream`.
    #[default]
    OctetStream,
    /// `.efi` is `application/efi`, `.iso` is `application/vnd.efi-iso`, `.img` is
    /// `application/vnd.efi-img`, anything else (including `.wim`) is `application/octet-stream`.
    /// UNVERIFIED against firmware or the UEFI specification.
    Uefi,
}

/// The media type to send for `path`.
#[must_use]
pub fn content_type_for(path: &SafePath, policy: ContentTypePolicy) -> &'static str {
    if policy == ContentTypePolicy::OctetStream {
        return "application/octet-stream";
    }
    let ext = path
        .file_name()
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("efi") => "application/efi",
        Some("iso") => "application/vnd.efi-iso",
        Some("img") => "application/vnd.efi-img",
        _ => "application/octet-stream",
    }
}

/// [`content_type_for`] with [`ContentTypePolicy::Uefi`], shaped for `httpkit::Config::content_types`
/// (`Config { content_types: uefi_content_type, ..Config::default() }`).
#[must_use]
pub fn uefi_content_type(path: &SafePath) -> &'static str {
    content_type_for(path, ContentTypePolicy::Uefi)
}
