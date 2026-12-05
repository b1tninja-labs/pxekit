//! Typed accessors for the architecture option, over `dhcpkit`'s raw `u16` ones.

use dhcpkit::error::DecodeError;
use dhcpkit::v6::Message;

use crate::pxe::Arch;

/// [`Arch`]-typed access to `OPTION_CLIENT_ARCH_TYPE` (RFC 5970 section 3.3).
pub trait MessageArchExt {
    /// The client architecture types.
    ///
    /// # Errors
    /// A [`DecodeError`] if the option is present but malformed.
    fn client_arch(&self) -> Result<Option<Vec<Arch>>, DecodeError>;

    /// Set the architecture option.
    fn set_client_arch(&mut self, archs: &[Arch]);
}

impl MessageArchExt for Message {
    fn client_arch(&self) -> Result<Option<Vec<Arch>>, DecodeError> {
        Ok(self
            .client_arch_types()?
            .map(|v| v.into_iter().map(Arch).collect()))
    }

    fn set_client_arch(&mut self, archs: &[Arch]) {
        let raw: Vec<u16> = archs.iter().map(|a| a.0).collect();
        self.set_client_arch_types(&raw);
    }
}
