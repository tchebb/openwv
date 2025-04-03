use byteorder::{BE, ReadBytesExt};
use core::sync::atomic::AtomicU64;
use prost::Message;
use rsa::pkcs1::DecodeRsaPrivateKey;
use std::io::Read;
use thiserror::Error;

use crate::init_data::RequestIdFormat;
use crate::video_widevine::ClientIdentification;

pub struct WidevineDevice {
    pub private_key: rsa::PrivateKey,
    pub client_id: ClientIdentification,
    pub request_id_format: RequestIdFormat,
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum WvdError {
    #[error("bad magic")]
    BadMagic,
    #[error("unsupported wvd version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported type {0}")]
    UnsupportedType(u8),
    #[error("unexpected end of data")]
    IoError(#[from] std::io::Error),
    #[error("bad private key")]
    BadKey(#[from] rsa::pkcs1::Error),
    #[error("bad ClientIdentification serialization")]
    BadClientIdProto(#[from] prost::DecodeError),
}

pub fn parse_wvd(wvd: &mut impl Read) -> Result<WidevineDevice, WvdError> {
    let mut magic = [0u8; 3];
    wvd.read_exact(&mut magic)?;

    if magic != *b"WVD" {
        return Err(WvdError::BadMagic);
    }

    let version = wvd.read_u8()?;
    if version != 1 && version != 2 {
        return Err(WvdError::UnsupportedVersion(version));
    }

    let request_id_format = match wvd.read_u8()? {
        1 => RequestIdFormat::Chrome,
        2 => RequestIdFormat::Android(AtomicU64::new(1)),
        t => return Err(WvdError::UnsupportedType(t)),
    };

    let _security_level = wvd.read_u8()?;
    let _flags = wvd.read_u8()?;

    let private_key_len = wvd.read_u16::<BE>()?;
    let mut private_key_bytes = vec![];
    wvd.take(private_key_len.into())
        .read_to_end(&mut private_key_bytes)?;

    let client_id_len = wvd.read_u16::<BE>()?;
    let mut client_id_bytes = vec![];
    wvd.take(client_id_len.into())
        .read_to_end(&mut client_id_bytes)?;

    Ok(WidevineDevice {
        private_key: rsa::PrivateKey::from_pkcs1_der(&private_key_bytes)?,
        client_id: ClientIdentification::decode(client_id_bytes.as_slice())?,
        request_id_format,
    })
}
