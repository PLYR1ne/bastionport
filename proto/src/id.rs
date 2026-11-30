//! Owned identifiers. Tokens are ASCII so canonical signing bytes stay unambiguous.

use std::fmt;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdError {
    #[error("identifier is empty, too long, or contains unsupported characters")]
    Invalid,
}

fn validate_token(value: &str) -> Result<(), IdError> {
    let len = value.len();
    if (1..=64).contains(&len)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(())
    } else {
        Err(IdError::Invalid)
    }
}

macro_rules! token_id {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                validate_token(&value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }
    };
}

token_id!(OrgId);
token_id!(DeviceId);
token_id!(LeaseId);
token_id!(SessionId);
token_id!(AccountId);
token_id!(TokenId);
token_id!(RendezvousId);
