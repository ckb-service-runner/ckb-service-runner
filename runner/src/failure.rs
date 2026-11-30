//! An error with the one thing the keeper must know about it: whether trying again can help.

use crate::node::rpc::RpcError;

/// Only a temporary failure (the node cannot be reached, a timeout, a stop from outside) is tried again.
/// A plain error text is not temporary.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub temporary: bool,
    pub text: String,
}

impl Failure {
    pub fn temporary(text: impl Into<String>) -> Failure {
        Failure {
            temporary: true,
            text: text.into(),
        }
    }

    /// A failed node request. An error object that the node answered is not temporary.
    pub fn rpc(what: &str, e: &RpcError) -> Failure {
        Failure {
            temporary: e.is_transport(),
            text: format!("{what}: {e}"),
        }
    }
}

impl From<String> for Failure {
    fn from(text: String) -> Failure {
        Failure {
            temporary: false,
            text,
        }
    }
}

impl From<&str> for Failure {
    fn from(text: &str) -> Failure {
        text.to_string().into()
    }
}

impl From<Failure> for String {
    fn from(f: Failure) -> String {
        f.text
    }
}

impl std::ops::Deref for Failure {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}
