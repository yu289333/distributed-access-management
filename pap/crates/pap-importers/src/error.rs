//! Shared importer error type.

/// Errors raised while importing a provider policy document.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy document must be a JSON object")]
    NotAnObject,
    #[error("{pointer}: {message}")]
    Invalid { pointer: String, message: String },
}

/// Build an [`ImportError::Invalid`] with a readable root pointer.
pub(crate) fn invalid(pointer: &str, message: impl Into<String>) -> ImportError {
    ImportError::Invalid {
        pointer: if pointer.is_empty() {
            "root".to_string()
        } else {
            pointer.to_string()
        },
        message: message.into(),
    }
}
