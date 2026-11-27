use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Authentication(String),
    #[error("{0}")]
    Network(String),
    #[error("HTTP response returned status {0}")]
    HttpStatus(u16),
    #[error("{0}")]
    Internal(String),
    #[error("output pipe closed")]
    BrokenPipe,
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::BrokenPipe => 0,
            Self::Internal(_) => 1,
            Self::Invalid(_) => 2,
            Self::Authentication(_) => 3,
            Self::Network(_) => 4,
            Self::HttpStatus(_) => 5,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub fn authentication(message: impl Into<String>) -> Self {
        Self::Authentication(message.into())
    }

    pub fn network(message: impl Into<String>) -> Self {
        Self::Network(message.into())
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(AppError::BrokenPipe.exit_code(), 0);
        assert_eq!(AppError::internal("error").exit_code(), 1);
        assert_eq!(AppError::invalid("error").exit_code(), 2);
        assert_eq!(AppError::authentication("error").exit_code(), 3);
        assert_eq!(AppError::network("error").exit_code(), 4);
        assert_eq!(AppError::HttpStatus(401).exit_code(), 5);
        assert_eq!(AppError::HttpStatus(500).exit_code(), 5);
    }
}
