use log::trace;
use tiny_http::{Response, ResponseBox};


#[derive(Debug)]
enum ErrorType {
    Authorization,
    Invalid,
    Internal,
    NotFound,
    MustAuthorize,
    MethodNotAllowed
}

#[derive(Debug)]
pub struct MyError {
    error_type: ErrorType,
    message: String,
    original_error_debug: Option<String>
}

impl MyError {
    fn from_error<E: std::error::Error> (err: &E, error_type: ErrorType) -> Self {
        let message = err_to_string(err);
        Self {
            error_type,
            message,
            original_error_debug: Some(format!("{:?}", err))
        }
    }

    pub fn auth<S: Into<String>>(message: S) -> Self {
        Self {
            error_type: ErrorType::Authorization,
            message: message.into(),
            original_error_debug: None
        }
    }

    pub fn internal<S: Into<String>>(message: S) -> Self {
        Self {
            error_type: ErrorType::Internal,
            message: message.into(),
            original_error_debug: None
        }
    }

    pub fn invalid<S: Into<String>>(message: S) -> Self {
        Self {
            error_type: ErrorType::Invalid,
            message: message.into(),
            original_error_debug: None
        }
    }

    pub fn notfound<S: Into<String>>(message: S) -> Self {
        Self {
            error_type: ErrorType::NotFound,
            message: message.into(),
            original_error_debug: None
        }
    }

    pub fn mustauthorize<S: Into<String>>(message: S) -> Self {
        Self {
            error_type: ErrorType::MustAuthorize,
            message: message.into(),
            original_error_debug: None
        }
    }

    pub fn methodnotallowed() -> Self {
        Self {
            error_type: ErrorType::MethodNotAllowed,
            message: String::new(),
            original_error_debug: None
        }
    }

    pub fn to_status(&self) -> u16 {
        match self.error_type {
            ErrorType::MustAuthorize => 401,
            ErrorType::Authorization => 403,
            ErrorType::Invalid => 400,
            ErrorType::Internal => 500,
            ErrorType::NotFound => 404,
            ErrorType::MethodNotAllowed => 405
        }
    }

    pub fn into_response(self) -> ResponseBox {
        let status = self.to_status();
        Response::from_string(self.message)
            .with_status_code(status)
            .boxed()
    }

    pub fn into_debug_response(self) -> ResponseBox {
        let status = self.to_status();
        Response::from_string(self.original_error_debug.unwrap_or(self.message))
            .with_status_code(status)
            .boxed()
    }
}

impl std::fmt::Display for MyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.error_type {
            ErrorType::Authorization => 
                write!(f, "Auth: {}", self.message),
            ErrorType::Internal =>
                write!(f, "Internal: {}", self.message),
            ErrorType::Invalid =>
                write!(f, "Invalid: {}", self.message),
            ErrorType::NotFound =>
                write!(f, "NotFound: {}", self.message),
            ErrorType::MustAuthorize => 
                write!(f, "MustAuthorize: {}", self.message),
            ErrorType::MethodNotAllowed => 
                write!(f, "MethodNotAllowed: {}", self.message),
        }
    }
}

pub trait MyErrorInternal<T> {
    fn err_internal(self) -> MyResult<T>;
    fn err_auth(self) -> MyResult<T>;
    fn err_invalid(self) -> MyResult<T>;
    fn err_notfound(self) -> MyResult<T>;
}

fn err_to_string<E: std::error::Error>(err: E) -> String {
    //format!("{:?}", err)
    String::new()
}

impl<T, E> MyErrorInternal<T> for Result<T, E>
    where E: std::error::Error
{
    fn err_internal(self) -> MyResult<T> {
        self.map_err(|err| {
            trace!("Constructing internal error from {:?}", err);
            MyError::from_error(&err, ErrorType::Internal)
        })
    }
    fn err_auth(self) -> MyResult<T> {
        self.map_err(|err| {
            trace!("Constructing auth error from {:?}", err);
            MyError::from_error(&err, ErrorType::Authorization)
        })
    }
    fn err_invalid(self) -> MyResult<T> {
        self.map_err(|err| {
            trace!("Constructing invalid error from {:?}", err);

            MyError::from_error(&err, ErrorType::Invalid)
        })
    }
    fn err_notfound(self) -> MyResult<T> {
        self.map_err(|err| {
            trace!("Constructing notfound error from {:?}", err);
            MyError::from_error(&err, ErrorType::NotFound)
        })
    }
}

pub type MyResult<T> = Result<T, MyError>;

