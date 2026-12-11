//! Synchronous client for a single netd session.
use super::protocol::{
    Config, ErrorCode, MAX_LINE, MAX_VERSION, Request, Response, TunName, VERSION, decode_response,
    encode_request, read_line,
};
use crate::helper::local_socket::{Budget, TimedStream, connect_deadline};
use std::{
    fmt,
    io::{self, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

pub const SOCKET_PATH: &str = "/run/vpnt/netd.sock";
const SHORT: Duration = Duration::from_secs(10);
const CONFIGURE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    /// The request was refused locally, before anything reached the wire.
    Validation(ErrorCode),
    /// The helper answered with an error response.
    Refused(ErrorCode),
    Protocol,
}
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "netd I/O: {error}"),
            Self::Validation(code) => write!(f, "invalid netd request ({code:?})"),
            Self::Refused(code) => write!(f, "netd refused request ({code:?})"),
            Self::Protocol => f.write_str("invalid netd reply"),
        }
    }
}
impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug)]
pub struct Client {
    stream: Option<UnixStream>,
    /// The wire version this session's Hello handshake negotiated.
    version: u32,
}
impl Client {
    /// Connects one session and records the negotiated wire version. The
    /// newest shape is offered first; only the exact `unsupported_version`
    /// refusal — the single answer that proves the helper parsed the Hello
    /// and ran nothing — permits one retry at the legacy version on a fresh
    /// socket. Every other failure surfaces unchanged: no I/O error, wrong
    /// reply or other refusal downgrades a session, and no effectful
    /// request was ever written to the socket the fallback replaces.
    pub fn connect(path: &Path) -> Result<Self, ClientError> {
        let (stream, version) = match Self::handshake(path, MAX_VERSION) {
            Err(ClientError::Refused(ErrorCode::UnsupportedVersion)) => {
                Self::handshake(path, VERSION)?
            }
            other => other?,
        };
        Ok(Self {
            stream: Some(stream),
            version,
        })
    }
    fn handshake(path: &Path, offer: u32) -> Result<(UnixStream, u32), ClientError> {
        let stream = connect_deadline(path, &Budget::new(SHORT)?)?;
        let mut io = TimedStream::new(stream.try_clone()?, SHORT, MAX_LINE)?;
        io.write_all(&encode_request(&Request::Hello { version: offer }))?;
        let response = read_line(&mut BufReader::new(io))?;
        match decode_response(&response).map_err(|_| ClientError::Protocol)? {
            // A usable session requires the exact echo of the offer.
            Response::Version(version) if version == offer => Ok((stream, version)),
            Response::Error(error) => Err(ClientError::Refused(error)),
            _ => Err(ClientError::Protocol),
        }
    }
    pub fn open_tun(&mut self) -> Result<TunName, ClientError> {
        self.exchange(Request::OpenTun, SHORT, |reply| match reply {
            Response::Opened(name) => Some(name),
            _ => None,
        })
    }
    pub fn configure(&mut self, config: &Config) -> Result<(), ClientError> {
        // A local validation failure keeps its own origin: it is not an
        // answer from the helper, which never saw the request.
        config.validate().map_err(ClientError::Validation)?;
        // Optional scope metadata exists only in version two: a session
        // that negotiated the legacy version always carries the old shape,
        // so an older helper still configures the single tunnel (the
        // metadata is an observation, never a requirement). Nothing
        // replays here: any refusal stands, because no answer proves the
        // helper left this session usable and effect-free.
        let wire = if self.version == VERSION {
            Config {
                transport: None,
                ..config.clone()
            }
        } else {
            config.clone()
        };
        self.ack(Request::Configure((&wire).into()), CONFIGURE)
    }
    pub fn close_tun(&mut self, name: &TunName) -> Result<(), ClientError> {
        self.ack(
            Request::CloseTun {
                ifname: name.to_string(),
            },
            SHORT,
        )
    }
    fn ack(&mut self, request: Request, timeout: Duration) -> Result<(), ClientError> {
        self.exchange(request, timeout, |reply| {
            matches!(reply, Response::Ok).then_some(())
        })
    }
    fn exchange<T>(
        &mut self,
        request: Request,
        timeout: Duration,
        convert: impl FnOnce(Response) -> Option<T>,
    ) -> Result<T, ClientError> {
        let stream = self.stream.take().ok_or(ClientError::Protocol)?;
        let mut io = TimedStream::new(stream.try_clone()?, timeout, MAX_LINE)?;
        io.write_all(&encode_request(&request))?;
        let response = read_line(&mut BufReader::new(io))?;
        let response = decode_response(&response).map_err(|_| ClientError::Protocol)?;
        // A transport error or unexpected reply leaves this session unusable.
        if let Response::Error(error) = response {
            self.stream = Some(stream);
            return Err(ClientError::Refused(error));
        }
        let result = convert(response).ok_or(ClientError::Protocol)?;
        self.stream = Some(stream);
        Ok(result)
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
