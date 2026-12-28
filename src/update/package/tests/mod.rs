//! Only the signature is a stand-in here. The server, the files, `hdiutil`,
//! `ditto` and the swap are real, in a temporary folder of each test. The
//! property alone has a quick `hdiutil`.
mod checks;
mod download;
mod fixture;
mod flow;
mod left;
mod property;
mod real;
mod service;

thread_local! {
    /// How often `image::close` paused in this thread.
    pub(super) static PAUSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
