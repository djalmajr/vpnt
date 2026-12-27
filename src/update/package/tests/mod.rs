//! Only the signature is a stand-in here. The server, the files, `hdiutil`,
//! `ditto` and the swap are real, in a temporary folder of each test.
mod checks;
mod download;
mod fixture;
mod flow;
mod property;
mod real;
