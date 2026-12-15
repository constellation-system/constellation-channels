// Copyright © 2024-26 The Johns Hopkins Applied Physics Laboratory LLC.
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Affero General Public License,
// version 3, as published by the Free Software Foundation.  If you
// would like to purchase a commercial license for this software, please
// contact APL’s Tech Transfer at 240-592-0817 or
// techtransfer@jhuapl.edu.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public
// License along with this program.  If not, see
// <https://www.gnu.org/licenses/>.

//! Abstractions for connection-based stream-like channels.
//!
//! Near channels are an abstraction for communications over
//! relatively stable, reliable, low-latency, higher-bandwidth
//! channels where a connection-based, stream-like abstraction makes
//! sense.  The TCP protocol is assumed to be an acceptable protocol
//! here.  Protection of these channels is primarily assumed to be
//! focused on confidentiality, not on covertness.
//!
//! # Channel Abstraction
//!
//! "Channels", as they are presented here, are an abstraction that
//! removes the need to worry about connections, endpoints, and
//! session negotiation.  All of these concerns are handled internally
//! within a blocking call that supplies a [`Read`] and [`Write`]
//! instance.  Some channels (such as TLS or SOCKS5) can be composed
//! out of other channels, and will automatically handle the session
//! negotiation.
//!
//! Channels are intended to operate as a base layer for the more
//! general reactive streams paradigm.  The intended use pattern is to
//! attach a codec to the underlying bytestreams provided by the
//! channel, which creates a typed stream.  This is then ultimately
//! connected to a protocol state machine, which reads incoming
//! protocol traffic and generates responses.
//!
//! Near channels are connection-based and present a stream
//! abstraction, similar to TCP or a Unix domain socket.  The
//! near channel abstraction *does* expose the issue of lost or
//! dropped connections, as this has implications at the protocol
//! level.  Near channels typically operate in the client-server
//! paradigm, and will exhibit different behavior based on their
//! roles.
//!
//! ## Programming Interfaces
//!
//! The basic channel interface is given by [`NearChannel`].  Channels
//! are created using the [`create`](NearChannelCreate::create)
//! function, which takes a configuration object as its argument.
//! Examples of these can be found in the [`config`](crate::config)
//! module.  Once a channel is set up, a connection can be obtained
//! using the [`start`](NearChannel::start) function, followed by use
//! of the [`Negotiator`] trait API to conduct negotiation.  As such,
//! channels are more appropriate for server or infrastructure-type
//! applications, and less so for end-user clients.
//!
//! The [`NearChannel`] interface is sufficient for most server-side
//! applications.  In this use, incoming connections are accepted
//! using [`start`](NearChannel::start) followed by use of
//! [`Negotiator`] to conduct negotiations.  They are then connected
//! to a codec and a state machine that will handle requests.  If a
//! connection is broken in the middle of a request, it will be
//! abandoned.
//!
//! Client-side channels typically establish a connection, then
//! proceed to execute a protocol that makes one or more requests.
//! This requires more functionality, which is provided by the
//! additional [`NearConnector`] trait.  This trait obtains
//! connections through the same API as [`NearChannel`], but has a
//! fixed endpoit to which it attempts to connect.
//!
//! # Channel Types
//!
//! This module provides a number of channel types, for both client
//! and server roles.  Server-side channels are given names ending in
//! "Acceptor", while client-side channels have names ending in
//! "Connector".
//!
//! ## Basic Channel Types
//!
//! The following is a summary of the different channel types provided:
//!
//! - Unix domain sockets: provided by
//!   [`UnixNearAcceptor`](crate::near::unix::UnixNearAcceptor) and
//!   [`UnixNearConnector`](crate::near::unix::UnixNearConnector)
//!
//! - TCP sockets: provided by
//!   [`TCPNearAcceptor`](crate::near::tcp::TCPNearAcceptor) and
//!   [`TCPNearConnector`](crate::near::tcp::TCPNearConnector)
//!
//! - Transport-Layer Security (TLS) sessions: provided by
//!   [`TLSNearAcceptor`](crate::near::tls::TLSNearAcceptor) and
//!   [`TLSNearConnector`](crate::near::tls::TLSNearConnector)
//!
//! - SOCKS5 proxied channels: provided by
//!   [`SOCKS5NearConnector`](crate::near::socks5::SOCKS5NearConnector) (no
//!   server-side is provided)
//!
//! Each of these channel types has a corresponding configuration
//! structure in [`config`](crate::config).
//!
//! Some of these channel types (TLS and SOCKS5) are constructed out
//! of other channels.  These channels use type parameters to
//! determine the underlying channel type.  Relatively simple
//! applications can use these directly; applications that need more
//! versatility and support for complex arrangements should use the
//! compound channels provided by this module.
//!
//! ## GSSAPI-Authenticated Channels
//!
//! GSSAPI-based authentication is somewhat unique among
//! authentication methods, as it has implications at the channel
//! level.  Once a GSSAPI session is negotiated, a session key is
//! established, which is then used to encrypt and authenticate
//! messages (note that many installations use encryption that is far
//! too weak by modern standards to establish meaningful security).
//! This means that GSSAPI authentication must be implemented at the
//! channel level.
//!
//! GSSAPI-authenticated channels are provided by
//! [`GSSAPIAcceptor`](crate::near::gssapi::GSSAPINearAcceptor) and
//! [`GSSAPIConnector`](crate::near::gssapi::GSSAPINearConnector).  These
//! deviate from the other channel types somewhat, in that they cannot
//! be fully configured by a structure from [`config`](crate::config).
//! GSSAPI channels require a notion of a service name, which must be
//! provided by the application itself.
//!
//! Additionally GSSAPI channels are deliberately excluded from
//! [`CompoundNearAcceptor`](crate::near::compound::CompoundNearAcceptor)
//! and
//! [`CompoundNearConnector`](crate::near::compound::CompoundNearConnector).
//! GSSAPI authentication is supported internally by
//! [`SOCKS5NearConnector`](crate::near::socks5::SOCKS5NearConnector),
//! and use of a
//! [`GSSAPIConnector`](crate::near::gssapi::GSSAPINearConnector) in the
//! `proxy` configuration would not function.  More generally, GSSAPI
//! authentication should always be the last layer in any channel
//! configuration, corresponding to the innermost layer of any
//! resulting protocol.  Finally, handling GSSAPI in this way makes it
//! possible to create a more general authentication layer.
#[cfg(feature = "socks5")]
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::io::Error;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::time::Instant;

use constellation_auth::cred::CredentialsMut;
use constellation_common::error::ErrorScope;
use constellation_common::error::ScopedError;
use constellation_common::net::IPEndpointAddr;
use constellation_common::net::Negotiator;
use constellation_common::net::NegotiatorResult;
use constellation_common::net::NegotiatorStart;
use constellation_common::net::Session;
use constellation_common::retry::RetryResult;
use log::trace;
use mio::Events;
use mio::Poll;
use mio::Registry;
use mio::Token;
use mio::event::Source;

use crate::resolve::cache::NSNameCachesCtx;

pub mod channels;
pub mod compound;
#[cfg(feature = "gssapi")]
pub mod gssapi;
#[cfg(feature = "socks5")]
pub mod socks5;
pub mod tcp;
#[cfg(feature = "tls")]
pub mod tls;
pub mod types;
#[cfg(feature = "unix")]
pub mod unix;

/// Basic interface for near channels.
///
/// This trait provides the basic functionality for near channels
/// on both the client and server sides.  For server-side channels,
/// this interface functions similar to a typical "listener"
/// interface, with [`start`](NearChannel::start) functioning
/// similar to the "accept" function often found in such interfaces.
///
/// Client-side channels typically also implement the [NearConnector]
/// trait.
///
/// # Obtaining Connections
///
/// For both server- and client-side channels, connections are
/// obtained through the [`Negotiator`] trait's API.  The
/// [`start`](NearChannel::start) function is used to obtain the
/// initial negotiation state.  Then the [`Negotiator`] API is used to
/// conduct session negotiations until a new session is produced.
pub trait NearChannel: Negotiator<(Self::Conn, Self::Endpoint)> {
    /// Type of connections.
    type Conn: CredentialsMut
        + Read
        + Write
        + Debug
        + Sized
        + Source
        + Session<PeerAddr = Self::Endpoint>;
    /// Type of connection endpoints.
    ///
    /// See [`endpoint`](NearConnector::endpoint).
    type Endpoint: Clone + Debug + Display + Sized;
    /// Type of shutdown negotiators.
    type ShutdownNego: Negotiator<Self::ShutdownValue>
        + NegotiatorStart<Self::ShutdownValue, Self::Conn>;
    /// Type of values resulting from shutdown negotiations.
    type ShutdownValue: Source;
    /// Type of errors that can occur starting a negotiation.
    type StartError: Display + ScopedError;

    /// Start a session negotiation.
    ///
    /// This is similar in nature to [`NegotiatorStart::start`], the
    /// underlying stream is supplied by the channel.
    ///
    /// # Parameters
    ///
    /// - `registry`: The [`mio`] [`Registry`] to use to register the
    ///   channel.
    ///
    /// - `token`: [`Token`] under which to register the channel.xs
    fn start(
        &mut self,
        registry: &Registry,
        token: Token
    ) -> Result<RetryResult<Self::State>, Self::StartError>;

    /// Get an instance of the shutdown negotiator.
    fn shutdown_nego(&self) -> Self::ShutdownNego;

    /// Get the shutdown negotiation parameter from this `NearChannel`.
    fn shutdown_param(
        &self
    ) -> <Self::ShutdownNego as NegotiatorStart<
        Self::ShutdownValue,
        Self::Conn
    >>::Param;

    /// Deregister this channel from an [`mio`] [`Registry`].
    fn cleanup(
        &mut self,
        registry: &Registry,
        err: Self::NegotiateError
    ) -> Result<(), Error>;
}

/// Trait for creating instances of near channels.
pub trait NearChannelCreate: NearChannel + Sized {
    /// Type of configurations.
    type Config;
    /// Type of errors that can be returned from
    /// [`create`](NearChannelCreate::create).
    type CreateError: Debug + Display + ScopedError + Sized;

    /// Create a new instance from `config`.
    ///
    /// # Type Parameters
    ///
    /// * `Ctx`: Type of [`NSNameCachesCtx`] instance to use.
    ///
    /// # Parameters
    ///
    /// - `ctx`: Context to use to obtain name caches.
    ///
    /// - `config`: Configuration object to use to create the channel.
    fn create<Ctx>(
        ctx: &mut Ctx,
        config: Self::Config
    ) -> Result<Self, Self::CreateError>
    where
        Ctx: NSNameCachesCtx;

    /// Get the IP address to which this `NearConnector` connects, if
    /// applicable.
    ///
    /// The default behavior is to return `None`.  This is used to
    /// configure TLS connectors based on their underlying connectors.
    ///
    /// # Parameters
    ///
    /// - `config`: Configuration object used to create the channel.
    fn verify_endpoint(_config: &Self::Config) -> Option<&IPEndpointAddr>;
}

/// Trait for creating instances of near channels, with explicit
/// endpoints.
pub trait NearChannelCreateWithEndpoint: NearChannel + Sized {
    /// Type of configurations.
    type Config;
    type EndpointConfig;
    type Param: Default;
    /// Type of errors that can be returned from [`create`](NearChannelCreate::create).
    type CreateError: Debug + Display + ScopedError + Sized;

    /// Create a new instance from `config`.
    ///
    /// # Type Parameters
    ///
    /// - `Ctx`: Type of [`NSNameCachesCtx`] instance to use.
    ///
    /// # Parameters
    ///
    /// - `ctx`: Context to use to obtain name caches.
    ///
    /// - `config`: Configuration object to use to create the channel.
    ///
    /// - `endpoint`: The endpoint to which to connect.
    ///
    /// - `param`: Optional endpoint to use to verify TLS connections.
    fn create_with_endpoint<Ctx>(
        ctx: &mut Ctx,
        config: Self::Config,
        endpoint: Self::EndpointConfig,
        param: Self::Param
    ) -> Result<Self, Self::CreateError>
    where
        Ctx: NSNameCachesCtx;
}

/// Interface for client-side near channels.
///
/// This interface provides functionality for near channels that
/// is specific to the client side.
pub trait NearConnector: NearChannel {
    /// Type of endpoint references.
    type EndpointRef<'a>: Display
    where
        Self: 'a;

    /// Get the target endpoint.
    ///
    /// The type of this will vary by instance, but it will always
    /// implement [`Display`].
    fn endpoint(&self) -> Self::EndpointRef<'_>;

    /// Shut down this connector and all lower-level connectors.
    ///
    /// Subsequent attempts to acquire any connection will fail.
    fn shutdown(&mut self) -> Result<(), Error>;
}

/// Accept one incoming connection on `channel`; intended primarily
/// for testing
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but `listen`
/// and then call [`start`](NearChannel::start) until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn accept_one<C>(
    channel: &mut C,
    poll: &mut Poll,
    listen: Token,
    session: Token
) -> Result<C::State, C::StartError>
where
    C: NearChannel {
    let mut events = Events::with_capacity(2);
    let mut retry = None;

    loop {
        let now = Instant::now();

        if retry.is_none_or(|when| now < when) {
            let when = retry.map(|when| when - now);

            trace!(target: "accept-one",
                   "polling");

            poll.poll(&mut events, when).expect("Expected success");
        }

        let mut out = None;

        retry = None;

        for event in events.iter() {
            trace!(target: "accept-one",
                   "event for token {:?}", event.token());

            if event.token() == listen {
                trace!(target: "accept-one",
                       "accepting connection");

                match channel.start(poll.registry(), session) {
                    Ok(RetryResult::Success(start)) => {
                        trace!(target: "accept-one",
                               "got incoming connection");

                        out = Some(start)
                    }
                    Ok(RetryResult::Retry(delay)) => {
                        trace!(target: "accept-one",
                               "got retry");

                        retry = Some(delay)
                    }
                    Err(err) => {
                        if err.scope() != ErrorScope::Retryable {
                            return Err(err);
                        }
                    }
                }
            }
        }

        if let Some(start) = out {
            return Ok(start);
        }
    }
}

/// Read into a buffer from a [`Read`] instance.
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but `listen`
/// and then call [`read_exact`](Read::read_exact) until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn read_one<R>(
    stream: &mut R,
    poll: &mut Poll,
    session: Token,
    buf: &mut [u8]
) -> Result<(), Error>
where
    R: Read {
    let mut events = Events::with_capacity(2);

    trace!(target: "read-one",
           "trying to read without polling");

    match stream.read_exact(buf) {
        Ok(()) => {
            trace!(target: "read-one",
                   "successfully read");

            Ok(())
        }
        Err(err) => match err.kind() {
            ErrorKind::WouldBlock | ErrorKind::Interrupted => loop {
                trace!(target: "read-one",
                       "polling");

                poll.poll(&mut events, None).expect("Expected success");

                for event in events.iter() {
                    trace!(target: "read-one",
                           "event for token {:?}", event.token());

                    if event.token() == session {
                        trace!(target: "read-one",
                               "reading bytes");

                        match stream.read_exact(buf) {
                            Ok(()) => return Ok(()),
                            Err(err) => match err.kind() {
                                ErrorKind::WouldBlock |
                                ErrorKind::Interrupted => {
                                    trace!(target: "read-one",
                                           "got EWOULDBLOCK");
                                }
                                _ => return Err(err)
                            }
                        }
                    }
                }
            },
            _ => Err(err)
        }
    }
}

/// Write a buffer to a [`Write`] instance.
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but `listen`
/// and then call [`write_all`](Write::write_all) until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn write_one<W>(
    stream: &mut W,
    poll: &mut Poll,
    session: Token,
    bytes: &[u8]
) -> Result<(), Error>
where
    W: Write {
    let mut events = Events::with_capacity(2);

    trace!(target: "write-one",
           "trying to send without polling");

    match stream.write_all(bytes) {
        Ok(()) => {
            trace!(target: "write-one",
                   "successfully sent");

            Ok(())
        }
        Err(err) => match err.kind() {
            ErrorKind::WouldBlock | ErrorKind::Interrupted => loop {
                poll.poll(&mut events, None).expect("Expected success");

                for event in events.iter() {
                    trace!(target: "write-one",
                           "event for token {:?}", event.token());

                    if event.token() == session {
                        trace!(target: "write-one",
                               "sending bytes");

                        match stream.write_all(bytes) {
                            Ok(()) => return Ok(()),
                            Err(err) => match err.kind() {
                                ErrorKind::WouldBlock |
                                ErrorKind::Interrupted => {
                                    trace!(target: "write-one",
                                           "got EWOULDBLOCK");
                                }
                                _ => return Err(err)
                            }
                        }
                    }
                }
            },
            _ => Err(err)
        }
    }
}

/// Fully negotiate one session on `channel` represented by `state`.
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but `listen`
/// and then call [`start`](NearChannel::start) until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn negotiate_one<C, R>(
    channel: &mut C,
    poll: &mut Poll,
    state: C::State,
    session: Token
) -> Result<R, C::NegotiateError>
where
    C: Negotiator<R> {
    let mut events = Events::with_capacity(2);
    let mut waiting = true;

    while waiting {
        trace!(target: "negotiate-one",
               "polling");

        poll.poll(&mut events, None).expect("Expected success");

        trace!(target: "negotiate-one",
               "polling returned");

        for event in events.iter() {
            trace!(target: "negotiate-one",
                   "event for token {:?}", event.token());

            if event.token() == session {
                waiting = false
            }
        }
    }

    trace!(target: "negotiate-one",
           "starting negotiation");

    match channel.negotiate(state)? {
        NegotiatorResult::Complete(out) => {
            trace!(target: "negotiate-one",
                   "negotiation is complete");

            Ok(out)
        }
        NegotiatorResult::Pending(mut pending) => loop {
            trace!(target: "negotiate-one",
                   "polling");

            poll.poll(&mut events, None).expect("Expected success");

            trace!(target: "negotiate-one",
                   "polling returned");

            for event in events.iter() {
                trace!(target: "negotiate-one",
                       "event for token {:?}", event.token());

                if event.token() == session {
                    trace!(target: "negotiate-one",
                           "continuing negotiation");

                    match channel.complete_negotiate(pending)? {
                        NegotiatorResult::Complete(out) => {
                            trace!(target: "negotiate-one",
                                   "negotiation is complete");

                            return Ok(out);
                        }
                        NegotiatorResult::Pending(res) => pending = res
                    }
                }
            }
        }
    }
}
