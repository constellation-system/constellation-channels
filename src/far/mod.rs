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

//! Abstractions for connectionless, datagram-like channels.
//!
//! Far channels are an abstraction for communications over channels
//! that may be unstable, high- or variable-latency, low-bandwidth,
//! high-loss, or intermittently-connected, where stream-based
//! abstractions are unlikely to perform well.  The TCP protocol is
//! therefore assumed not to work well, but the UDP protocol is an
//! acceptable model.  Far channels are more compatible with covert
//! communications, though such functionality is not provided by this
//! module.
//!
//! # Channel Abstraction
//!
//! "Channels", as they are presented here, are an abstraction that
//! removes much of the complexity of managing communications.  Unlike
//! near channels, however, the nature of far channels precludes
//! an interface as simple as near channels (see [`FarChannel`]
//! for details).
//!
//! Channels are intended to operate as a base layer for the more
//! general reactive streams paradigm.  The intended use pattern is to
//! attach a codec to the underlying bytestreams provided by the
//! channel, which creates a typed stream.  This is then ultimately
//! connected to a protocol state machine, which reads incoming
//! protocol traffic and generates responses.
//!
//! Far channels are connectionless and present a datagram
//! abstraction, similar to UDP or a Unix domain datagram socket.
//! Unlike near channels, far channels *do* expose the issue of
//! address multiplexing, as this requires knowledge of the protocol
//! level to handle completely.  The far channel abstraction is
//! designed for a peer-to-peer network, and does not have a clear
//! separation into client and server roles.  It can be used for
//! implementing these roles, however.
//!
//! ## Programming Interfaces
//!
//! The basic channel interface is given by [`FarChannel`].  Channels
//! are created using the [`create`](FarChannelCreate::create) function,
//! which takes a configuration object as its argument.  Examples of
//! these can be found in the [`config`](crate::config) module.  Once
//! a channel is set up, the [`acquire`](FarChannel::acquire) function
//! is used to conduct any initial negotiations (as with SOCKS5) and
//! obtain information specifying the creation of one or more sockets.
//! Raw sockets can be obtained through the
//! [`socket`](FarChannelSocket::socket) function, though for more
//! common use, [`flows`](FarChannelFlows) will be used to obtain a
//! traffic splitter instance.
//!
//! This more complex workflow is a consequence of the nature of
//! far channels, and the operating demands of various protocols.  See
//! [`FarChannel`] for more discussion.
//!
//! ### Traffic Flows
//!
//! As far channels are connectionless, traffic on a socket must be
//! split out into separate traffic flows for each peer, which then
//! may need to conduct protocol negotiations of their own.  This is
//! accomplished through the [`FarChannelFlows`] trait, and
//! specifically the [`flows`](FarChannelFlows) function.
//!
//! Traffic splitters themselves are represented by the [`Flows`]
//! type.  See [`flows`] for more information.
//!
//! # Channel Types
//!
//! This module provides a number of channel types.  the following is
//! a summary of the different channel types:
//!
//! - Unix domain datagram sockets: provided by
//!   [`UnixFarChannel`](crate::far::unix::UnixFarChannel)
//!
//! - UDP sockets: provided by [`UDPFarChannel`](crate::far::udp::UDPFarChannel)
//!
//! - Datagram Transport-Layer Security (DTLS) sessions: provided by
//!   [`DTLSFarChannel`](crate::far::dtls::DTLSFarChannel)
//!
//! - SOCKS5 proxied channels: provided by
//!   [`SOCKS5FarChannel`](crate::far::socks5::SOCKS5FarChannel)
//!
//! Each of these channel types has a corresponding configuration
//! structure in [`config`](crate::config).
//!
//! Some of these channel types (DTLS and SOCKS5) are constructed out
//! of other channels.  These channels use type parameters to
//! determine the underlying channel type.  Relatively simple
//! applications can use these directly; applications that need more
//! versatility and support for complex arrangements should use the
//! compound channels provided by this module.
//!
//! ## Authentication
//!
//! Generally speaking, the only viable option for authenticated
//! far channels comes from
//! [`DTLSFarChannel`](crate::far::dtls::DTLSFarChannel), through its
//! PKI mechanism.  The nature of UDP traffic makes it very easy to
//! spoof, and also makes it difficult to implement ordinary
//! authentication protocols.  Unlike with near channels, GSSAPI is not
//! supported for far channels for this reason.

use std::convert::Infallible;
use std::convert::TryFrom;
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::io::Error;
use std::io::Read;
use std::io::Write;
use std::net::SocketAddr;

use constellation_auth::cred::Credentials;
use constellation_common::error::ErrorScope;
use constellation_common::error::ScopedError;
use constellation_common::net::DatagramXfrm;
use constellation_common::net::IPEndpoint;
use constellation_common::net::NegotiatorResult;
use constellation_common::net::NegotiatorStart;
use constellation_common::net::Receiver;
use constellation_common::net::Sender;
use constellation_common::net::Session;
use constellation_common::net::Socket;
use constellation_common::retry::RetryResult;
use constellation_common::unix::UnixSocketPath;
use constellation_streams::threads::TokensCtx;
use mio::Registry;
use mio::Token;
use mio::event::Source;

use crate::addrs::SocketAddrPolicy;
use crate::config::FlowsConfig;
use crate::config::ResolverConfig;
use crate::far::flows::BufferedFlow;
use crate::far::flows::Flows;
use crate::resolve::Resolver;
#[cfg(feature = "socks5")]
use crate::resolve::cache::NSNameCachesCtx;

pub mod channels;
pub mod compound;
#[cfg(feature = "dtls")]
pub mod dtls;
pub mod flows;
#[cfg(feature = "socks5")]
pub mod socks5;
pub mod types;
pub mod udp;
#[cfg(feature = "unix")]
pub mod unix;

/// Helper trait for wrapping resolved [`SocketAddr`]s to produce
/// channel-specific `Resolved` values.
pub trait FarChannelAcquired {
    /// Type of resolved values.
    ///
    /// This will be aligned to [`Param`](FarChannelSocket::Param).
    type Resolved;
    /// Type of errors that can occur when wrapping a resolved [`SocketAddr`].
    type WrapError: Display + ScopedError;

    /// Wrap a resolved [`SocketAddr`] to produce a
    /// [`Resolved`](FarChannelAcquired::Resolved) value.
    fn wrap(
        &self,
        resolved: SocketAddr
    ) -> Result<Self::Resolved, Self::WrapError>;
}

/// Helper trait for converting [`Acquired`](FarChannel::Acquired) types
/// to [`Param`](FarChannelSocket::Param)s.
pub trait FarChannelAcquiredResolve: FarChannelAcquired {
    /// Type of errors that can occur when obtaining a resolver.
    type ResolverError: Display + ScopedError;

    /// Get the method by which to produce
    /// [`Resolved`](FarChannelAcquired::Resolved) values.
    fn resolver<Ctx>(
        &self,
        caches: &mut Ctx,
        addr_policy: &SocketAddrPolicy,
        resolver: &ResolverConfig
    ) -> Result<AcquiredResolver<Self::Resolved>, Self::ResolverError>
    where
        Ctx: NSNameCachesCtx;
}

/// Interface for far channels.
///
/// This trait provides the basic functionality for far channels.
/// Unlike near channels, far channels do not have a clear
/// separation between client and server roles, and thus this trait
/// represents something more akin to a "peer" role.  This is
/// primarily due to the fact that unlike near channels, far
/// channels do not have an inherent notion of a "connection".  This
/// results in a more complicated workflow for use than for near
/// channels.
///
/// # Operating Demands
///
/// Far channels are based on connectionless datagram protocols,
/// which result in a very different set of demands and a more complex
/// model of behavior than for near channels.  The following is a
/// summary of the key demands on this workflow:
///
/// * In general, any multiplexing of different possible addresses (as with IPv4
///   and IPv6 addresses for the same machine, or with DNS names that result in
///   multiple addresses) must take place at the *protocol* level.  This is a
///   key difference between far and near channels: as far channels are
///   connectionless, it is *not* an option to simply go with the first address
///   at which a successful connection can be established.
///
/// * All channel types will need to be configured as part of their creation
///   process.  This may involve loading information from files, or validating
///   state, as with DTLS channels.  This should create a durable channel object
///   that allows any subsequent steps to be repeated without reloading and
///   validation.
///
/// * In general, *all* channel instances need to be given a binding address.
///   More specifically, Unix datagram sockets must always be given a path, or
///   else it will be impossible to send any reply to them.
///
/// * SOCKS5 channels require an initial, out-of-band negotiation step to be
///   completed in order to establish the UDP association.  This must be done
///   before sockets are created.
///
/// * The result of the initial negotiation step may mandate the creation of
///   *several* concrete sockets, or a dynamic set of them.  For example, SOCKS5
///   negotiations may result in a DNS name as the address to which forwarded
///   UDP packets are to be sent, which can specify multiple concrete IP
///   addresses that change over time (see [`Resolver`].
///
/// * In some cases (such as SOCKS5), *all* traffic will need to be transformed,
///   including wrapping packets and changing the destination address.  In other
///   cases (such as DTLS), these transforms will need to take place separately
///   for each traffic flow.
///
/// * The base-level socket types (UDP and Unix domain sockets) may receive
///   packets from multiple sources.  In most cases, this will need to be split
///   into distinct "flows" for each peer.
///
/// * DTLS sessions must be negotiated separately for each flow, once a flow has
///   been established.
///
/// These demands give rise to a more complex workflow, which is
/// represented in the API for this interface.
///
/// # Workflow
///
/// The following is a summary of the process for creating and using a
/// `FarChannel` instance.
///
/// 1. The channel is created with the
///    [`create`](FarChannelCreate::create) function.  This takes both a
///    [`Config`](FarChannelCreate::Config) and a binding address.
///
/// 2. The acquisition phase is executed in order to perform any precursor
///    out-of-band negotiation requried to set up the channel. This will return
///    an [`Acquired`](FarChannel::Acquired) result.
///
/// 3. The upstream user of the channel uses the
///    [`Acquired`](FarChannel::Acquired) result to create one or more
///    [`Param`](FarChannelSocket::Param) values, which represent information for
///    creating sockets and/or flows.  This is external to the channel, and may
///    use functionality such as [`Resolver`].
///
/// 4. Each [`Param`](FarChannelSocket::Param) value is used to create a traffic
///    flow instance using the [`flows`](FarChannelFlows::flows) function. In
///    most cases, obtaining `Flows` in this way will be the preferable option.
pub trait FarChannel: Sized {
    /// The result of the acquisition phase.
    ///
    /// This will be processed by the channel's upstream user to
    /// create one or more [`Param`](FarChannelSocket::Param)s.
    type Acquired;
    /// Type of negotiation state.
    type AcquireState;
    type AcquirePending;
    type ShutdownState;
    type ShutdownPending;
    /// Type of errors that can occur in the acquisition phase.
    type AcquireError: Display + ScopedError;
    /// Errors that can occur during negotiations.
    type NegotiateError: Debug + Display;
    type ShutdownError: Debug + Display;
    /// Errors that can occur during shutdown negotiations.
    type ShutdownNegotiateError: Debug + Display;

    /// Perform the acquisition phase of establishing the channel.
    ///
    /// Where appropriate, this will perform any out-of-band
    /// negotiation necessary to establish the channel, and return the
    /// information resulting from this process.  This information
    /// will then be used to produce one or more
    /// [`Param`](FarChannelSocket::Param)s for use in the
    /// [`socket`](FarChannelSocket::socket) and flows steps.
    ///
    /// In the SOCKS5 channel implementation, this step performs the
    /// SOCKS5 negotiation necessary to establish the UDP association.
    /// As SOCKS5 negotiation can return a DNS name (which may result
    /// in multiple actual IP addresses), the result of this phase may
    /// result in *multiple* distinct `Param` values for creating
    /// sockets.
    ///
    /// In channel types that do not have an initial negotiation step,
    /// this will simply create a socket and return it.
    fn acquire(
        &mut self,
        tokens: &mut Vec<Token>,
        registry: &Registry
    ) -> Result<RetryResult<Self::AcquireState>, Self::AcquireError>;

    /// Perform negotiations.
    ///
    /// # Parameters
    ///
    /// - `state`: The negotiation state.
    fn negotiate(
        &self,
        state: Self::AcquireState
    ) -> Result<
        NegotiatorResult<Self::Acquired, Self::AcquirePending>,
        Self::NegotiateError
    >;

    /// Complete a failed negotiation.
    ///
    /// # Parameters
    ///
    /// - `err`: The negotiation error.
    fn complete_negotiate(
        &self,
        err: Self::AcquirePending
    ) -> Result<
        NegotiatorResult<Self::Acquired, Self::AcquirePending>,
        Self::NegotiateError
    >;

    /// Start negotiations to shut down an
    /// [`Acquired`](FarChannel::Acquired).
    ///
    /// # Parameters
    ///
    /// - `acquired`: The [`Acquired`](FarChannel::Acquired) value to
    ///   shut down.
    fn shutdown(
        &self,
        acquired: Self::Acquired
    ) -> Result<Self::ShutdownState, Self::ShutdownError>;

    /// Perform shutdown negotiations.
    ///
    /// # Parameters
    ///
    /// - `tokens`: The set of [`Token`]s representing live sockets.
    ///
    /// - `registry`: The [`Registry`] to use to deregister sockets.
    ///
    /// - `state`: The negotiation state.
    fn shutdown_negotiate(
        &self,
        tokens: &mut Vec<Token>,
        registry: &Registry,
        state: Self::ShutdownState
    ) -> Result<
        NegotiatorResult<(), Self::ShutdownPending>,
        Self::ShutdownNegotiateError
    >;

    /// Complete a failed shutdown negotiation.
    ///
    /// # Parameters
    ///
    /// - `tokens`: The set of [`Token`]s representing live sockets.
    ///
    /// - `registry`: The [`Registry`] to use to deregister sockets.
    ///
    /// - `err`: The negotiation error.
    fn complete_shutdown_negotiate(
        &self,
        tokens: &mut Vec<Token>,
        registry: &Registry,
        err: Self::ShutdownPending
    ) -> Result<
        NegotiatorResult<(), Self::ShutdownPending>,
        Self::ShutdownNegotiateError
    >;

    #[cfg(feature = "socks5")]
    /// Obtain the address to use in the SOCKS5 target field.
    ///
    /// This should only be overridden for UDP sockets.
    ///
    /// # Parameters
    ///
    /// - `val`: The [`Acquired`](FarChannel::Acquired) value from
    ///   which to obtain the SOCKS5 target.
    fn socks5_target(
        &self,
        val: &Self::Acquired
    ) -> Result<IPEndpoint, Error>;
}

/// Trait for obtaining [`Socket`]s for a [`FarChannel`].
pub trait FarChannelSocket: Sized {
    /// Type of parameters used to create sockets.
    type Param;
    /// Type of basic sockets created by the channel.
    type Socket: Receiver + Sender + Socket + Source;
    /// Type of errors that can occur in socket creation.
    type SocketError: Display + ScopedError;
    /// Create a basic socket.
    ///
    /// This will create a socket from a [`Param`](Self::Param).  In
    /// general, this socket will receive traffic from multiple
    /// sources, and thus cannot directly implement the [`Read`] and
    /// [`Write`] traits.  In most use cases, it is preferable to use
    /// the [`flows`](FarChannelFlows::flows) function, as this
    /// provides the ability to split traffic into separate flows that
    /// do implement [`Read`] and [`Write`].
    fn socket(
        &self,
        param: &Self::Param
    ) -> Result<Self::Socket, Self::SocketError>;
}

/// Subtrait for creating [`FarChannel`]s from configuration parameters.
pub trait FarChannelCreate: FarChannel {
    /// Configuration information used to create the channel.
    type Config;
    /// Type of errors that can occur in channel creation.
    type CreateError: Display + ScopedError;

    /// Create an instance of this [`FarChannel`].
    ///
    /// This creates an instance of this [`FarChannel`] from the
    /// configuration given by `config`, which binds to the address
    /// given by `bind`.
    fn create<Ctx>(
        caches: &mut Ctx,
        config: Self::Config
    ) -> Result<Self, Self::CreateError>
    where
        Ctx: NSNameCachesCtx + TokensCtx;
}

/// Trait for managing [`DatagramXfrm`]s for a [`FarChannel`].
///
/// # Type Parameters
///
/// - `Xfrm`: The outer [`DatagramXfrm`].
///
/// - `InnerXfrm`: The inner [`DatagramXfrm`].
pub trait FarChannelXfrm<Xfrm, InnerXfrm>: FarChannelSocket
where
    Xfrm: DatagramXfrm,
    <Self::Socket as Socket>::Addr: TryFrom<Xfrm::LocalAddr>,
    InnerXfrm: DatagramXfrm {
    /// Type of errors that can be returned from
    /// [`wrap_xfrm`](FarChannelXfrm::wrap_xfrm).
    type XfrmError: Display + ScopedError;

    /// Create an instance of `Xfrm` from `InnerXfrm`.
    ///
    /// This should wrap the type `InnerXfrm` to obtain an instance
    /// of `Xfrm`.  If `Xfrm` is the same as `InnerXfrm`,
    /// this can be a simple passthrough function.
    fn wrap_xfrm(
        &self,
        param: Self::Param,
        xfrm: InnerXfrm
    ) -> Result<Xfrm, Self::XfrmError>;
}

/// Trait for obtaining traffic splitters for [`FarChannel`]s.
///
/// This trait represents channels that can construct a traffic
/// splitter instance around a socket created by the channel.
///
/// # Usage
///
/// The [`flows`](FarChannelFlows::flows) function is called to obtain
/// a [`Flows`] (traffic splitter), created from a socket obtained
/// from the implementing channel.  Once this is done, the [`Flows`]
/// API can be used to obtain individual traffic flows.
///
/// # Type Parameters
///
/// - `Xfrm`: The outer [`DatagramXfrm`].
///
/// - `InnerXfrm`: The inner [`DatagramXfrm`].
pub trait FarChannelFlows<Xfrm, InnerXfrm>:
    FarChannelXfrm<Xfrm, InnerXfrm>
where
    Xfrm: DatagramXfrm,
    Xfrm::LocalAddr: From<<Self::Socket as Socket>::Addr>,
    <Self::Socket as Socket>::Addr: TryFrom<Xfrm::LocalAddr>,
    <<Self::Socket as Socket>::Addr as TryFrom<Xfrm::LocalAddr>>::Error:
        Display,
    InnerXfrm: DatagramXfrm {
    /// Type of traffic flows.
    type Flow: Session + Credentials + Read + Write;
    /// Type of [`Negotiator`](constellation_common::net::Negotiator)s
    /// for inbound sessions.
    type InboundNego: NegotiatorStart<Self::Flow, BufferedFlow<Self::Socket, Xfrm>>;
    /// Type of [`Negotiator`](constellation_common::net::Negotiator)s
    /// for outbound sessions.
    type OutboundNego: NegotiatorStart<Self::Flow, BufferedFlow<Self::Socket, Xfrm>>;
    /// Type of [`Negotiator`](constellation_common::net::Negotiator)s
    /// for shutting down sessions.
    type ShutdownNego: NegotiatorStart<(), Self::Flow>;
    /// Type of errors that can occur in inbound session negotiations.
    type InboundNegoError: Display + ScopedError;
    /// Type of errors that can occur in outbound session negotiations.
    type OutboundNegoError: Display + ScopedError;
    /// Type of errors that can occur in session shutdown negotiations.
    type ShutdownNegoError: Display + ScopedError;

    /// Create a negotiator for establishing a traffic splitter instance.
    fn inbound_negotiator(
        &self
    ) -> Result<Self::InboundNego, Self::InboundNegoError>;

    /// Obtain the parameter for inbound negotiations.
    fn inbound_nego_param(
        &self
    ) -> <Self::InboundNego as NegotiatorStart<
        Self::Flow,
        BufferedFlow<Self::Socket, Xfrm>
    >>::Param;

    /// Create a negotiator for establishing a traffic splitter instance.
    fn outbound_negotiator(
        &self
    ) -> Result<Self::OutboundNego, Self::OutboundNegoError>;

    /// Create a negotiator for shutting down a flow.
    fn shutdown_negotiator(
        &self
    ) -> Result<Self::ShutdownNego, Self::ShutdownNegoError>;

    /// Obtain the parameter for shutdown negotiations.
    fn shutdown_nego_param(
        &self
    ) -> <Self::ShutdownNego as NegotiatorStart<(), Self::Flow>>::Param;

    /// Create a traffic splitter instance around a socket created by
    /// this channel.
    ///
    /// # Parameters
    ///
    /// - `config`: The configuration object for new [`Flows`].
    ///
    /// - `param`: The channel parameter for which to create the [`Flows`].
    ///
    /// - `xfrm`: The innermost [`DatagramXfrm`].
    fn flows(
        &self,
        config: FlowsConfig,
        param: Self::Param,
        xfrm: InnerXfrm
    ) -> Result<
        Flows<
            Self::Flow,
            Self::Socket,
            Self::InboundNego,
            Self::OutboundNego,
            Xfrm
        >,
        FarChannelFlowsError<
            Self::SocketError,
            Self::XfrmError,
            Self::InboundNegoError,
            Self::OutboundNegoError
        >
    > {
        let socket = self
            .socket(&param)
            .map_err(|e| FarChannelFlowsError::Socket { socket: e })?;
        let xfrm = self
            .wrap_xfrm(param, xfrm)
            .map_err(|e| FarChannelFlowsError::Xfrm { xfrm: e })?;
        let inbound_nego = self
            .inbound_negotiator()
            .map_err(|e| FarChannelFlowsError::InboundNego { err: e })?;
        let outbound_nego = self
            .outbound_negotiator()
            .map_err(|e| FarChannelFlowsError::OutboundNego { err: e })?;

        Ok(Flows::create(
            config,
            socket,
            inbound_nego,
            outbound_nego,
            xfrm
        ))
    }
}

/// Result from [`resolver`](FarChannelAcquiredResolve::resolver).
pub enum AcquiredResolver<Resolved> {
    /// A dynamic set of addresses that must be acquired using a
    /// [`Resolver`].
    Resolve {
        /// [`Resolver`] to use to acquire addresses.
        resolver: Resolver<SocketAddr>
    },
    /// A static set of socket parameters that does not change with time.
    StaticMulti {
        /// Static parameters.
        params: Vec<Resolved>
    },
    /// A single socket parameter that does not change with time.
    StaticSingle {
        /// Static parameter.
        param: Resolved
    }
}

/// Common error to be produced for [`wrap`](FarChannelAcquired::wrap)
/// for all types that only have static resolution.
#[derive(Debug)]
pub enum AcquiredResolveStaticError {
    /// Does not have dynamic resolution.
    Static
}

/// Multiplexer for errors that can occur when creating a
/// traffic splitter instance.
#[derive(Debug)]
pub enum FarChannelFlowsError<Socket, Xfrm, InboundNego, OutboundNego> {
    /// Error occurred while wrapping the inner [`DatagramXfrm`] instance.
    Xfrm {
        /// The error occurred while wrapping the inner
        /// [`DatagramXfrm`] instance.
        xfrm: Xfrm
    },
    /// Error occurred while obtaining the socket.
    Socket {
        /// The error that occurred while obtaining the socket.
        socket: Socket
    },
    /// Error occurred creating the outbound negotiator.
    OutboundNego {
        /// The error that occurred creating the outbound negotiator.
        err: OutboundNego
    },
    /// Error occurred creating the inbound negotiator.
    InboundNego {
        /// The error that occurred creating the inbound negotiator.
        err: InboundNego
    }
}

/// Error representing a [`Resolver`] with no addresses.
#[derive(Debug)]
pub struct EmptyResolverError;

impl ScopedError for AcquiredResolveStaticError {
    #[inline]
    fn scope(&self) -> ErrorScope {
        match self {
            AcquiredResolveStaticError::Static => ErrorScope::Unrecoverable
        }
    }
}

impl ScopedError for EmptyResolverError {
    #[inline]
    fn scope(&self) -> ErrorScope {
        ErrorScope::System
    }
}

impl FarChannelAcquired for SocketAddr {
    type Resolved = SocketAddr;
    type WrapError = AcquiredResolveStaticError;

    #[inline]
    fn wrap(
        &self,
        _resolved: SocketAddr
    ) -> Result<Self::Resolved, Self::WrapError> {
        Err(AcquiredResolveStaticError::Static)
    }
}

impl FarChannelAcquiredResolve for SocketAddr {
    type ResolverError = EmptyResolverError;

    #[inline]
    fn resolver<Ctx>(
        &self,
        _caches: &mut Ctx,
        addr_policy: &SocketAddrPolicy,
        _resolver: &ResolverConfig
    ) -> Result<AcquiredResolver<Self::Resolved>, EmptyResolverError>
    where
        Ctx: NSNameCachesCtx {
        if addr_policy.check_ip(&self.ip()) {
            Ok(AcquiredResolver::StaticSingle { param: *self })
        } else {
            Err(EmptyResolverError)
        }
    }
}

impl FarChannelAcquired for UnixSocketPath {
    type Resolved = UnixSocketPath;
    type WrapError = AcquiredResolveStaticError;

    #[inline]
    fn wrap(
        &self,
        _resolved: SocketAddr
    ) -> Result<Self::Resolved, Self::WrapError> {
        Err(AcquiredResolveStaticError::Static)
    }
}

impl FarChannelAcquiredResolve for UnixSocketPath {
    type ResolverError = Infallible;

    #[inline]
    fn resolver<Ctx>(
        &self,
        _caches: &mut Ctx,
        _addr_policy: &SocketAddrPolicy,
        _resolver: &ResolverConfig
    ) -> Result<AcquiredResolver<Self::Resolved>, Infallible>
    where
        Ctx: NSNameCachesCtx {
        Ok(AcquiredResolver::StaticSingle {
            param: self.clone()
        })
    }
}

impl<Socket, Xfrm, InboundNego, OutboundNego> ScopedError
    for FarChannelFlowsError<Socket, Xfrm, InboundNego, OutboundNego>
where
    Socket: ScopedError,
    Xfrm: ScopedError,
    InboundNego: ScopedError,
    OutboundNego: ScopedError
{
    fn scope(&self) -> ErrorScope {
        match self {
            FarChannelFlowsError::Xfrm { xfrm } => xfrm.scope(),
            FarChannelFlowsError::Socket { socket } => socket.scope(),
            FarChannelFlowsError::InboundNego { err } => err.scope(),
            FarChannelFlowsError::OutboundNego { err } => err.scope()
        }
    }
}

impl<Socket, Xfrm, InboundNego, OutboundNego> Display
    for FarChannelFlowsError<Socket, Xfrm, InboundNego, OutboundNego>
where
    Xfrm: Display,
    Socket: Display,
    InboundNego: Display,
    OutboundNego: Display
{
    fn fmt(
        &self,
        f: &mut Formatter
    ) -> Result<(), std::fmt::Error> {
        match self {
            FarChannelFlowsError::Xfrm { xfrm } => xfrm.fmt(f),
            FarChannelFlowsError::Socket { socket } => socket.fmt(f),
            FarChannelFlowsError::InboundNego { err } => err.fmt(f),
            FarChannelFlowsError::OutboundNego { err } => err.fmt(f)
        }
    }
}

impl Display for AcquiredResolveStaticError {
    fn fmt(
        &self,
        f: &mut Formatter
    ) -> Result<(), std::fmt::Error> {
        match self {
            AcquiredResolveStaticError::Static => {
                write!(f, "static parameter resolution only")
            }
        }
    }
}

impl Display for EmptyResolverError {
    fn fmt(
        &self,
        f: &mut Formatter
    ) -> Result<(), std::fmt::Error> {
        write!(f, "no addresses specified")
    }
}
