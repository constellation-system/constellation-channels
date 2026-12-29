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

//! Type-traits for far channels.
//!
//! This module defines a number of type traits for dealing with the
//! large number of type parameters and complex relationships that
//! occur between them in the [`channels`](crate::far::channels)
//! types.

use std::convert::Infallible;
use std::convert::TryFrom;
use std::fmt::Debug;
use std::fmt::Display;
use std::hash::Hash;
use std::io::Read;
use std::io::Write;
use std::marker::PhantomData;
use std::net::SocketAddr;

use constellation_auth::authn::AuthNedDestruct;
use constellation_auth::authn::AuthNedMap;
use constellation_auth::authn::BasicAuthNed;
use constellation_auth::authn::SessionAuthN;
use constellation_common::codec::Decoder;
use constellation_common::codec::Encoder;
use constellation_common::config::Create;
use constellation_common::config::CreateWithParam;
use constellation_common::error::ScopedError;
use constellation_common::hashid::HashAlgo;
use constellation_common::net::DatagramXfrm;
use constellation_common::net::DatagramXfrmCreate;
use constellation_common::net::Negotiator;
use constellation_common::net::NegotiatorStart;
use constellation_common::net::Receiver;
use constellation_common::net::Sender;
use constellation_common::net::Session;
use constellation_common::net::Socket;
use constellation_common::unix::UnixSocketPath;
use constellation_streams::channels::ChannelParam;
use constellation_streams::codec::DatagramCodecStream;
use constellation_streams::large_obj::LargeObjMsg;
use constellation_streams::large_obj::LargeObjMsgCodec;
use constellation_streams::large_obj::LargeObjProtoTypes;
use constellation_streams::stream::RefCellStream;
use constellation_streams::threads::types::DatagramDispatchTypes;
use constellation_streams::threads::types::DatagramMulticastPollTypes;
use constellation_streams::threads::types::DatagramSelectorPollTypes;
use constellation_streams::threads::types::LargeObjDispatchTypes;
use constellation_streams::threads::types::LargeObjMulticastPollTypes;
use constellation_streams::threads::types::LargeObjSelectorPollTypes;
use mio::event::Source;

use crate::config::CompoundFarChannelConfig;
use crate::config::CompoundFarChannelXfrmPeerAddr;
use crate::config::CompoundOutboundNegotiatorParam;
use crate::config::CompoundXfrmCreateParam;
use crate::config::FarChannelsConfig;
use crate::far::AcquiredResolveStaticError;
use crate::far::FarChannel;
use crate::far::FarChannelAcquired;
use crate::far::FarChannelAcquiredResolve;
use crate::far::FarChannelCreate;
use crate::far::FarChannelFlows;
use crate::far::FarChannelFlowsError;
use crate::far::FarChannelSocket;
use crate::far::FarChannelXfrm;
use crate::far::channels::AcquiredEntryCreateError;
use crate::far::channels::ChannelEntryCreateError;
use crate::far::channels::FarChannels;
use crate::far::channels::FarChannelsCreateError;
use crate::far::compound::CompoundAcquiredShutdownNegotiatePending;
use crate::far::compound::CompoundFarChannel;
use crate::far::compound::CompoundFarChannelAcquireError;
use crate::far::compound::CompoundFarChannelAcquireNegoError;
use crate::far::compound::CompoundFarChannelAcquireNegoPending;
use crate::far::compound::CompoundFarChannelAcquired;
use crate::far::compound::CompoundFarChannelAcquiredResolverError;
use crate::far::compound::CompoundFarChannelAddr;
use crate::far::compound::CompoundFarChannelCreateError;
use crate::far::compound::CompoundFarChannelParam;
use crate::far::compound::CompoundFarChannelShutdownAcquiredError;
use crate::far::compound::CompoundFarChannelShutdownAcquiredNegoError;
use crate::far::compound::CompoundFarChannelSocket;
use crate::far::compound::CompoundFarChannelSocketError;
use crate::far::compound::CompoundFarChannelXfrm;
use crate::far::compound::CompoundFarChannelXfrmError;
use crate::far::compound::CompoundFarChannelXfrmWrapError;
use crate::far::compound::CompoundFlow;
use crate::far::compound::CompoundInboundNegoError;
use crate::far::compound::CompoundInboundNegotiator;
use crate::far::compound::CompoundInboundNegotiatorPending;
use crate::far::compound::CompoundNegotiateError;
use crate::far::compound::CompoundNegotiatorStartError;
use crate::far::compound::CompoundOutboundNegoError;
use crate::far::compound::CompoundOutboundNegotiator;
use crate::far::compound::CompoundOutboundNegotiatorPending;
use crate::far::compound::CompoundShutdownError;
use crate::far::compound::CompoundShutdownNegotiator;
use crate::far::compound::CompoundShutdownNegotiatorPending;
use crate::far::flows::BufferedFlow;

/// Types relevant to session authentication and shutdown for
/// [`FarChannelsTypes`].
///
/// # Type Parameters
///
/// - `Flow`: Type of flows.
pub trait FlowAuthNShutdownTypes<Flow>
where
    Flow: Session + Read + Write {
    /// Type of wrapped inbound messages unrapped by message
    /// authentication.
    type Wrapper;
    /// Type of outbound messages.
    type OutMsg;
    /// Configuration object for
    /// [`Decoder`](FlowAuthNShutdownTypes::Decoder).
    type DecoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Decoder`](FlowAuthNShutdownTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// [`Decoder`] instance for
    /// [`Wrapper`](FlowAuthNShutdownTypes::Wrapper) messages.
    type Decoder: Decoder<Self::Wrapper>
        + Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        >;
    /// Configuration object for
    /// [`Encoder`](FlowAuthNShutdownTypes::Encoder).
    type EncoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Encoder`](FlowAuthNShutdownTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// [`Encoder`] instance for
    /// [`OutMsg`](FlowAuthNShutdownTypes::OutMsg) messages.
    type Encoder: Encoder<Self::OutMsg>
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        >;
    /// Configuration object for
    /// [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthConfig: Clone;
    /// Type of session principals negotiated by
    /// [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type Prin: Display;
    /// Type of socket addresses.
    type SockAddr: Clone
        + Display
        + TryFrom<Self::LocalAddr, Error = Self::ConvertError>;
    /// Type of errors that can occur converting a
    /// [`LocalAddr`](FlowAuthNShutdownTypes::LocalAddr) to a
    /// [`SockAddr`](FlowAuthNShutdownTypes::SockAddr).
    type ConvertError: Debug + Display;
    /// Type of local addresses.
    type LocalAddr: Clone + Display + From<Self::SockAddr>;
    /// Type of counterparty addresses.
    type PeerAddr: Clone + Debug + Display + Eq + Hash;
    /// Type of authenticated sessions produced by
    /// [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthNSession: Read
        + Write
        + AuthNedMap<
            Self::Prin,
            Flow,
            RefCellStream<
                DatagramCodecStream<
                    Self::OutMsg,
                    Self::Wrapper,
                    Flow,
                    Self::Encoder,
                    Self::Decoder
                >
            >,
            Self::AuthNChan
        > + Session<PeerAddr = Self::PeerAddr, LocalAddr = Self::LocalAddr>;
    /// Type of authenticated channels.
    ///
    /// These can be produced using an [`AuthNedMap`] instance.
    type AuthNChan: AuthNedDestruct<
            Self::Prin,
            RefCellStream<
                DatagramCodecStream<
                    Self::OutMsg,
                    Self::Wrapper,
                    Flow,
                    Self::Encoder,
                    Self::Decoder
                >
            >
        >;
    /// Type of pending authentication negotiations for
    /// [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthPending;
    /// Type of errors that can occur creating a
    /// [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthCreateError: Debug + Display;
    /// Type of errors that can occur starting authentication
    /// negotiations with [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during authentication
    /// negotiations with [`AuthN`](FlowAuthNShutdownTypes::AuthN).
    type AuthNegoError: Debug + Display + ScopedError;
    /// Type of session authenticators.
    type AuthN: SessionAuthN<
            Flow,
            Param = (),
            AuthNSession = Self::AuthNSession,
            Pending = Self::AuthPending,
            StartError = Self::AuthStartError,
            NegotiateError = Self::AuthNegoError
        > + CreateWithParam<
            bool,
            Config = Self::AuthConfig,
            CreateError = Self::AuthCreateError
        >;
    /// Type of parameters to
    /// [`ShutdownNego`](FlowAuthNShutdownTypes::ShutdownNego).
    type ShutdownParam: Clone + Default;
    /// Type of pending shutdown negotiations with
    /// [`ShutdownNego`](FlowAuthNShutdownTypes::ShutdownNego).
    type ShutdownPending;
    /// Type of errors that can occur starting shutdown negotiations with
    /// [`ShutdownNego`](FlowAuthNShutdownTypes::ShutdownNego).
    type ShutdownStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during shutdown negotiations with
    /// [`ShutdownNego`](FlowAuthNShutdownTypes::ShutdownNego).
    type ShutdownNegoError: Debug + Display + ScopedError;
    /// Type of [`Negotiator`] for shutdown negotiations.
    type ShutdownNego: NegotiatorStart<
            (),
            Flow,
            Param = Self::ShutdownParam,
            Pending = Self::ShutdownPending,
            StartError = Self::ShutdownStartError,
            NegotiateError = Self::ShutdownNegoError
        >;
}

/// Types relevant to session negotiation for [`FarChannelsTypes`].
///
/// # Type Parameters
///
/// - `Flow`: Type of flows.
pub trait FlowsEntryTypes<Flow>: FlowAuthNShutdownTypes<Flow> + Sized
where
    Flow: Session + Read + Write {
    /// Type of channel parameters.
    type ChannelParam: Clone
        + Display
        + Eq
        + Hash
        + ChannelParam<Self::PeerAddr>;
    /// Type of low-level sockets.
    type Sock: Source + Socket<Addr = Self::SockAddr> + Sender + Receiver;
    /// Base [`DatagramXfrm`] instance.
    type Xfrm: DatagramXfrm<
            LocalAddr = Self::LocalAddr,
            PeerAddr = Self::PeerAddr,
            Error = Self::XfrmError
        >;
    /// Type of datagram transform errors that can occur with
    /// [`Xfrm`](FlowsEntryTypes::Xfrm).
    type XfrmError: Debug + Display + ScopedError;
    /// Type of parameters for
    /// [`OutboundNego`](FlowsEntryTypes::OutboundNego).
    type OutParam;
    /// Type of pending negotiations for
    /// [`OutboundNego`](FlowsEntryTypes::OutboundNego).
    type OutPending;
    /// Type of errors that can occur starting negotiations for
    /// [`OutboundNego`](FlowsEntryTypes::OutboundNego).
    type OutStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during negotiations for
    /// [`OutboundNego`](FlowsEntryTypes::OutboundNego).
    type OutNegoError: Debug + Display + ScopedError;
    /// [`Negotiator`] instance for outbound sessions.
    type OutboundNego: Negotiator<Flow, NegotiateError = Self::OutNegoError>
        + NegotiatorStart<
            Flow,
            BufferedFlow<Self::Sock, Self::Xfrm>,
            Param = Self::OutParam,
            Pending = Self::OutPending,
            StartError = Self::OutStartError
        >;
    /// Type of parameters for
    /// [`InboundNego`](FlowsEntryTypes::InboundNego).
    type InParam;
    /// Type of pending negotiations for
    /// [`InboundNego`](FlowsEntryTypes::InboundNego).
    type InPending;
    /// Type of errors that can occur starting negotiations for
    /// [`InboundNego`](FlowsEntryTypes::InboundNego).
    type InStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during negotiations for
    /// [`InboundNego`](FlowsEntryTypes::InboundNego).
    type InNegoError: Debug + Display + ScopedError;
    /// [`Negotiator`] instance for inbound sessions.
    type InboundNego: Negotiator<Flow, NegotiateError = Self::InNegoError>
        + NegotiatorStart<
            Flow,
            BufferedFlow<Self::Sock, Self::Xfrm>,
            Param = Self::InParam,
            Pending = Self::InPending,
            StartError = Self::InStartError
        >;
}

/// Type trait for [`FarChannels`].
pub trait FarChannelsTypes: FlowsEntryTypes<Self::Flow> {
    /// Type of configuration objects for
    /// [`Channel`](FarChannelsTypes::Channel).
    type Config;
    /// Type of errors that can occur creating a
    /// [`Channel`](FarChannelsTypes::Channel)
    type CreateError: Debug + Display + ScopedError;
    /// Type of parameters for
    /// [`InnerXfrm`](FarChannelsTypes::InnerXfrm).
    type InnerXfrmCreateParam: Clone + Default;
    /// Type of innermost datagram transform.
    type InnerXfrm: DatagramXfrm<
            Error = Self::InnerXfrmError
        > + CreateWithParam<Self::InnerXfrmCreateParam,
                            Config = Self::ChannelParam,
                            CreateError = Self::InnerXfrmCreateError>;
    /// Type of errors that can occur creating a
    /// [`InnerXfrm`](FarChannelsTypes::InnerXfrm).
    type InnerXfrmCreateError: Debug + Display + ScopedError;
    /// Type of errors that can occur during datagram tranformation with
    /// [`InnerXfrm`](FarChannelsTypes::InnerXfrm).
    type InnerXfrmError: Debug + Display + ScopedError;
    /// Type of errors that can occur resolving channel parameters.
    type ResolverError: Debug + Display + ScopedError;
    /// Type of errors that can occur during channel acquisition with
    /// [`Acquired`](FarChannelsTypes::Acquired).
    type WrapError: Debug + Display + ScopedError;
    /// Type of acquired values for
    /// [`Channel`](FarChannelsTypes::Channel).
    type Acquired: FarChannelAcquired<WrapError = Self::WrapError>
        + FarChannelAcquiredResolve<
            Resolved = Self::ChannelParam,
            ResolverError = Self::ResolverError
        >;
    /// Type of flows for [`Channel`](FarChannelsTypes::Channel).
    type Flow: Session<LocalAddr = Self::LocalAddr, PeerAddr = Self::PeerAddr>
        + Read
        + Write;
    /// Type of pending acquisition negotiations.
    type AcquirePending;
    /// Type of pending shutdown negotiations for acquired values.
    type AcquireShutdownPending;
    /// Type of errors that can occur starting acquisition negotiations.
    type AcquireError: Debug + Display + ScopedError;
    /// Type of errors that can occur during acquisition negotiations.
    type AcquireNegoError: Debug + Display + ScopedError;
    /// Type of errors that can occur starting acquired value shutdown
    /// negotiations.
    type AcquireShutdownError: Debug + Display + ScopedError;
    /// Type of errors that can occur during acquired value shutdown
    /// negotiations.
    type AcquireShutdownNegoError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating
    /// [`InboundNego`](FlowsEntryTypes::InboundNego)s.
    type InboundNegoCreateError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating
    /// [`OutboundNego`](FlowsEntryTypes::OutboundNego)s.
    type OutboundNegoCreateError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating
    /// [`ShutdownNego`](FlowAuthNShutdownTypes::ShutdownNego)s.
    type ShutdownNegoCreateError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating
    /// [`Xfrm`](FlowsEntryTypes::Xfrm)s.
    type XfrmCreateError: Debug + Display + ScopedError;
    /// Type of low-level socket errors.
    type SocketError: Debug + Display + ScopedError;
    /// Type of [`FarChannel`]s.
    type Channel: FarChannel<
            Acquired = Self::Acquired,
            AcquirePending = Self::AcquirePending,
            AcquireError = Self::AcquireError,
            NegotiateError = Self::AcquireNegoError,
            ShutdownPending = Self::AcquireShutdownPending,
            ShutdownError = Self::AcquireShutdownError,
            ShutdownNegotiateError = Self::AcquireShutdownNegoError
        > + FarChannelFlows<
            Self::Xfrm,
            Self::InnerXfrm,
            Flow = Self::Flow,
            Param = Self::ChannelParam,
            InboundNego = Self::InboundNego,
            OutboundNego = Self::OutboundNego,
            ShutdownNego = Self::ShutdownNego,
            InboundNegoError = Self::InboundNegoCreateError,
            OutboundNegoError = Self::OutboundNegoCreateError,
            ShutdownNegoError = Self::ShutdownNegoCreateError
        > + FarChannelSocket<Socket = Self::Sock, SocketError = Self::SocketError>
        + FarChannelXfrm<
            Self::Xfrm,
            Self::InnerXfrm,
            XfrmError = Self::XfrmCreateError
        > + FarChannelCreate<Config = Self::Config, CreateError = Self::CreateError>;
}

/// [`FarChannelsTypes`] instance that uses [`CompoundFarChannel`]s
///
/// # Type Parameters
///
/// - `AuthN`: Type of session authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions produced by `AuthN`.
///
/// - `Unix`: Type of base [`DatagramXfrm`]s for unix sockets.
///
/// - `UDP`: Type of base [`DatagramXfrm`]s for udp sockets.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`:  Type of [`Encoder`]s for `OutMsg`s.
///
/// - `Dec`:  Type of [`Decoder`]s for `Wrapped`s.
#[derive(Debug)]
pub struct CompoundFarChannelsTypes<
    AuthN,
    AuthNChan,
    Unix,
    UDP,
    OutMsg,
    Wrapper,
    Enc,
    Dec
> where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError {
    outmsg: PhantomData<OutMsg>,
    enc: PhantomData<Enc>,
    wrapper: PhantomData<Wrapper>,
    dec: PhantomData<Dec>,
    chan: PhantomData<AuthNChan>,
    authn: PhantomData<AuthN>,
    unix: PhantomData<Unix>,
    udp: PhantomData<UDP>
}

/// A standard implementation of [`DatagramSelectorPollTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`DatagramSelectorPollTypes`] that uses
/// [`FarChannels`] with a [`FarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsDatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Types,
    Ctx
> =
    DatagramSelectorPollTypes<
        InMsg,
        OutMsg,
        Wrapper,
        MsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        Msgs,
        Recv,
        Ctx
    >;

/// A standard implementation of [`DatagramSelectorPollTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsDatagramSelectorPollTypes`]
/// that uses [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsDatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    SessAuthN,
    MsgAuth,
    Unix,
    UDP,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = FarChannelsDatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// Standard implementation for datagram-based streams using
/// [`CompoundFarChannel`]s.
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
pub type CompoundFarChannelsDatagramChan<InMsg, OutMsg, Unix, UDP, Enc, Dec> =
    RefCellStream<
        DatagramCodecStream<OutMsg, InMsg, CompoundFlow<Unix, UDP>, Enc, Dec>
    >;

/// Standard implementation for [`BasicAuthNed`]s containing
/// datagram-based streams using [`CompoundFarChannel`]s.
///
/// # Type Parameters
///
/// - `Prin`: Type of session principals.
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
pub type CompoundFarChannelsBasicAuthNedDatagramChan<
    Prin,
    InMsg,
    OutMsg,
    Unix,
    UDP,
    Enc,
    Dec
> = BasicAuthNed<
    Prin,
    CompoundFarChannelsDatagramChan<InMsg, OutMsg, Unix, UDP, Enc, Dec>
>;

/// Standard implementation for
/// [`LargeObjProto`](constellation_streams::large_obj::LargeObjProto)-based
/// streams using [`CompoundFarChannel`]s.
///
/// # Type Parameters
///
/// - `Hash`: Type of [`HashAlgo`] to use.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
pub type CompoundFarChannelsLargeObjChan<Hash, Unix, UDP> = RefCellStream<
    DatagramCodecStream<
        LargeObjMsg<<Hash as HashAlgo>::HashID>,
        LargeObjMsg<<Hash as HashAlgo>::HashID>,
        CompoundFlow<Unix, UDP>,
        LargeObjMsgCodec<Hash>,
        LargeObjMsgCodec<Hash>
    >
>;

/// Standard implementation for [`BasicAuthNed`]s containing
/// [`LargeObjProto`](constellation_streams::large_obj::LargeObjProto)-based
/// streams using [`CompoundFarChannel`]s.
///
/// # Type Parameters
///
/// - `Prin`: Type of session principals.
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
pub type CompoundFarChannelsBasicAuthNedLargeObjChan<Prin, Hash, Unix, UDP> =
    BasicAuthNed<Prin, CompoundFarChannelsLargeObjChan<Hash, Unix, UDP>>;

/// A standard implementation of [`LargeObjSelectorPollTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`LargeObjSelectorPollTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> =
    LargeObjSelectorPollTypes<
        InMsg,
        OutMsg,
        LargeObjWrapper,
        LargeObjMsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        LargeObjTypes,
        Ctx
    >;

/// A standard implementation of [`LargeObjSelectorPollTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsLargeObjSelectorPollTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    SessAuthN,
    Unix,
    UDP,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = FarChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >
    >,
    LargeObjTypes,
    Ctx
>;

/// A standard implementation of [`DatagramDispatchTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`DatagramDispatchTypes`] that uses
/// [`FarChannels`] with a [`FarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsDatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Types,
    Ctx
> =
    DatagramDispatchTypes<
        InMsg,
        OutMsg,
        Wrapper,
        MsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        Msgs,
        Recv,
        Ctx
    >;

/// A standard implementation of [`DatagramDispatchTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsDatagramDispatchTypes`]
/// that uses [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsDatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    SessAuthN,
    MsgAuth,
    Unix,
    UDP,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = FarChannelsDatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// A standard implementation of [`LargeObjDispatchTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`LargeObjDispatchTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> =
    LargeObjDispatchTypes<
        InMsg,
        OutMsg,
        LargeObjWrapper,
        LargeObjMsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        LargeObjTypes,
        Ctx
    >;

/// A standard implementation of [`LargeObjDispatchTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsLargeObjDispatchTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    SessAuthN,
    Unix,
    UDP,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = FarChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >
    >,
    LargeObjTypes,
    Ctx
>;

/// A standard implementation of [`DatagramMulticastPollTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`DatagramMulticastPollTypes`] that uses
/// [`FarChannels`] with a [`FarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsDatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Types,
    Ctx
> =
    DatagramMulticastPollTypes<
        InMsg,
        OutMsg,
        Wrapper,
        MsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        Msgs,
        Recv,
        Ctx
    >;

/// A standard implementation of [`DatagramMulticastPollTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsDatagramMulticastPollTypes`]
/// that uses [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Msgs`: Type of message outboxes.
///
/// - `Recv`: Type of message receivers.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsDatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    SessAuthN,
    MsgAuth,
    Unix,
    UDP,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = FarChannelsDatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// A standard implementation of [`LargeObjMulticastPollTypes`] using
/// [`FarChannels`].
///
/// This will construct a [`LargeObjMulticastPollTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`FarChannelsTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type FarChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> =
    LargeObjMulticastPollTypes<
        InMsg,
        OutMsg,
        LargeObjWrapper,
        LargeObjMsgAuth,
        Epochs,
        FarChannels<Types>,
        FarChannelsConfig<
            <Types as FarChannelsTypes>::Config,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthConfig,
            <Types as FarChannelsTypes>::InnerXfrmCreateParam,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::EncoderConfig,
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::DecoderConfig
        >,
        FarChannelsCreateError<
            <Types as FlowAuthNShutdownTypes<
                <Types as FarChannelsTypes>::Flow
            >>::AuthCreateError,
            <Types as FarChannelsTypes>::CreateError,
            ChannelEntryCreateError<
                <Types as FarChannelsTypes>::AcquireError,
                <Types as FarChannelsTypes>::ShutdownNegoCreateError,
                <Types as FarChannelsTypes>::AcquireNegoError,
                AcquiredEntryCreateError<
                    <Types as FarChannelsTypes>::ResolverError,
                    FarChannelFlowsError<
                        <Types as FarChannelsTypes>::SocketError,
                        <Types as FarChannelsTypes>::XfrmCreateError,
                        <Types as FarChannelsTypes>::InboundNegoCreateError,
                        <Types as FarChannelsTypes>::OutboundNegoCreateError
                    >,
                    <Types as FarChannelsTypes>::WrapError,
                    <Types as FarChannelsTypes>::InnerXfrmCreateError
                >
            >
        >,
        Resolve,
        LargeObjTypes,
        Ctx
    >;

/// A standard implementation of [`LargeObjMulticastPollTypes`] using
/// [`CompoundFarChannel`]s.
///
/// This will construct a [`FarChannelsLargeObjMulticastPollTypes`] that uses
/// [`FarChannels`] with [`CompoundFarChannelsTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `SessAuthN`: Type of session authenticators.
///
/// - `Unix`: The base [`DatagramXfrm`] for Unix sockets.
///
/// - `UDP`: The base [`DatagramXfrm`] for UDP sockets.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundFarChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    SessAuthN,
    Unix,
    UDP,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = FarChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundFarChannelsTypes<
        SessAuthN,
        AuthNChan,
        Unix,
        UDP,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsg<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::HashID
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >,
        LargeObjMsgCodec<
            <LargeObjTypes as LargeObjProtoTypes<InMsg, OutMsg>>::Hash
        >
    >,
    LargeObjTypes,
    Ctx
>;

impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec> Clone
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
    #[inline]
    fn clone(&self) -> Self {
        CompoundFarChannelsTypes {
            outmsg: self.outmsg,
            wrapper: self.wrapper,
            enc: self.enc,
            dec: self.dec,
            chan: self.chan,
            authn: self.authn,
            unix: self.unix,
            udp: self.udp
        }
    }
}

unsafe impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec> Send
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
}

unsafe impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec> Sync
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
}

impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec>
    FlowAuthNShutdownTypes<CompoundFlow<Unix, UDP>>
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
    type AuthConfig = AuthN::Config;
    type AuthCreateError = AuthN::CreateError;
    type AuthN = AuthN;
    type AuthNChan = AuthNChan;
    type AuthNSession = AuthN::AuthNSession;
    type AuthNegoError = AuthN::NegotiateError;
    type AuthPending = AuthN::Pending;
    type AuthStartError = AuthN::StartError;
    type ConvertError = Infallible;
    type Decoder = Dec;
    type DecoderConfig = <Dec as Create>::Config;
    type DecoderCreateError = <Dec as Create>::CreateError;
    type Encoder = Enc;
    type EncoderConfig = <Enc as Create>::Config;
    type EncoderCreateError = <Enc as Create>::CreateError;
    type LocalAddr = CompoundFarChannelAddr;
    type OutMsg = OutMsg;
    type PeerAddr = CompoundFarChannelXfrmPeerAddr;
    type Prin = AuthN::Prin;
    type ShutdownNego = CompoundShutdownNegotiator<Unix, UDP>;
    type ShutdownNegoError = CompoundShutdownError;
    type ShutdownParam = ();
    type ShutdownPending = CompoundShutdownNegotiatorPending<Unix, UDP>;
    type ShutdownStartError = CompoundNegotiatorStartError;
    type SockAddr = CompoundFarChannelAddr;
    type Wrapper = Wrapper;
}

impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec>
    FlowsEntryTypes<CompoundFlow<Unix, UDP>>
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
    type ChannelParam = CompoundFarChannelParam;
    type InNegoError = CompoundNegotiateError;
    type InParam = ();
    type InPending = CompoundInboundNegotiatorPending<Unix, UDP>;
    type InStartError = CompoundNegotiatorStartError;
    type InboundNego = CompoundInboundNegotiator;
    type OutNegoError = CompoundNegotiateError;
    type OutParam = CompoundOutboundNegotiatorParam;
    type OutPending = CompoundOutboundNegotiatorPending<Unix, UDP>;
    type OutStartError = CompoundNegotiatorStartError;
    type OutboundNego = CompoundOutboundNegotiator;
    type Sock = CompoundFarChannelSocket;
    type Xfrm = CompoundFarChannelXfrm<Unix, UDP>;
    type XfrmError = CompoundFarChannelXfrmWrapError<Unix::Error, UDP::Error>;
}

impl<AuthN, AuthNChan, Unix, UDP, OutMsg, Wrapper, Enc, Dec> FarChannelsTypes
    for CompoundFarChannelsTypes<
        AuthN,
        AuthNChan,
        Unix,
        UDP,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthNChan: AuthNedDestruct<
            AuthN::Prin,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >
        >,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundFlow<Unix, UDP>, Param = ()>,
    AuthN::AuthNSession: Read
        + Write
        + AuthNedMap<
            AuthN::Prin,
            CompoundFlow<Unix, UDP>,
            CompoundFarChannelsDatagramChan<
                Wrapper,
                OutMsg,
                Unix,
                UDP,
                Enc,
                Dec
            >,
            AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        >,
    AuthN::Config: Clone,
    AuthN::NegotiateError: ScopedError,
    Unix: DatagramXfrm<LocalAddr = UnixSocketPath, PeerAddr = UnixSocketPath>
        + DatagramXfrmCreate<Config = UnixSocketPath, CreateError = Infallible>,
    UDP: DatagramXfrm<LocalAddr = SocketAddr, PeerAddr = SocketAddr>
        + DatagramXfrmCreate<Config = SocketAddr, CreateError = Infallible>,
    Unix::CreateParam: Clone + Default,
    UDP::CreateParam: Clone + Default,
    Unix::Error: ScopedError,
    UDP::Error: ScopedError
{
    type AcquireError = CompoundFarChannelAcquireError;
    type AcquireNegoError = CompoundFarChannelAcquireNegoError;
    type AcquirePending = CompoundFarChannelAcquireNegoPending;
    type AcquireShutdownError = CompoundFarChannelShutdownAcquiredError;
    type AcquireShutdownNegoError = CompoundFarChannelShutdownAcquiredNegoError;
    type AcquireShutdownPending = CompoundAcquiredShutdownNegotiatePending;
    type Acquired = CompoundFarChannelAcquired;
    type Channel = CompoundFarChannel;
    type Config = CompoundFarChannelConfig;
    type CreateError = CompoundFarChannelCreateError;
    type Flow = CompoundFlow<Unix, UDP>;
    type InboundNegoCreateError = CompoundInboundNegoError;
    type InnerXfrm = CompoundFarChannelXfrm<Unix, UDP>;
    type InnerXfrmCreateParam =
        CompoundXfrmCreateParam<Unix::CreateParam, UDP::CreateParam>;
    type InnerXfrmCreateError = Infallible;
    type InnerXfrmError =
        CompoundFarChannelXfrmWrapError<Unix::Error, UDP::Error>;
    type OutboundNegoCreateError = CompoundOutboundNegoError;
    type ResolverError = CompoundFarChannelAcquiredResolverError;
    type ShutdownNegoCreateError = Infallible;
    type SocketError = CompoundFarChannelSocketError;
    type WrapError = AcquiredResolveStaticError;
    type XfrmCreateError = CompoundFarChannelXfrmError;
}
