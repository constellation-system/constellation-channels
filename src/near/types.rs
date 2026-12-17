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

//! Type-traits for near channels.
//!
//! This module defines a number of type traits for dealing with the
//! large number of type parameters and complex relationships that
//! occur between them in the [`channels`](crate::near::channels)
//! types.

use std::fmt::Debug;
use std::fmt::Display;
use std::hash::Hash;
use std::io::Read;
use std::io::Write;
use std::marker::PhantomData;

use constellation_auth::authn::AuthNed;
use constellation_auth::authn::AuthNedDestruct;
use constellation_auth::authn::AuthNedMap;
use constellation_auth::authn::BasicAuthNed;
use constellation_auth::authn::SessionAuthN;
use constellation_auth::cred::CredentialsMut;
use constellation_common::codec::Decoder;
use constellation_common::codec::Encoder;
use constellation_common::config::Create;
use constellation_common::config::CreateWithParam;
use constellation_common::error::ScopedError;
use constellation_common::net::NegotiatorStart;
use constellation_common::net::Session;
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

#[cfg(feature = "tls")]
use crate::config::NearChannelsConfig;
#[cfg(feature = "tls")]
use crate::config::tls::TLSLoadClient;
use crate::config::tls::TLSLoadServer;
use crate::near::NearChannel;
use crate::near::NearChannelCreate;
use crate::near::NearChannelCreateWithEndpoint;
use crate::near::NearConnector;
use crate::near::channels::DuplexValue;
use crate::near::channels::NearChannels;
use crate::near::channels::NearChannelsCreateError;
use crate::near::compound::CompoundNearAcceptor;
use crate::near::compound::CompoundNearAcceptorNegotiateError;
use crate::near::compound::CompoundNearAcceptorNegotiatePending;
use crate::near::compound::CompoundNearAcceptorShutdownNegotiator;
use crate::near::compound::CompoundNearAcceptorShutdownValue;
use crate::near::compound::CompoundNearAcceptorStartError;
use crate::near::compound::CompoundNearAcceptorState;
use crate::near::compound::CompoundNearClientConn;
use crate::near::compound::CompoundNearConcreteAddr;
use crate::near::compound::CompoundNearConnector;
use crate::near::compound::CompoundNearConnectorNegotiateError;
use crate::near::compound::CompoundNearConnectorNegotiatePending;
use crate::near::compound::CompoundNearConnectorShutdownNegotiator;
use crate::near::compound::CompoundNearConnectorShutdownValue;
use crate::near::compound::CompoundNearConnectorStartError;
use crate::near::compound::CompoundNearConnectorState;
use crate::near::compound::CompoundNearNameAddr;
use crate::near::compound::CompoundNearServerConn;
use crate::near::compound::CompoundNearShutdownNegotiatorPending;
use crate::near::compound::CompoundNegotiatorStartError;
use crate::near::compound::CompoundShutdownError;

/// Type trait for a session negotiations in a single direction.
///
/// This type trait defines the types for both incoming and outgoing
/// sessions.
pub trait NearSessionNegoTypes {
    /// Type of wrapped inbound messages.
    ///
    /// These will be unwrapped by message authentication.
    type Wrapper;
    /// Type of outbound messages.
    type OutMsg;
    /// Configuration object for [`Decoder`](NearSessionNegoTypes::Decoder).
    type DecoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Decoder`](NearSessionNegoTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// [`Decoder`] instance for
    /// [`Wrapper`](NearSessionNegoTypes::Wrapper) messages.
    type Decoder: Decoder<Self::Wrapper>
        + Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        >;
    /// Configuration object for [`Encoder`](NearSessionNegoTypes::Encoder).
    type EncoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Encoder`](NearSessionNegoTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// [`Encoder`] instance for
    /// [`OutMsg`](NearSessionNegoTypes::OutMsg) messages.
    type Encoder: Encoder<Self::OutMsg>
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        >;
    /// Type of session principals.
    type Prin: Clone + Debug + Display + Eq + Hash;
    /// Configuration object for [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthNConfig: Clone;
    /// Pending session negotations for
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthNPending;
    /// Type of authenticated session produced by
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthNSession: Read
        + Write
        + AuthNed<Self::Prin>
        + Session<PeerAddr = Self::Endpoint>;
    /// Type of session authenticator.
    type AuthN: CreateWithParam<
            bool,
            Config = Self::AuthNConfig,
            CreateError = Self::AuthCreateError
        > + SessionAuthN<
            Self::Conn,
            Param = (),
            Pending = Self::AuthNPending,
            AuthNSession = Self::AuthNSession,
            StartError = Self::AuthStartError,
            NegotiateError = Self::AuthNegoError
        >;
    /// Errors that can occur creating an
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthCreateError: Debug + Display;
    /// Errors that can occur starting session negotiations with
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthStartError: Debug + Display + ScopedError;
    /// Errors that can occur during session negotiations with
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthNegoError: Debug + Display + ScopedError;
    /// Type endpoint addresses.
    type Endpoint: Clone + Debug + Display + Eq + Hash + Sized;
    /// Type of sessions.
    type Conn: CredentialsMut
        + Read
        + Write
        + Debug
        + Sized
        + Source
        + Session<PeerAddr = Self::Endpoint>;
    /// Type of session negotiation states.
    type ConnState;
    /// Type of pending negotiation.
    type ConnPending;
    /// Type of shutdown parameters.
    type ShutdownParam;
    /// Type of pending shutdown negotiations.
    type ShutdownPending;
    /// Type of values produced by shutdown.
    type ShutdownValue: Source;
    /// Type of errors that can occur during shutdown negotiations.
    type ShutdownNegoError: Debug + Display + ScopedError;
    /// Type of errors that can occur starting shutdown negotiations.
    type ShutdownStartError: Debug + Display + ScopedError;
    /// Type of shutdown negotiators.
    type ShutdownNego: NegotiatorStart<
            Self::ShutdownValue,
            Self::Conn,
            Param = Self::ShutdownParam,
            Pending = Self::ShutdownPending,
            StartError = Self::ShutdownStartError,
            NegotiateError = Self::ShutdownNegoError
        >;
    /// Type of channels.
    type Channel: NearChannel<
            Conn = Self::Conn,
            Endpoint = Self::Endpoint,
            State = Self::ConnState,
            Pending = Self::ConnPending,
            ShutdownValue = Self::ShutdownValue,
            ShutdownNego = Self::ShutdownNego,
            StartError = Self::SessionStartError,
            NegotiateError = Self::SessionNegoError
        >;
    /// Type of errors that can occur starting session negotiations.
    type SessionStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during session negotiations.
    type SessionNegoError: Debug + Display + ScopedError;
}

/// Type trait for session negotiations for both directions.
pub trait NearDuplexNegoTypes {
    /// Type of wrapped inbound messages.
    ///
    /// These will be unwrapped by message authentication.
    type Wrapper;
    /// Type of outbound messages.
    type OutMsg;
    /// Type of session principals.
    type Prin: Clone + Debug + Display + Eq + Hash;
    /// Configuration object for [`Decoder`](NearSessionNegoTypes::Decoder).
    type DecoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Decoder`](NearSessionNegoTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// [`Decoder`] instance for
    /// [`Wrapper`](NearSessionNegoTypes::Wrapper) messages.
    type Decoder: Decoder<Self::Wrapper>
        + Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        >;
    /// Configuration object for [`Encoder`](NearSessionNegoTypes::Encoder).
    type EncoderConfig: Clone + Default;
    /// Type of errors that can occur creating a
    /// [`Encoder`](NearSessionNegoTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// [`Encoder`] instance for
    /// [`OutMsg`](NearSessionNegoTypes::OutMsg) messages.
    type Encoder: Encoder<Self::OutMsg>
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        >;
    /// Type of authenticated session produced by
    /// [`AuthN`](NearSessionNegoTypes::AuthN).
    type AuthNChan: AuthNedDestruct<
            Self::Prin,
            RefCellStream<
                DatagramCodecStream<
                    Self::OutMsg,
                    Self::Wrapper,
                    DuplexValue<Self::InConn, Self::OutConn>,
                    Self::Encoder,
                    Self::Decoder
                >
            >
        >;
    /// Type of endpoint addresses for inbound sessions.
    type InEndpoint: Clone + Debug + Display + Eq + Hash + Sized;
    /// Type of configuration objects for
    /// [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InConfig;
    /// Type of configuration objects for
    /// [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthNConfig: Clone;
    /// Type of pending session negotiations for
    /// [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthNPending;
    /// Type of inbound sessions produced by
    /// [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthNSession: Read
        + Write
        + Session<PeerAddr = Self::InEndpoint>
        + AuthNedMap<
            Self::Prin,
            Self::InConn,
            RefCellStream<
                DatagramCodecStream<
                    Self::OutMsg,
                    Self::Wrapper,
                    DuplexValue<Self::InConn, Self::OutConn>,
                    Self::Encoder,
                    Self::Decoder
                >
            >,
            Self::AuthNChan
        >;
    /// Type of session authenticators for inbound sessions.
    type InAuthN: CreateWithParam<
            bool,
            Config = Self::InAuthNConfig,
            CreateError = Self::InAuthCreateError
        > + SessionAuthN<
            Self::InConn,
            Param = (),
            Pending = Self::InAuthNPending,
            AuthNSession = Self::InAuthNSession,
            StartError = Self::InAuthStartError,
            NegotiateError = Self::InAuthNegoError
        >;
    /// Type of errors that can occur creating a
    /// [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthCreateError: Debug + Display;
    /// Type of errors that can occur starting session negotiations
    /// for [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during session negotiations
    /// for [`InAuthN`](NearDuplexNegoTypes::InAuthN).
    type InAuthNegoError: Debug + Display + ScopedError;
    /// Type of inbound sessions.
    type InConn: CredentialsMut
        + Read
        + Write
        + Debug
        + Sized
        + Source
        + Session<PeerAddr = Self::InEndpoint>;
    /// Type of inbound session negotiation state.
    type InConnState;
    /// Type of inbound pending session negotiations.
    type InConnPending;
    /// Type of shutdown parameters for inbound sessions.
    type InShutdownParam;
    /// Type of pending shutdown negotiations for inbound sessions.
    type InShutdownPending;
    /// Type of values produced by shutdown negotiations for inbound
    /// sessions.
    type InShutdownValue: Source;
    /// Type of errors that can occur during shutdown negotiations for
    /// inbound sessions.
    type InShutdownNegoError: Debug + Display + ScopedError;
    /// Type of errors that can occur starting shutdown negotiations
    /// for inbound sessions.
    type InShutdownStartError: Debug + Display + ScopedError;
    /// Type of shutdown negotiators for inbound sessions.
    type InShutdownNego: NegotiatorStart<
            Self::InShutdownValue,
            Self::InConn,
            Param = Self::InShutdownParam,
            Pending = Self::InShutdownPending,
            StartError = Self::InShutdownStartError,
            NegotiateError = Self::InShutdownNegoError
        >;
    /// Type of inbound channels.
    type InChannel: NearChannel<
            Conn = Self::InConn,
            Endpoint = Self::InEndpoint,
            State = Self::InConnState,
            Pending = Self::InConnPending,
            ShutdownValue = Self::InShutdownValue,
            ShutdownNego = Self::InShutdownNego,
            StartError = Self::InSessionStartError,
            NegotiateError = Self::InSessionNegoError
        > + NearChannelCreate<
            Config = Self::InConfig,
            CreateError = Self::InChannelCreateError
        > + Source;
    /// Type of errors that can occur creating
    /// [`InChannel`](NearDuplexNegoTypes::InChannel).
    type InChannelCreateError: Debug + Display;
    /// Type of errors that can occur starting inbound session negotiations.
    type InSessionStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during inbound session negotiations.
    type InSessionNegoError: Debug + Display + ScopedError;
    /// Inbound session types.
    type Inbound: NearSessionNegoTypes<
            Prin = Self::Prin,
            OutMsg = Self::OutMsg,
            Wrapper = Self::Wrapper,
            DecoderConfig = Self::DecoderConfig,
            DecoderCreateError = Self::DecoderCreateError,
            Decoder = Self::Decoder,
            EncoderConfig = Self::EncoderConfig,
            EncoderCreateError = Self::EncoderCreateError,
            Encoder = Self::Encoder,
            AuthNPending = Self::InAuthNPending,
            AuthNSession = Self::InAuthNSession,
            AuthN = Self::InAuthN,
            AuthStartError = Self::InAuthStartError,
            AuthNegoError = Self::InAuthNegoError,
            Endpoint = Self::InEndpoint,
            Conn = Self::InConn,
            ConnState = Self::InConnState,
            ConnPending = Self::InConnPending,
            ShutdownParam = Self::InShutdownParam,
            ShutdownPending = Self::InShutdownPending,
            ShutdownValue = Self::InShutdownValue,
            ShutdownNegoError = Self::InShutdownNegoError,
            ShutdownStartError = Self::InShutdownStartError,
            ShutdownNego = Self::InShutdownNego,
            Channel = Self::InChannel,
            SessionStartError = Self::InSessionStartError,
            SessionNegoError = Self::InSessionNegoError
        >;
    /// Type of endpoint addresses for outbound sessions.
    type OutEndpoint: Clone
        + Debug
        + Display
        + Eq
        + Hash
        + Sized
        + From<Self::InEndpoint>;
    /// Type of configuration objects for
    /// [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthNConfig: Clone;
    /// Type of pending session negotiations for
    /// [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthNPending;
    /// Type of inbound sessions produced by
    /// [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthNSession: Read
        + Write
        + Session<PeerAddr = Self::OutEndpoint>
        + AuthNedMap<
            Self::Prin,
            Self::OutConn,
            RefCellStream<
                DatagramCodecStream<
                    Self::OutMsg,
                    Self::Wrapper,
                    DuplexValue<Self::InConn, Self::OutConn>,
                    Self::Encoder,
                    Self::Decoder
                >
            >,
            Self::AuthNChan
        >;
    /// Type of session authenticators for outbound sessions.
    type OutAuthN: CreateWithParam<
            bool,
            Config = Self::OutAuthNConfig,
            CreateError = Self::OutAuthCreateError
        > + SessionAuthN<
            Self::OutConn,
            Param = (),
            Pending = Self::OutAuthNPending,
            AuthNSession = Self::OutAuthNSession,
            StartError = Self::OutAuthStartError,
            NegotiateError = Self::OutAuthNegoError
        >;
    /// Type of errors that can occur creating a
    /// [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthCreateError: Debug + Display;
    /// Type of errors that can occur starting session negotiations
    /// for [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during session negotiations
    /// for [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutAuthNegoError: Debug + Display + ScopedError;
    /// Type of configuration objects for
    /// [`OutAuthN`](NearDuplexNegoTypes::OutAuthN).
    type OutConfig: Clone;
    /// Type of inbound sessions.
    type OutConn: CredentialsMut
        + Read
        + Write
        + Debug
        + Sized
        + Source
        + Session<PeerAddr = Self::OutEndpoint>;
    /// Type of outbound session negotiation state.
    type OutConnState;
    /// Type of outbound pending session negotiations.
    type OutConnPending;
    /// Type of shutdown parameters for outbound sessions.
    type OutShutdownParam;
    /// Type of pending shutdown negotiations for outbound sessions.
    type OutShutdownPending;
    /// Type of values produced by shutdown negotiations for outbound
    /// sessions.
    type OutShutdownValue: Source;
    /// Type of errors that can occur during inbound session negotiations.
    type OutShutdownNegoError: Debug + Display + ScopedError;
    /// Type of errors that can occur starting inbound session negotiations.
    type OutShutdownStartError: Debug + Display + ScopedError;
    /// Type of shutdown negotiators for outbound sessions.
    type OutShutdownNego: NegotiatorStart<
            Self::OutShutdownValue,
            Self::OutConn,
            Param = Self::OutShutdownParam,
            Pending = Self::OutShutdownPending,
            StartError = Self::OutShutdownStartError,
            NegotiateError = Self::OutShutdownNegoError
        >;
    /// Type of channel parameters for outbound sessions.
    type OutParam: Clone;
    /// Type of outbound channels.
    type OutChannel: NearConnector
        + NearChannelCreateWithEndpoint<
            Conn = Self::OutConn,
            Endpoint = Self::OutEndpoint,
            State = Self::OutConnState,
            Pending = Self::OutConnPending,
            Config = Self::OutConfig,
            Param = Self::OutParam,
            EndpointConfig = Self::OutEndpoint,
            CreateError = Self::OutCreateError,
            ShutdownValue = Self::OutShutdownValue,
            ShutdownNego = Self::OutShutdownNego,
            StartError = Self::OutSessionStartError,
            NegotiateError = Self::OutSessionNegoError
        >;
    /// Type of errors that can occur creating
    /// [`OutChannel`](NearDuplexNegoTypes::OutChannel).
    type OutCreateError: Debug + Display + ScopedError;
    /// Type of errors that can occur starting outbound session negotiations.
    type OutSessionStartError: Debug + Display + ScopedError;
    /// Type of errors that can occur during outbound session negotiations.
    type OutSessionNegoError: Debug + Display + ScopedError;
    /// Outbound session types.
    type Outbound: NearSessionNegoTypes<
            Prin = Self::Prin,
            OutMsg = Self::OutMsg,
            Wrapper = Self::Wrapper,
            DecoderConfig = Self::DecoderConfig,
            DecoderCreateError = Self::DecoderCreateError,
            Decoder = Self::Decoder,
            EncoderConfig = Self::EncoderConfig,
            EncoderCreateError = Self::EncoderCreateError,
            Encoder = Self::Encoder,
            AuthNPending = Self::OutAuthNPending,
            AuthNSession = Self::OutAuthNSession,
            AuthN = Self::OutAuthN,
            AuthStartError = Self::OutAuthStartError,
            AuthNegoError = Self::OutAuthNegoError,
            Endpoint = Self::OutEndpoint,
            Conn = Self::OutConn,
            ConnState = Self::OutConnState,
            ConnPending = Self::OutConnPending,
            ShutdownParam = Self::OutShutdownParam,
            ShutdownPending = Self::OutShutdownPending,
            ShutdownValue = Self::OutShutdownValue,
            ShutdownNegoError = Self::OutShutdownNegoError,
            ShutdownStartError = Self::OutShutdownStartError,
            ShutdownNego = Self::OutShutdownNego,
            Channel = Self::OutChannel,
            SessionStartError = Self::OutSessionStartError,
            SessionNegoError = Self::OutSessionNegoError
        >;
}

/// A standard [`NearDuplexNegoTypes`] object, created from two
/// [`NearSessionNegoTypes`] instances.
///
/// Given the structure of [`NearDuplexNegoTypes`], all other instances
/// should just be type aliases of this one.
///
/// # Type Parameters
///
/// - `In`: The types for the inbound direction.
///
/// - `Out`: The types for the outbound direction.
///
/// - `AuthNChan`: Type of authenticated channels.
#[derive(Clone, Default)]
pub struct SimpleNearDuplexNegoTypes<In, Out, AuthNChan>
where
    In: NearSessionNegoTypes,
    Out: NearSessionNegoTypes<
            Prin = In::Prin,
            Wrapper = In::Wrapper,
            OutMsg = In::OutMsg,
            DecoderConfig = In::DecoderConfig,
            DecoderCreateError = In::DecoderCreateError,
            Decoder = In::Decoder,
            EncoderConfig = In::EncoderConfig,
            EncoderCreateError = In::EncoderCreateError,
            Encoder = In::Encoder
        >,
    AuthNChan: AuthNedDestruct<
            In::Prin,
            RefCellStream<
                DatagramCodecStream<
                    In::OutMsg,
                    In::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    In::Encoder,
                    Out::Decoder
                >
            >
        >,
    Out::Endpoint: From<In::Endpoint>,
    In::Channel: NearChannelCreate + Source,
    Out::Channel: NearConnector
        + NearChannelCreateWithEndpoint<EndpointConfig = Out::Endpoint>,
    In::AuthNSession: Read
        + Write
        + Session<PeerAddr = In::Endpoint>
        + AuthNedMap<
            In::Prin,
            In::Conn,
            RefCellStream<
                DatagramCodecStream<
                    In::OutMsg,
                    In::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    In::Encoder,
                    In::Decoder
                >
            >,
            AuthNChan
        >,
    Out::AuthNSession: Read
        + Write
        + Session<PeerAddr = Out::Endpoint>
        + AuthNedMap<
            Out::Prin,
            Out::Conn,
            RefCellStream<
                DatagramCodecStream<
                    Out::OutMsg,
                    Out::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    Out::Encoder,
                    Out::Decoder
                >
            >,
            AuthNChan
        >,
    <Out::Channel as NearChannelCreateWithEndpoint>::Config: Clone,
    <Out::Channel as NearChannelCreateWithEndpoint>::Param: Clone + Debug {
    authn_chan: PhantomData<AuthNChan>,
    intypes: PhantomData<In>,
    outypes: PhantomData<Out>
}

/// A standard [`NearSessionNegoTypes`] object for [`CompoundNearAcceptor`]s.
///
/// This will construct a [`NearSessionNegoTypes`] implemnetation for
/// any [`SessionAuthN`] satisfying the relatively simple type
/// constraints.  All other [`NearSessionNegoTypes`] instances based
/// around [`CompoundNearAcceptor`]s should be type aliases of this.
///
/// # Type Parameters
///
/// - `AuthN`: Type of session authenticators.
///
/// - `TLS`: Type of TLS configurations.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s.
///
/// - `Dec`: Type of [`Decoder`]s.
pub struct CompoundAcceptorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearServerConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadServer {
    outmsg: PhantomData<OutMsg>,
    enc: PhantomData<Enc>,
    wrapper: PhantomData<Wrapper>,
    dec: PhantomData<Dec>,
    tls: PhantomData<TLS>,
    authn: PhantomData<AuthN>
}

/// A standard [`NearSessionNegoTypes`] object for [`CompoundNearConnector`]s.
///
/// This will construct a [`NearSessionNegoTypes`] implemnetation for
/// any [`SessionAuthN`] satisfying the relatively simple type
/// constraints.  All other [`NearSessionNegoTypes`] instances based
/// around [`CompoundNearConnector`]s should be type aliases of this.
///
/// # Type Parameters
///
/// - `AuthN`: Type of session authenticators.
///
/// - `TLS`: Type of TLS configurations.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s.
///
/// - `Dec`: Type of [`Decoder`]s.
#[derive(Default)]
pub struct CompoundConnectorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearClientConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadClient {
    outmsg: PhantomData<OutMsg>,
    enc: PhantomData<Enc>,
    wrapper: PhantomData<Wrapper>,
    dec: PhantomData<Dec>,
    tls: PhantomData<TLS>,
    authn: PhantomData<AuthN>
}

/// A standard [`NearSessionNegoTypes`] object for
/// [`CompoundNearAcceptor`]s and [`CompoundNearConnector`]s.
///
/// This will construct a [`NearDuplexNegoTypes`] implemnetation for
/// any [`SessionAuthN`] satisfying the relatively simple type
/// constraints.  All other [`NearDuplexNegoTypes`] instances based
/// around [`CompoundNearAcceptor`]s and [`CompoundNearConnector`]s
/// should be type aliases of this.
///
/// # Type Parameters
///
/// - `InAuthN`: Type of inbound session authenticators.
///
/// - `OutAuthN`: Type of outbound session authenticators.
///
/// - `AuthNChan`: Type of authenticated channels.
///
/// - `InTLS`: Type of inbound TLS configurations.
///
/// - `OutTLS`: Type of outbound TLS configurations.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Wrapper`: Type of wrapped inbound messages.
///
/// - `Enc`: Type of [`Encoder`]s.
///
/// - `Dec`: Type of [`Decoder`]s.
pub type CompoundNearDuplexNegoTypes<
    InAuthN,
    OutAuthN,
    AuthNChan,
    InTLS,
    OutTLS,
    OutMsg,
    Wrapper,
    Enc,
    Dec
> = SimpleNearDuplexNegoTypes<
    CompoundAcceptorNegoTypes<InAuthN, InTLS, OutMsg, Wrapper, Enc, Dec>,
    CompoundConnectorNegoTypes<OutAuthN, OutTLS, OutMsg, Wrapper, Enc, Dec>,
    AuthNChan
>;

/// A standard implementation of [`DatagramSelectorPollTypes`] using
/// [`NearChannels`].
///
/// This will construct a [`DatagramSelectorPollTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`] instance.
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
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsDatagramSelectorPollTypes<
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
> = DatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    Msgs,
    Recv,
    Ctx
>;

/// A standard implementation of [`DatagramSelectorPollTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsDatagramSelectorPollTypes`]
/// that uses [`NearChannels`] with [`CompoundNearDuplexNegoTypes`].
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
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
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
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsDatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = NearChannelsDatagramSelectorPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// Standard implementation for datagram-based streams using
/// [`compound`](crate::near::compound) channels.
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `Enc`: Type of [`Encoder`]s for outbound messages.
///
/// - `Dec`: Type of [`Decoder`]s for inbound messages.
pub type CompoundNearChannelsDatagramChan<InMsg, OutMsg, Enc, Dec> =
    RefCellStream<
        DatagramCodecStream<
            OutMsg,
            InMsg,
            DuplexValue<CompoundNearServerConn, CompoundNearClientConn>,
            Enc,
            Dec
        >
    >;

/// Standard implementation for [`BasicAuthNed`]s containing
/// datagram-based streams using [`compound`](crate::near::compound)
/// channels.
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
pub type CompoundNearChannelsBasicAuthNedDatagramChan<
    Prin,
    InMsg,
    OutMsg,
    Enc,
    Dec
> = BasicAuthNed<
    Prin,
    CompoundNearChannelsDatagramChan<InMsg, OutMsg, Enc, Dec>
>;

/// Standard implementation for [`BasicAuthNed`]s containing
/// [`LargeObjProto`](constellation_streams::large_obj::LargeObjProto)-based
/// streams using [`compound`](crate::near::compound) channels.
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
pub type CompoundNearChannelsBasicAuthNedLargeObjChan<Prin, Hash, HashID> =
    BasicAuthNed<
        Prin,
        RefCellStream<
            DatagramCodecStream<
                LargeObjMsg<HashID>,
                LargeObjMsg<HashID>,
                DuplexValue<CompoundNearServerConn, CompoundNearClientConn>,
                LargeObjMsgCodec<Hash>,
                LargeObjMsgCodec<Hash>
            >
        >
    >;

/// A standard implementation of [`LargeObjSelectorPollTypes`] using
/// [`NearChannels`].
///
/// This will construct a [`LargeObjSelectorPollTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> = LargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    LargeObjTypes,
    Ctx
>;

/// A standard implementation of [`LargeObjSelectorPollTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsLargeObjSelectorPollTypes`] that uses
/// [`NearChannels`] with a [`CompoundNearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = NearChannelsLargeObjSelectorPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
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
/// [`NearChannels`].
///
/// This will construct a [`DatagramDispatchTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`].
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
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsDatagramDispatchTypes<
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
> = DatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    Msgs,
    Recv,
    Ctx
>;

/// A standard implementation of [`DatagramDispatchTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsDatagramDispatchTypes`] that
/// uses [`NearChannels`] with a [`CompoundNearDuplexNegoTypes`].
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
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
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
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsDatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = NearChannelsDatagramDispatchTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// A standard implementation of [`LargeObjDispatchTypes`] using
/// [`NearChannels`].
///
/// This will construct a [`LargeObjDispatchTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> = LargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    LargeObjTypes,
    Ctx
>;

/// A standard implementation of [`LargeObjDispatchTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsLargeObjDispatchTypes`] that uses
/// [`NearChannels`] with a [`CompoundNearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = NearChannelsLargeObjDispatchTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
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
/// [`NearChannels`].
///
/// This will construct a [`DatagramMulticastPollTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`].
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
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsDatagramMulticastPollTypes<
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
> = DatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    Msgs,
    Recv,
    Ctx
>;

/// A standard implementation of [`DatagramMulticastPollTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsDatagramMulticastPollTypes`]
/// that uses [`NearChannels`] with a [`CompoundNearDuplexNegoTypes`].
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
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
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
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsDatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    Enc,
    Dec,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    Ctx
> = NearChannelsDatagramMulticastPollTypes<
    InMsg,
    OutMsg,
    Wrapper,
    MsgAuth,
    Epochs,
    Resolve,
    Msgs,
    Recv,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
        OutMsg,
        Wrapper,
        Enc,
        Dec
    >,
    Ctx
>;

/// A standard implementation of [`LargeObjMulticastPollTypes`] using
/// [`NearChannels`].
///
/// This will construct a [`LargeObjMulticastPollTypes`] that uses
/// [`NearChannels`] with a [`NearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `Types`: [`NearDuplexNegoTypes`] type trait instance.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type NearChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    Types,
    LargeObjTypes,
    Ctx
> = LargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    NearChannels<Types>,
    NearChannelsConfig<
        <Types as NearDuplexNegoTypes>::InConfig,
        <Types as NearDuplexNegoTypes>::OutConfig,
        <Types as NearDuplexNegoTypes>::InAuthNConfig,
        <Types as NearDuplexNegoTypes>::OutAuthNConfig,
        <Types as NearDuplexNegoTypes>::EncoderConfig,
        <Types as NearDuplexNegoTypes>::DecoderConfig
    >,
    NearChannelsCreateError<
        <Types as NearDuplexNegoTypes>::InAuthCreateError,
        <Types as NearDuplexNegoTypes>::OutAuthCreateError,
        <Types as NearDuplexNegoTypes>::InChannelCreateError
    >,
    Resolve,
    LargeObjTypes,
    Ctx
>;

/// A standard implementation of
/// [`NearChannelsLargeObjMulticastPollTypes`] using
/// [`compound`](crate::near::compound) [`NearChannels`].
///
/// This will construct a [`NearChannelsLargeObjMulticastPollTypes`] that uses
/// [`NearChannels`] with a [`CompoundNearDuplexNegoTypes`].
///
/// # Type Parameters
///
/// - `InMsg`: Type of inbound messages.
///
/// - `OutMsg`: Type of outbound messages.
///
/// - `LargeObjWrapper`: Type of wrapped inbound large object protocol
///   messages.
///
/// - `LargeObjMsgAuth`: Type of large object protocol message
///   authenticators.
///
/// - `AuthNChan`: Type of authenticated sessions.
///
/// - `InSessAuthN`: Type of inbound session authenticators.
///
/// - `InTLS`: Type of TLS configuration for inbound sessions.
///
/// - `OutSessAuthN`: Type of outbound session authenticators.
///
/// - `OutTLS`: Type of TLS configuration for outbound sessions.
///
/// - `MsgAuth`: Type of message authenticators.
///
/// - `Epochs`: Type of ID generators for epochs.
///
/// - `Resolve`: Type of resolvers.
///
/// - `LargeObjTypes`: [`LargeObjProtoTypes`] type trait instance.
///
/// - `Ctx`: Type of contexts.
pub type CompoundNearChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    AuthNChan,
    InSessAuthN,
    InTLS,
    OutSessAuthN,
    OutTLS,
    Epochs,
    Resolve,
    LargeObjTypes,
    Ctx
> = NearChannelsLargeObjMulticastPollTypes<
    InMsg,
    OutMsg,
    LargeObjWrapper,
    LargeObjMsgAuth,
    Epochs,
    Resolve,
    CompoundNearDuplexNegoTypes<
        InSessAuthN,
        OutSessAuthN,
        AuthNChan,
        InTLS,
        OutTLS,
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

impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Clone
    for CompoundAcceptorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearServerConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadServer
{
    #[inline]
    fn clone(&self) -> Self {
        CompoundAcceptorNegoTypes {
            outmsg: self.outmsg,
            enc: self.enc,
            wrapper: self.wrapper,
            dec: self.dec,
            authn: self.authn,
            tls: self.tls
        }
    }
}

unsafe impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Send
    for CompoundAcceptorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearServerConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadServer
{
}

unsafe impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Sync
    for CompoundAcceptorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearServerConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadServer
{
}

impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Clone
    for CompoundConnectorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearClientConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadClient
{
    #[inline]
    fn clone(&self) -> Self {
        CompoundConnectorNegoTypes {
            outmsg: self.outmsg,
            enc: self.enc,
            wrapper: self.wrapper,
            dec: self.dec,
            authn: self.authn,
            tls: self.tls
        }
    }
}

unsafe impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Send
    for CompoundConnectorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearClientConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadClient
{
}

unsafe impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> Sync
    for CompoundConnectorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearClientConn, Param = ()>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadClient
{
}

impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> NearSessionNegoTypes
    for CompoundAcceptorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearServerConn, Param = ()>,
    AuthN::Config: Clone,
    AuthN::AuthNSession: Read
        + Write
        + AuthNed<AuthN::Prin>
        + Session<PeerAddr = CompoundNearConcreteAddr>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadServer
{
    type AuthCreateError = AuthN::CreateError;
    type AuthN = AuthN;
    type AuthNConfig = AuthN::Config;
    type AuthNPending = AuthN::Pending;
    type AuthNSession = AuthN::AuthNSession;
    type AuthNegoError = AuthN::NegotiateError;
    type AuthStartError = AuthN::StartError;
    type Channel = CompoundNearAcceptor<TLS>;
    type Conn = CompoundNearServerConn;
    type ConnPending = CompoundNearAcceptorNegotiatePending;
    type ConnState = CompoundNearAcceptorState;
    type Decoder = Dec;
    type DecoderConfig = <Dec as Create>::Config;
    type DecoderCreateError = <Dec as Create>::CreateError;
    type Encoder = Enc;
    type EncoderConfig = <Enc as Create>::Config;
    type EncoderCreateError = <Enc as Create>::CreateError;
    type Endpoint = CompoundNearConcreteAddr;
    type OutMsg = OutMsg;
    type Prin = AuthN::Prin;
    type SessionNegoError = CompoundNearAcceptorNegotiateError;
    type SessionStartError = CompoundNearAcceptorStartError;
    type ShutdownNego = CompoundNearAcceptorShutdownNegotiator;
    type ShutdownNegoError = CompoundShutdownError;
    type ShutdownParam = ();
    type ShutdownPending =
        CompoundNearShutdownNegotiatorPending<CompoundNearServerConn>;
    type ShutdownStartError = CompoundNegotiatorStartError;
    type ShutdownValue = CompoundNearAcceptorShutdownValue;
    type Wrapper = Wrapper;
}

impl<AuthN, TLS, OutMsg, Wrapper, Enc, Dec> NearSessionNegoTypes
    for CompoundConnectorNegoTypes<AuthN, TLS, OutMsg, Wrapper, Enc, Dec>
where
    Dec: Decoder<Wrapper> + Create,
    Dec::Config: Clone + Default,
    Dec::CreateError: Debug + Display + ScopedError,
    Enc: Encoder<OutMsg> + Create,
    Enc::Config: Clone + Default,
    Enc::CreateError: Debug + Display + ScopedError,
    AuthN: CreateWithParam<bool>
        + SessionAuthN<CompoundNearClientConn, Param = ()>,
    AuthN::Config: Clone,
    AuthN::AuthNSession: Read
        + Write
        + AuthNed<AuthN::Prin>
        + Session<PeerAddr = CompoundNearNameAddr>,
    AuthN::NegotiateError: ScopedError,
    TLS: Clone + Debug + TLSLoadClient
{
    type AuthCreateError = AuthN::CreateError;
    type AuthN = AuthN;
    type AuthNConfig = <AuthN as CreateWithParam<bool>>::Config;
    type AuthNPending = AuthN::Pending;
    type AuthNSession = AuthN::AuthNSession;
    type AuthNegoError = AuthN::NegotiateError;
    type AuthStartError = AuthN::StartError;
    type Channel = CompoundNearConnector<TLS>;
    type Conn = CompoundNearClientConn;
    type ConnPending = CompoundNearConnectorNegotiatePending;
    type ConnState = CompoundNearConnectorState;
    type Decoder = Dec;
    type DecoderConfig = <Dec as Create>::Config;
    type DecoderCreateError = <Dec as Create>::CreateError;
    type Encoder = Enc;
    type EncoderConfig = <Enc as Create>::Config;
    type EncoderCreateError = <Enc as Create>::CreateError;
    type Endpoint = CompoundNearNameAddr;
    type OutMsg = OutMsg;
    type Prin = AuthN::Prin;
    type SessionNegoError = CompoundNearConnectorNegotiateError;
    type SessionStartError = CompoundNearConnectorStartError;
    type ShutdownNego = CompoundNearConnectorShutdownNegotiator;
    type ShutdownNegoError = CompoundShutdownError;
    type ShutdownParam = ();
    type ShutdownPending =
        CompoundNearShutdownNegotiatorPending<CompoundNearClientConn>;
    type ShutdownStartError = CompoundNegotiatorStartError;
    type ShutdownValue = CompoundNearConnectorShutdownValue;
    type Wrapper = Wrapper;
}

impl<In, Out, AuthNChan> NearDuplexNegoTypes
    for SimpleNearDuplexNegoTypes<In, Out, AuthNChan>
where
    In: NearSessionNegoTypes,
    Out: NearSessionNegoTypes<
            Prin = In::Prin,
            Wrapper = In::Wrapper,
            OutMsg = In::OutMsg,
            DecoderConfig = In::DecoderConfig,
            DecoderCreateError = In::DecoderCreateError,
            Decoder = In::Decoder,
            EncoderConfig = In::EncoderConfig,
            EncoderCreateError = In::EncoderCreateError,
            Encoder = In::Encoder
        >,
    AuthNChan: AuthNedDestruct<
            In::Prin,
            RefCellStream<
                DatagramCodecStream<
                    In::OutMsg,
                    In::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    In::Encoder,
                    In::Decoder
                >
            >
        >,
    Out::Endpoint: From<In::Endpoint>,
    In::Channel: NearChannelCreate + Source,
    Out::Channel: NearConnector
        + NearChannelCreateWithEndpoint<EndpointConfig = Out::Endpoint>,
    In::AuthNSession: Read
        + Write
        + Session<PeerAddr = In::Endpoint>
        + AuthNedMap<
            In::Prin,
            In::Conn,
            RefCellStream<
                DatagramCodecStream<
                    In::OutMsg,
                    In::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    In::Encoder,
                    In::Decoder
                >
            >,
            AuthNChan
        >,
    Out::AuthNSession: Read
        + Write
        + Session<PeerAddr = Out::Endpoint>
        + AuthNedMap<
            Out::Prin,
            Out::Conn,
            RefCellStream<
                DatagramCodecStream<
                    Out::OutMsg,
                    Out::Wrapper,
                    DuplexValue<In::Conn, Out::Conn>,
                    Out::Encoder,
                    Out::Decoder
                >
            >,
            AuthNChan
        >,
    <Out::Channel as NearChannelCreateWithEndpoint>::Config: Clone,
    <Out::Channel as NearChannelCreateWithEndpoint>::Param: Clone + Debug
{
    type AuthNChan = AuthNChan;
    type Decoder = In::Decoder;
    type DecoderConfig = In::DecoderConfig;
    type DecoderCreateError = In::DecoderCreateError;
    type Encoder = In::Encoder;
    type EncoderConfig = In::EncoderConfig;
    type EncoderCreateError = In::EncoderCreateError;
    type InAuthCreateError = In::AuthCreateError;
    type InAuthN = In::AuthN;
    type InAuthNConfig = In::AuthNConfig;
    type InAuthNPending = In::AuthNPending;
    type InAuthNSession = In::AuthNSession;
    type InAuthNegoError = In::AuthNegoError;
    type InAuthStartError = In::AuthStartError;
    type InChannel = In::Channel;
    type InChannelCreateError = <In::Channel as NearChannelCreate>::CreateError;
    type InConfig = <In::Channel as NearChannelCreate>::Config;
    type InConn = In::Conn;
    type InConnPending = In::ConnPending;
    type InConnState = In::ConnState;
    type InEndpoint = In::Endpoint;
    type InSessionNegoError = In::SessionNegoError;
    type InSessionStartError = In::SessionStartError;
    type InShutdownNego = In::ShutdownNego;
    type InShutdownNegoError = In::ShutdownNegoError;
    type InShutdownParam = In::ShutdownParam;
    type InShutdownPending = In::ShutdownPending;
    type InShutdownStartError = In::ShutdownStartError;
    type InShutdownValue = In::ShutdownValue;
    type Inbound = In;
    type OutAuthCreateError = Out::AuthCreateError;
    type OutAuthN = Out::AuthN;
    type OutAuthNConfig = Out::AuthNConfig;
    type OutAuthNPending = Out::AuthNPending;
    type OutAuthNSession = Out::AuthNSession;
    type OutAuthNegoError = Out::AuthNegoError;
    type OutAuthStartError = Out::AuthStartError;
    type OutChannel = Out::Channel;
    type OutConfig = <Out::Channel as NearChannelCreateWithEndpoint>::Config;
    type OutConn = Out::Conn;
    type OutConnPending = Out::ConnPending;
    type OutConnState = Out::ConnState;
    type OutCreateError =
        <Out::Channel as NearChannelCreateWithEndpoint>::CreateError;
    type OutEndpoint = Out::Endpoint;
    type OutMsg = In::OutMsg;
    type OutParam = <Out::Channel as NearChannelCreateWithEndpoint>::Param;
    type OutSessionNegoError = Out::SessionNegoError;
    type OutSessionStartError = Out::SessionStartError;
    type OutShutdownNego = Out::ShutdownNego;
    type OutShutdownNegoError = Out::ShutdownNegoError;
    type OutShutdownParam = Out::ShutdownParam;
    type OutShutdownPending = Out::ShutdownPending;
    type OutShutdownStartError = Out::ShutdownStartError;
    type OutShutdownValue = Out::ShutdownValue;
    type Outbound = Out;
    type Prin = In::Prin;
    type Wrapper = In::Wrapper;
}
