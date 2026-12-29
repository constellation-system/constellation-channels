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

//! Traffic flow multiplexers.
//!
//! This module provides [`Flows`], which implements traffic-splitting
//! for [`FarChannel`](crate::far::FarChannel)s.  Far channels are
//! connectionless, and may send and receive traffic from multiple
//! peers on a single socket.  Moreover, some
//! [`FarChannel`](crate::far::FarChannel) implementations support
//! session protocol negotiations with peers (such as with DTLS).
//! This requires a mechanism for splitting out traffic flows with
//! individual peers and managing them as separate entities.
//!
//! # Usage
//!
//! [`Flows`] can be thought of as a wrapper around a socket created
//! by a [`FarChannel`](crate::far::FarChannel).  It splits incoming
//! traffic into "flows" by origin (counterparty address), providing
//! [`BufferedFlow`]s on which the [`Read`] trait is implemented.
//!
//! # Creating Traffic Splitters
//!
//! Traffic splitter instances are obtained from
//! [`FarChannel`](crate::far::FarChannel)s directly, through the
//! [`flows`](crate::far::FarChannelFlows::flows) function.

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::convert::TryFrom;
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::hash::Hash;
use std::io::Error;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::rc::Rc;
use std::rc::Weak;

use constellation_auth::cred::Credentials;
use constellation_common::error::ErrorScope;
use constellation_common::error::ScopedError;
use constellation_common::net::DatagramXfrm;
use constellation_common::net::NegotiatorResult;
use constellation_common::net::NegotiatorStart;
use constellation_common::net::Receiver;
use constellation_common::net::Sender;
use constellation_common::net::Session;
use constellation_common::net::Socket;
use log::debug;
use log::error;
use log::trace;
use mio::Events;
use mio::Interest;
use mio::Poll;
use mio::Registry;
use mio::Token;
use mio::event::Source;

use crate::config::FlowsConfig;

type MsgBuf = VecDeque<Vec<u8>>;

enum PendingEntry<In, Out> {
    /// A stalled inbound negotiation.
    In {
        /// Information for resuming an inbound negotiation.
        resume: In,
        buf: Rc<RefCell<MsgBuf>>
    },
    /// A stalled outbound negotiation.
    Out {
        /// Information for resuming an outbound negotiation.
        resume: Out,
        buf: Rc<RefCell<MsgBuf>>
    }
}

/// Traffic-splitters for [`FarChannel`](crate::far::FarChannel)s.
///
/// This type implements traffic-splitting and session negotiation
/// functionality over [`FarChannel`](crate::far::FarChannel)s.  This
/// permits users to interact with a socket created by a
/// [`FarChannel`](crate::far::FarChannel)s by obtaining
/// [`BufferedFlow`]s, which communicate exclusively with a single
/// counterparty.
///
/// # Usage
///
/// Individual flows (represented by [`BufferedFlow`]) can be
/// requested using the [`flow`](Flows::flow) function.  These may or
/// may not return immediately, depending on session negotiations.
///
/// The [`listen`](Flows::listen) function receives incoming messages,
/// which may result in new sessions being started, existing session
/// negotiations concluding and producing a [`BufferedFlow`], or
/// messages being delivered to existing [`BufferedFlow`]s.
///
/// The [`push`](Flows::push) function attempts to send any backlogged
/// messages.
///
/// # Obtaining `Flows`
///
/// A [`Flows`] is obtained from a
/// [`FarChannel`](crate::far::FarChannel)s directly, through the
/// [`flows`](crate::far::FarChannelFlows::flows) function.
pub struct Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>
where
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm,
    Xfrm::LocalAddr: From<Sock::Addr>,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash {
    /// Maximum message size.
    msgsize: usize,
    /// Default [`VecDeque`] size.
    bufsize: Option<usize>,
    /// Negotiator for outgoing sessions.
    outbound_nego: OutboundNego,
    /// Negotiator for incoming sessions.
    inbound_nego: InboundNego,
    /// Socket from which to read messages.
    socket: Rc<RefCell<Sock>>,
    /// Xfrm used to unwrap messages.
    xfrm: Rc<RefCell<Xfrm>>,
    /// Outgoing message buffer.
    // ISSUE 39: The VecDeque should eventually get replaced by a proper
    // ring-buffer, to minimize allocation
    outbuf: Rc<RefCell<VecDeque<(Sock::Addr, Vec<u8>)>>>,
    /// Table holding existing flows.
    msgbufs: HashMap<Xfrm::PeerAddr, Weak<RefCell<MsgBuf>>>,
    /// Table of negotiator threads.
    // ISSUE 40: Add mechanism for expiring stale negotiation states.
    pending: HashMap<
        Xfrm::PeerAddr,
        PendingEntry<InboundNego::Pending, OutboundNego::Pending>
    >
}

/// Socket-like endpoint for a traffic flow.
///
/// This provides a [`Read`]/[`Write`] instance that represents a
/// single traffic flow for a [`Flows`] object.  The [`Read`] trait
/// implementation will receive traffic solely from a single
/// counterparty address, and the [`Write`] trait implementation will
/// send exclusively to that counterparty.
///
/// # Usage
///
/// A `BufferedFlow` can be treated similarly to a socket in a
/// connection-based protocol.  It is interacted with through the
/// [`Read`], [`Write`], and [`Credentials`] traits.
///
/// # Obtaining `BufferedFlow`s
///
/// `BufferedFlows` are obtained through the [`Flows::listen`]
/// function.
///
/// # Type Parameters
///
/// - `Sock`: Type of low-level sockets.
///
/// - `Xfrm`: Type of datagram transformations.
pub struct BufferedFlow<Sock, Xfrm>
where
    Xfrm: DatagramXfrm,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Sock: Socket + Sender + Receiver {
    addr: Xfrm::PeerAddr,
    /// Xfrm used to unwrap messages.
    xfrm: Rc<RefCell<Xfrm>>,
    /// Socket used to send messages.
    socket: Rc<RefCell<Sock>>,
    /// Outgoing message buffer.
    outbuf: Rc<RefCell<VecDeque<(Sock::Addr, Vec<u8>)>>>,
    /// Strong reference to the incoming message buffer.
    inbuf: Rc<RefCell<MsgBuf>>
}

/// Results that can occur when listening.
///
/// See [`Flows::listen`].
pub enum ListenResult<Flow, Endpoint> {
    /// A message from a totally new endpoint was received.
    New {
        /// The endpoint for the flow.
        endpoint: Endpoint,
        /// The new flow.
        flow: Flow
    },
    /// A message for an existing flow was received.
    Existing {
        /// The endpoint for the flow.
        endpoint: Endpoint
    }
}

/// Results that can occur when listening.
///
/// See [`Flows::listen`].
#[derive(Debug)]
pub enum FlowsListenError<Xfrm, Start, In, Out> {
    /// Error occurred during datagram transformation.
    Xfrm {
        /// The error that occurred during datagram transformation.
        err: Xfrm
    },
    /// Error starting negotiation.
    Start {
        /// The error that occurred starting negotiation.
        err: Start
    },
    /// Unrecoverable error during inbound negotiations.
    In {
        /// The error that occurred during inbound negotiations.
        err: In
    },
    /// Unrecoverable error during outbound negotiations.
    Out {
        /// The error that occurred during outbound negotiations.
        err: Out
    },
    /// Low-level I/O error occurred.
    IO {
        /// The low-level I/O error that occurred.
        err: Error
    },
    /// Failed to [`get_mut`](Rc::get_mut).
    ///
    /// This should never happen.
    GetMut
}

/// Errors that can occur when listening.
///
/// See [`Flows::listen`].
#[derive(Debug)]
pub enum FlowsFlowError<Start, Nego> {
    /// Error starting negotiation.
    Start {
        /// The error that occurred starting negotiation.
        err: Start
    },
    /// Unrecoverable error during negotiations.
    Nego {
        /// The error that occurred during negotiations.
        err: Nego
    },
    /// Low-level I/O error occurred.
    IO {
        /// The low-level I/O error that occurred.
        err: Error
    },
    /// Failed to [`get_mut`](Rc::get_mut).
    ///
    /// This should never happen.
    GetMut,
    /// Attempt to get a flow that has already been taken.
    Taken
}

impl<Flow, Sock, InboundNego, OutboundNego, Xfrm> Source
    for Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>
where
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm,
    Xfrm::LocalAddr: From<Sock::Addr>,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash
{
    #[inline]
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest
    ) -> Result<(), Error> {
        self.socket
            .try_borrow_mut()
            .map_err(|_| Error::other("socket get mut failed"))?
            .register(registry, token, interests)
    }

    #[inline]
    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest
    ) -> Result<(), Error> {
        self.socket
            .try_borrow_mut()
            .map_err(|_| Error::other("socket get mut failed"))?
            .reregister(registry, token, interests)
    }

    #[inline]
    fn deregister(
        &mut self,
        registry: &Registry
    ) -> Result<(), Error> {
        self.socket
            .try_borrow_mut()
            .map_err(|_| Error::other("socket get mut failed"))?
            .deregister(registry)
    }
}

impl<Flow, Sock, InboundNego, OutboundNego, Xfrm>
    Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>
where
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm,
    Xfrm::LocalAddr: From<Sock::Addr>,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash
{
    /// Create a [`Flows`] from its necessary components.
    ///
    /// # Parameters
    ///
    /// - `config`: The configuration object for the [`Flows`].
    ///
    /// - `socket`: The underlying socket to use.
    ///
    /// - `inbound_nego`: [`Negotiator`] to use for inbound sessions.
    ///
    /// - `outbound_nego`: [`Negotiator`] to use for outbound sessions.
    pub(crate) fn create(
        config: FlowsConfig,
        socket: Sock,
        inbound_nego: InboundNego,
        outbound_nego: OutboundNego,
        xfrm: Xfrm
    ) -> Self {
        let (msgsize, bufsize, nflows, nnegos) = config.take();
        let socket = RefCell::new(socket);
        let socket = Rc::new(socket);
        let xfrm = RefCell::new(xfrm);
        let xfrm = Rc::new(xfrm);
        let outbuf = match bufsize {
            Some(size) => VecDeque::with_capacity(size),
            None => VecDeque::new()
        };
        let outbuf = RefCell::new(outbuf);
        let outbuf = Rc::new(outbuf);
        let msgbufs = match nflows {
            Some(size) => HashMap::with_capacity(size),
            None => HashMap::new()
        };
        let pending = match nnegos {
            Some(size) => HashMap::with_capacity(size),
            None => HashMap::new()
        };

        Flows {
            outbound_nego: outbound_nego,
            inbound_nego: inbound_nego,
            msgsize: msgsize,
            bufsize: bufsize,
            pending: pending,
            outbuf: outbuf,
            msgbufs: msgbufs,
            socket: socket,
            xfrm: xfrm
        }
    }

    /// Get the local address for the underlying socket.
    #[inline]
    pub fn local_addr(&self) -> Result<Sock::Addr, Error> {
        self.socket
            .try_borrow()
            .map_err(|_| Error::other("socket get failed"))?
            .local_addr()
    }

    /// Check if the outbound message buffer is empty.
    #[inline]
    pub(crate) fn outbound_empty(&self) -> Result<bool, Error> {
        Ok(self
            .outbuf
            .try_borrow()
            .map_err(|_| Error::other("outbuf get failed"))?
            .is_empty())
    }

    /// Try to send buffered messages.
    ///
    /// This will try to send any outbound buffered messages.  These
    /// are messages that were queued up by flows, which could not be
    /// sent due to [`ErrorKind::WouldBlock`] results.
    pub fn push(&mut self) -> Result<(), Error> {
        // Try to get the output buffer to push the message.
        let mut outbuf = self
            .outbuf
            .try_borrow_mut()
            .map_err(|_| Error::other("outbuf get mut failed"))?;

        while {
            if let Some((addr, msg)) = outbuf.front() {
                trace!(target: "flows",
                       "sending buffered {} byte message to {}",
                       msg.len(), addr);

                if let Err(err) = self
                    .socket
                    .try_borrow_mut()
                    .map_err(|_| Error::other("socket get mut failed"))?
                    .send_to(addr, msg)
                {
                    match err.kind() {
                        ErrorKind::Interrupted => true,
                        ErrorKind::WouldBlock => false,
                        _ => return Err(err)
                    }
                } else {
                    // Successfully sent.
                    let _ = outbuf.pop_front();

                    true
                }
            } else {
                // No messages remaining.
                false
            }
        } {}

        Ok(())
    }

    /// Listen for incoming traffic flows.
    ///
    /// This can have the effect of creating a completely new flow, of
    /// producing messages on an existing flow, or of handling the
    /// traffic internally.  This will be indicated with a [`ListenResult`].
    ///
    /// One message will be processed per call.
    ///
    /// # Parameters
    ///
    /// - `param`: Inbound negotiator parameter, used to create new incoming
    ///   negotiations.
    ///
    /// # Return Value
    ///
    /// Three possible cases, depending on behavior.
    ///
    /// - `Some(ListenResult::Existing { .. })`: Traffic was received on an
    ///   existing flow.
    ///
    /// - `Some(ListenResult::New { .. })`: A new flow was negotiated.
    ///
    /// - `None`: Traffic was purely internal.
    pub fn listen(
        &mut self,
        param: &InboundNego::Param
    ) -> Result<
        Option<ListenResult<Flow, Xfrm::PeerAddr>>,
        FlowsListenError<
            Xfrm::Error,
            InboundNego::StartError,
            InboundNego::NegotiateError,
            OutboundNego::NegotiateError
        >
    > {
        let local_addr = self
            .local_addr()
            .map_err(|err| FlowsListenError::IO { err: err })?;

        trace!(target: "flows",
               "listening for incoming message on {}",
               local_addr);

        // Get one message.
        let mut msg = vec![0; self.msgsize];
        let (n, addr, _) = self
            .socket
            .try_borrow_mut()
            .map_err(|_| FlowsListenError::GetMut)?
            .recv_from(&mut msg)
            .map_err(|err| FlowsListenError::IO { err: err })?;

        // Some sockets return zero-length messages.
        if n != 0 {
            trace!(target: "flows",
                   "received {} bytes from {} on {}",
                   n, addr, local_addr);

            // Unwrap it.
            let (msglen, addr) = self
                .xfrm
                .try_borrow_mut()
                .map_err(|_| FlowsListenError::GetMut)
                .and_then(|mut xfrm| {
                    xfrm.unwrap(&mut msg[..n], Xfrm::LocalAddr::from(addr))
                        .map_err(|err| FlowsListenError::Xfrm { err: err })
                })?;

            trace!(target: "flows",
                   "unwrapped message from {} on {} to {} bytes",
                   addr, local_addr, msglen);

            msg.truncate(msglen);

            // First, see if there's an existing flow.
            let newbuf = match self.msgbufs.entry(addr.clone()) {
                Entry::Occupied(mut ent) => match ent.get().upgrade() {
                    Some(buf) => {
                        trace!(target: "flows",
                               "delivering to flow from {} on {}",
                               addr, local_addr);

                        // Weak reference is still good; deliver the message.
                        buf.try_borrow_mut()
                            .map_err(|_| FlowsListenError::GetMut)?
                            .push_back(msg);

                        None
                    }
                    None => {
                        // Weak reference expired.
                        trace!(target: "flows",
                               "expiring stale flow from {} on {}",
                               addr, local_addr);

                        let mut buf = match self.bufsize {
                            Some(len) => VecDeque::with_capacity(len),
                            None => VecDeque::new()
                        };

                        // Deliver the message and update this entry.
                        buf.push_back(msg);

                        let buf = RefCell::new(buf);
                        let buf = Rc::new(buf);
                        let _ = ent.insert(Rc::downgrade(&buf.clone()));

                        Some(buf)
                    }
                },
                Entry::Vacant(ent) => {
                    // We need to create a new entry.
                    debug!(target: "flows",
                           "creating new flow from {} on {}",
                           addr, local_addr);

                    let mut buf = match self.bufsize {
                        Some(len) => VecDeque::with_capacity(len),
                        None => VecDeque::new()
                    };

                    buf.push_back(msg);

                    let buf = RefCell::new(buf);
                    let buf = Rc::new(buf);
                    let _ = ent.insert(Rc::downgrade(&buf.clone()));

                    Some(buf)
                }
            };

            // See if we need to create a new negotiation.
            if let Some(buf) = newbuf {
                let flow = BufferedFlow {
                    addr: addr.clone(),
                    xfrm: self.xfrm.clone(),
                    socket: self.socket.clone(),
                    outbuf: self.outbuf.clone(),
                    inbuf: buf.clone()
                };
                let nego = self
                    .inbound_nego
                    .start(param, flow)
                    .map_err(|err| FlowsListenError::Start { err: err })?;

                // Short-circuit: try to negotiate immediately.
                match self
                    .inbound_nego
                    .negotiate(nego)
                    .map_err(|err| FlowsListenError::In { err: err })?
                {
                    // We're done, the negotiation succeeded.
                    NegotiatorResult::Complete(flow) => {
                        debug!(target: "flows",
                               "negotiation completed immediately for {}",
                               addr);

                        Ok(Some(ListenResult::New {
                            endpoint: addr,
                            flow: flow
                        }))
                    }
                    NegotiatorResult::Pending(pending) => {
                        trace!(target: "flows",
                               "creating pending negotiation for {}",
                               addr);

                        let pending = PendingEntry::In {
                            resume: pending,
                            buf: buf
                        };

                        // Set up a pending negotiation.
                        if self.pending.insert(addr.clone(), pending).is_some()
                        {
                            error!(target: "flows",
                                   "stray pending entry for {}",
                                   addr);
                        }

                        Ok(None)
                    }
                }
            } else if let Some(ent) = self.pending.remove(&addr) {
                // Resume a pending negotiation
                trace!(target: "flows",
                       "resuming pending negotiation for {}",
                       addr);

                match ent {
                    PendingEntry::Out { resume, buf } => match self
                        .outbound_nego
                        .complete_negotiate(resume)
                        .map_err(|err| FlowsListenError::Out { err: err })?
                    {
                        NegotiatorResult::Complete(flow) => {
                            debug!(target: "flows",
                                   "negotiation completed for {}",
                                   addr);

                            Ok(Some(ListenResult::New {
                                endpoint: addr,
                                flow: flow
                            }))
                        }
                        NegotiatorResult::Pending(pending) => {
                            trace!(target: "flows",
                                   "saving pending negotiation for {}",
                                   addr);

                            // Set up a pending negotiation.
                            let pending = PendingEntry::Out {
                                resume: pending,
                                buf: buf
                            };

                            if self
                                .pending
                                .insert(addr.clone(), pending)
                                .is_some()
                            {
                                error!(target: "flows",
                                       "hash map should not contain an entry")
                            }

                            Ok(None)
                        }
                    },
                    PendingEntry::In { resume, buf } => match self
                        .inbound_nego
                        .complete_negotiate(resume)
                        .map_err(|err| FlowsListenError::In { err: err })?
                    {
                        NegotiatorResult::Complete(flow) => {
                            debug!(target: "flows",
                                   "negotiation completed for {}",
                                   addr);

                            Ok(Some(ListenResult::New {
                                endpoint: addr,
                                flow: flow
                            }))
                        }
                        NegotiatorResult::Pending(pending) => {
                            trace!(target: "flows",
                                   "saving pending negotiation for {}",
                                   addr);

                            // Set up a pending negotiation.
                            let pending = PendingEntry::In {
                                resume: pending,
                                buf: buf
                            };

                            if self
                                .pending
                                .insert(addr.clone(), pending)
                                .is_some()
                            {
                                error!(target: "flows",
                                       "hashmap shouldn't contain an entry")
                            }

                            Ok(None)
                        }
                    }
                }
            } else {
                // This went to an established flow.
                Ok(Some(ListenResult::Existing { endpoint: addr }))
            }
        } else {
            Ok(None)
        }
    }

    /// Request a flow.
    ///
    /// This may or may not immediately return the requested flow,
    /// depending on whether negotiations concluded immediately.  If
    /// negotiations did not conclude immediately, then the flow will
    /// be reported in a future call to [`listen`](Flows::listen).
    ///
    /// # Parameters
    ///
    /// - `param`: Outbound negotiator parameter, used to create new outgoing
    ///   negotiations.
    ///
    /// - `addr`: Address of the counterparty.
    ///
    /// # Return
    ///
    /// Two cases, depending on whether negotiations concluded
    /// immediately:
    ///
    /// - `Some(..)`: Negotiations finished immediately, and a flow was created.
    ///
    /// - `None`: Negotiations are ongoing, and the flow will be reported in a
    ///   future call to [`listen`](Flows::listen).
    pub fn flow(
        &mut self,
        param: &OutboundNego::Param,
        addr: Xfrm::PeerAddr
    ) -> Result<
        Option<Flow>,
        FlowsFlowError<OutboundNego::StartError, OutboundNego::NegotiateError>
    > {
        let local_addr = self
            .local_addr()
            .map_err(|err| FlowsFlowError::IO { err: err })?;

        trace!(target: "flows",
               "requested flow to {} on {}",
               addr, local_addr);

        // First, see if there's an existing flow.
        let buf = match self.msgbufs.entry(addr.clone()) {
            Entry::Occupied(mut ent) => match ent.get().upgrade() {
                // There's an existing buffer, use that.
                Some(_) => Err(FlowsFlowError::Taken),
                None => {
                    // Weak reference expired, set up a new negotiation.
                    trace!(target: "flows",
                           "expiring stale flow from {} on {}",
                           addr, local_addr);

                    let buf = match self.bufsize {
                        Some(len) => VecDeque::with_capacity(len),
                        None => VecDeque::new()
                    };
                    let buf = RefCell::new(buf);
                    let buf = Rc::new(buf);
                    let _ = ent.insert(Rc::downgrade(&buf.clone()));

                    Ok(buf)
                }
            },
            Entry::Vacant(ent) => {
                // We need to create a new entry.
                debug!(target: "flows",
                       "creating new flow with {} on {}",
                       addr, local_addr);

                let buf = match self.bufsize {
                    Some(len) => VecDeque::with_capacity(len),
                    None => VecDeque::new()
                };
                let buf = RefCell::new(buf);
                let buf = Rc::new(buf);
                let _ = ent.insert(Rc::downgrade(&buf.clone()));

                Ok(buf)
            }
        }?;
        let flow = BufferedFlow {
            addr: addr.clone(),
            xfrm: self.xfrm.clone(),
            socket: self.socket.clone(),
            outbuf: self.outbuf.clone(),
            inbuf: buf.clone()
        };

        trace!(target: "flows",
               "starting session negotiations with {} on {}",
               addr, local_addr);

        let nego = self
            .outbound_nego
            .start(param, flow)
            .map_err(|err| FlowsFlowError::Start { err: err })?;

        // Try to negotiate immediately.
        match self
            .outbound_nego
            .negotiate(nego)
            .map_err(|err| FlowsFlowError::Nego { err: err })?
        {
            // We're done, the negotiation succeeded.
            NegotiatorResult::Complete(flow) => {
                debug!(target: "flows",
                       "negotiation completed immediately for {}",
                       addr);

                Ok(Some(flow))
            }
            NegotiatorResult::Pending(pending) => {
                trace!(target: "flows",
                       "creating pending negotiation for {}",
                       addr);

                let pending = PendingEntry::Out {
                    resume: pending,
                    buf: buf
                };

                // Set up a pending negotiation.
                if self.pending.insert(addr.clone(), pending).is_some() {
                    error!(target: "flows",
                           "stray pending entry for {}",
                           addr);
                }

                Ok(None)
            }
        }
    }
}

impl<Sock, Xfrm> Session for BufferedFlow<Sock, Xfrm>
where
    Xfrm: DatagramXfrm,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Sock: Socket + Sender + Receiver
{
    type LocalAddr = Sock::Addr;
    type PeerAddr = Xfrm::PeerAddr;

    /// Get the local address for this flow.
    #[inline]
    fn local_addr(&self) -> Result<Self::LocalAddr, Error> {
        self.socket
            .try_borrow()
            .map_err(|_| Error::other("socket get failed"))?
            .local_addr()
    }

    /// Get the peer (remote) address for this flow.
    #[inline]
    fn peer_addr(&self) -> Result<Self::PeerAddr, Error> {
        Ok(self.addr.clone())
    }
}

impl<Sock, Xfrm> Read for BufferedFlow<Sock, Xfrm>
where
    Xfrm: DatagramXfrm,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Xfrm::PeerAddr: Hash,
    Sock: Socket + Sender + Receiver
{
    #[inline]
    fn read(
        &mut self,
        buf: &mut [u8]
    ) -> Result<usize, Error> {
        match self
            .inbuf
            .try_borrow_mut()
            .map_err(|_| Error::other("get_mut failed"))?
            .pop_back()
        {
            // There's a buffered message; deliver it.
            Some(msg) => {
                let len = msg.len();

                trace!(target: "flow-buffered",
                       "delivering {} bytes from {}",
                       len, self.addr);

                buf[..len].copy_from_slice(&msg);

                Ok(len)
            }
            None => Err(Error::new(
                ErrorKind::WouldBlock,
                "receive channel is empty"
            ))
        }
    }
}

impl<Sock, Xfrm> Write for BufferedFlow<Sock, Xfrm>
where
    Xfrm: DatagramXfrm,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Xfrm::PeerAddr: Hash,
    Sock: Socket + Sender + Receiver
{
    #[inline]
    fn write(
        &mut self,
        buf: &[u8]
    ) -> Result<usize, Error> {
        let len = buf.len();

        match self
            .xfrm
            .try_borrow_mut()
            .map_err(|_| Error::other("get_mut failed"))?
            .wrap(buf, self.addr.clone())
        {
            // Copied transformation.
            Ok((Some(buf), addr)) => {
                let addr = Sock::Addr::try_from(addr)
                    .map_err(|err| Error::other(err.to_string()))?;

                trace!(target: "flows",
                       "sending {} byte message to {}",
                       buf.len(), addr);

                self.socket
                    .try_borrow_mut()
                    .map_err(|_| Error::other("socket get mut failed"))?
                    .send_to(&addr, &buf)
                    .or_else(|err| {
                        if err.kind() == ErrorKind::WouldBlock {
                            // Would block.  Buffer the message and succeed.
                            trace!(target: "flows",
                               "buffering {} byte message to {}",
                               buf.len(), addr);

                            // Try to get the output buffer to push the message.
                            self.outbuf
                                .try_borrow_mut()
                                .map_err(|_| {
                                    Error::other("outbuf get_mut failed")
                                })
                                .map(|mut outbuf| {
                                    outbuf.push_back((addr, buf));

                                    Ok(len)
                                })?
                        } else {
                            // Propagate the error.
                            Err(err)
                        }
                    })
            }
            // In-place transformation
            Ok((None, addr)) => {
                trace!(target: "flows",
                       "sending {} byte message to {}",
                       buf.len(), addr);

                let addr = Sock::Addr::try_from(addr)
                    .map_err(|err| Error::other(err.to_string()))?;

                self.socket
                    .try_borrow_mut()
                    .map_err(|_| Error::other("socket get mut failed"))?
                    .send_to(&addr, buf)
                    .or_else(|err| {
                        if err.kind() == ErrorKind::WouldBlock {
                            // Would block.  Buffer the message and succeed.
                            trace!(target: "flows",
                               "buffering {} byte message to {}",
                               buf.len(), addr);

                            // Try to get the output buffer to push the message.
                            self.outbuf
                                .try_borrow_mut()
                                .map_err(|_| {
                                    Error::other("outbuf get_mut failed")
                                })
                                .map(|mut outbuf| {
                                    outbuf.push_back((addr, buf.to_vec()));

                                    Ok(len)
                                })?
                        } else {
                            // Propagate the error.
                            Err(err)
                        }
                    })
            }
            // Error occurred transforming.
            Err(err) => Err(Error::other(err.to_string()))
        }
    }

    #[inline]
    fn flush(&mut self) -> Result<(), Error> {
        self.socket
            .try_borrow_mut()
            .map_err(|_| Error::other("socket get mut failed"))?
            .flush()
    }
}

impl<Sock, Xfrm> Credentials for BufferedFlow<Sock, Xfrm>
where
    Xfrm: DatagramXfrm,
    Sock::Addr: TryFrom<Xfrm::LocalAddr>,
    <Sock::Addr as TryFrom<Xfrm::LocalAddr>>::Error: Display,
    Sock: Socket + Sender + Receiver
{
    type Cred = Xfrm::PeerAddr;
    type CredError = Error;

    #[inline]
    fn creds(&self) -> Result<Option<Xfrm::PeerAddr>, Error> {
        if self
            .socket
            .try_borrow_mut()
            .map_err(|err| Error::other(err.to_string()))?
            .allow_session_addr_creds()
        {
            Ok(Some(self.peer_addr()?))
        } else {
            Ok(None)
        }
    }
}

impl<Xfrm, Start, In, Out> ScopedError
    for FlowsListenError<Xfrm, Start, In, Out>
where
    Xfrm: ScopedError,
    Start: ScopedError,
    In: ScopedError,
    Out: ScopedError
{
    #[inline]
    fn scope(&self) -> ErrorScope {
        match self {
            FlowsListenError::Xfrm { err } => err.scope(),
            FlowsListenError::Start { err } => err.scope(),
            FlowsListenError::In { err } => err.scope(),
            FlowsListenError::Out { err } => err.scope(),
            FlowsListenError::IO { err } => err.scope(),
            FlowsListenError::GetMut => ErrorScope::Unrecoverable
        }
    }
}

impl<Start, Nego> ScopedError for FlowsFlowError<Start, Nego>
where
    Start: ScopedError,
    Nego: ScopedError
{
    #[inline]
    fn scope(&self) -> ErrorScope {
        match self {
            FlowsFlowError::Start { err } => err.scope(),
            FlowsFlowError::Nego { err } => err.scope(),
            FlowsFlowError::IO { err } => err.scope(),
            FlowsFlowError::GetMut | FlowsFlowError::Taken => {
                ErrorScope::Unrecoverable
            }
        }
    }
}

impl<Xfrm, Start, In, Out> Display for FlowsListenError<Xfrm, Start, In, Out>
where
    Xfrm: Display,
    Start: Display,
    In: Display,
    Out: Display
{
    fn fmt(
        &self,
        f: &mut Formatter
    ) -> Result<(), std::fmt::Error> {
        match self {
            FlowsListenError::Xfrm { err } => err.fmt(f),
            FlowsListenError::Start { err } => err.fmt(f),
            FlowsListenError::In { err } => err.fmt(f),
            FlowsListenError::Out { err } => err.fmt(f),
            FlowsListenError::IO { err } => write!(f, "{}", err),
            FlowsListenError::GetMut => {
                write!(f, "get_mut() failed unexpectedly")
            }
        }
    }
}

impl<Start, Nego> Display for FlowsFlowError<Start, Nego>
where
    Start: Display,
    Nego: Display
{
    fn fmt(
        &self,
        f: &mut Formatter
    ) -> Result<(), std::fmt::Error> {
        match self {
            FlowsFlowError::Start { err } => err.fmt(f),
            FlowsFlowError::Nego { err } => err.fmt(f),
            FlowsFlowError::IO { err } => write!(f, "{}", err),
            FlowsFlowError::GetMut => {
                write!(f, "get_mut() failed unexpectedly")
            }
            FlowsFlowError::Taken => write!(f, "flow was already taken")
        }
    }
}

/// Attempt to obtain a flow immediately; intended primarily for testing.
///
/// This is a simple function that tries to obtain a flow immediately
/// from a [`Flows`] through the [`flow`](Flows::flow) function.  It
/// will fail if the call does not immediately result in a flow.
///
/// This is intended for testing.
pub fn connect_one<Flow, Sock, InboundNego, OutboundNego, Xfrm>(
    flows: &mut Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>,
    poll: &mut Poll,
    out_param: &OutboundNego::Param,
    in_param: &InboundNego::Param,
    addr: Xfrm::PeerAddr,
    token: Token
) -> Result<Flow, Error>
where
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm<LocalAddr = Sock::Addr>,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash {
    flows
        .flow(out_param, addr)
        .map_err(|err| Error::other(err.to_string()))?
        .map(Ok)
        .unwrap_or_else(|| {
            let (flow, _) = accept_one(flows, poll, in_param, token)
                .map_err(|err| Error::other(err.to_string()))?;

            Ok(flow)
        })
}

/// Fully negotiate one session on a [`Flows`].
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but `listen`
/// and then call [`listen`](Flows::listen) until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn accept_one<Flow, Sock, InboundNego, OutboundNego, Xfrm>(
    flows: &mut Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>,
    poll: &mut Poll,
    param: &InboundNego::Param,
    token: Token
) -> Result<(Flow, Xfrm::PeerAddr), Error>
where
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm<LocalAddr = Sock::Addr>,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash {
    let mut events = Events::with_capacity(2);

    loop {
        trace!(target: "accept-one",
               "poll wait");

        poll.poll(&mut events, None)
            .map_err(|err| Error::other(err.to_string()))?;

        for event in events.iter() {
            trace!(target: "accept-one",
                   "event for token {:?}", event.token());

            if event.token() == token {
                let mut valid = true;

                while valid {
                    match flows.listen(param) {
                        Ok(Some(ListenResult::New { endpoint, flow })) => {
                            return Ok((flow, endpoint));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            if let FlowsListenError::IO { err: ioerr } = &err {
                                match ioerr.kind() {
                                    ErrorKind::WouldBlock |
                                    ErrorKind::Interrupted => valid = false,
                                    _ => {
                                        return Err(Error::other(
                                            err.to_string()
                                        ));
                                    }
                                }
                            } else {
                                return Err(Error::other(err.to_string()));
                            }
                        }
                    }
                }

                flows.push().map_err(|err| Error::other(err.to_string()))?
            }
        }
    }
}

/// Write a buffer to a [`Write`] instance connected to a [`Flows`].
///
/// This will send `bytes` over `stream` via
/// [`write_all`](Write::write_all), then [`poll`](Poll::poll) on
/// `poll`, ignoring all but `listen` and call [`push`](Flows::push)
/// on `flows` until success.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn write_one<W, Flow, Sock, InboundNego, OutboundNego, Xfrm>(
    flows: &mut Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>,
    poll: &mut Poll,
    stream: &mut W,
    bytes: &[u8],
    token: Token
) -> Result<(), Error>
where
    W: Write,
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm<LocalAddr = Sock::Addr>,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash {
    trace!(target: "write-one",
           "trying to send without polling");

    stream.write_all(bytes)?;

    let mut events = Events::with_capacity(2);

    trace!(target: "write-one",
           "pushing");

    flows.push()?;

    while !flows.outbound_empty()? {
        trace!(target: "write-one",
               "poll wait");

        poll.poll(&mut events, None).expect("Expected success");

        for event in events.iter() {
            trace!(target: "write-one",
                   "event for token {:?}", event.token());

            if event.token() == token {
                trace!(target: "write-one",
                       "listening");

                flows.push()?;
            }
        }
    }

    Ok(())
}

/// Read into a buffer from a [`Read`] instance connected to a
/// [`Flows`].
///
/// This will [`poll`](Poll::poll) on `poll`, ignoring all but
/// `listen` and then call [`listen`](Flows::listen) on `flows` until
/// success.  It will then [`read`](Read::read) on `stream`.
///
/// This is intended primarily for testing and will not function well
/// in a more general context.
pub fn read_one<R, Flow, Sock, InboundNego, OutboundNego, Xfrm>(
    flows: &mut Flows<Flow, Sock, InboundNego, OutboundNego, Xfrm>,
    poll: &mut Poll,
    stream: &mut R,
    buf: &mut [u8],
    addr: &Xfrm::PeerAddr,
    param: &InboundNego::Param,
    token: Token
) -> Result<usize, Error>
where
    R: Read,
    Flow: Session,
    Sock: Socket + Sender + Receiver + Source,
    OutboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    InboundNego: NegotiatorStart<Flow, BufferedFlow<Sock, Xfrm>>,
    Xfrm: DatagramXfrm<LocalAddr = Sock::Addr>,
    Xfrm::PeerAddr: Clone + Display + Eq + Hash {
    let mut events = Events::with_capacity(2);

    trace!(target: "read-one",
           "trying to read without polling");

    match stream.read(buf) {
        Ok(len) => {
            trace!(target: "read-one",
                   "successfully read");

            Ok(len)
        }
        Err(err) => match err.kind() {
            ErrorKind::WouldBlock => {
                let mut waiting = true;

                while waiting {
                    poll.poll(&mut events, None).expect("Expected success");

                    for event in events.iter() {
                        trace!(target: "accept-one",
                               "event for token {:?}", event.token());

                        if event.token() == token {
                            trace!(target: "accept-one",
                                   "listening");

                            match flows.listen(param) {
                                Ok(Some(ListenResult::Existing {
                                    endpoint
                                })) if addr == &endpoint => {
                                    waiting = false;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    if let FlowsListenError::IO { err: ioerr } =
                                        &err
                                    {
                                        match ioerr.kind() {
                                            ErrorKind::WouldBlock |
                                            ErrorKind::Interrupted => {}
                                            _ => {
                                                return Err(Error::other(
                                                    err.to_string()
                                                ));
                                            }
                                        }
                                    } else {
                                        return Err(Error::other(
                                            err.to_string()
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }

                stream.read(buf)
            }
            _ => Err(err)
        }
    }
}
