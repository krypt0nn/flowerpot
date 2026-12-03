// SPDX-License-Identifier: GPL-3.0-or-later
//
// libflowerpot
// Copyright (C) 2025  Nikita Podvirnyi <krypt0nn@vk.ru>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::collections::HashMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use std::sync::{Arc, Weak, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::crypto::base64;
use crate::crypto::hash::Hash;
use crate::crypto::key_exchange::SecretKey;
use crate::crypto::sign::{SigningKey, VerifyingKey};
use crate::address::Address;
use crate::message::Message;
use crate::block::{Block, BlockDecodeError};
use crate::storage::{Storage, StorageError};
use crate::protocol::packets::Packet;
use crate::protocol::network::{
    PacketStream, PacketStreamOptions, PacketStreamError
};
use crate::viewer::{BatchedViewer, ViewerError};

mod validator;
mod handlers;

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("failed to initialize tcp connection: {0}")]
    TcpStream(std::io::Error),

    #[error(transparent)]
    PacketStream(PacketStreamError),

    #[error(transparent)]
    Viewer(ViewerError),

    #[error(transparent)]
    Storage(StorageError),

    #[error(transparent)]
    Block(BlockDecodeError)
}

/// Event emitted by a running node when it accepts new network data.
///
/// Events are emitted from the node's background threads and are meant to be
/// used to collect network telemetry (for example, to track how messages and
/// blocks propagate through the network).
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// New message was added to the node's pending messages pool.
    MessageAccepted {
        /// Blockchain address.
        address: Address,

        /// Hash of the accepted message.
        message_hash: Hash,

        /// Size of the accepted message's data in bytes.
        message_size: usize,

        /// Identifier of the peer which sent the message, or `None` if the
        /// message was created locally.
        peer_id: Option<[u8; 32]>
    },

    /// New block was written to the node's storage.
    BlockAccepted {
        /// Blockchain address.
        address: Address,

        /// Accepted block.
        block: Box<Block>,

        /// Identifier of the peer which sent the block, or `None` if the block
        /// was issued by a local validator.
        peer_id: Option<[u8; 32]>
    }
}

/// Callback which is invoked by a node on every `NodeEvent`.
#[derive(Clone)]
pub struct NodeEventHandler(Arc<dyn Fn(NodeEvent) + Send + Sync>);

impl NodeEventHandler {
    /// Create new node event handler from the provided callback.
    #[inline]
    pub fn new(handler: impl Fn(NodeEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(handler))
    }

    /// Invoke the underlying callback.
    #[inline]
    pub fn call(&self, event: NodeEvent) {
        (self.0)(event);
    }
}

impl std::fmt::Debug for NodeEventHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeEventHandler")
    }
}

impl<F> From<F> for NodeEventHandler where F: Fn(NodeEvent) + Send + Sync + 'static {
    #[inline]
    fn from(handler: F) -> Self {
        Self::new(handler)
    }
}

/// Default function for the `validator_inline_messages_filter` node option.
///
/// It always inlines messages sent by the blockchain validator, and inlines
/// all the client messages which are shorter than `4 KiB`.
pub fn default_validator_inline_messages_filter(
    address: &Address,
    message: &Message,
    author: &VerifyingKey
) -> bool {
    message.data().len() <= 4096 || address.verifying_key() == author
}

#[derive(Debug, Clone)]
pub struct NodeOptions {
    /// Maximal amount of blocks included to the `History` packet which will be
    /// sent as a response on the `AskHistory` packet.
    ///
    /// Default is `32`.
    pub max_history_length: usize,

    /// Maximal size of a `Message` packet which will be accepted. Larger
    /// messages will be silently ignored.
    ///
    /// Default is `32 MiB`.
    pub max_message_size: usize,

    /// Accept incoming messages.
    ///
    /// This option disables the `Message` packet processing.
    ///
    /// If disabled your node will not act as a normal blockchain node and
    /// reduce overall network quality.
    ///
    /// Default is `true`.
    pub accept_messages: bool,

    /// Accept incoming blocks.
    ///
    /// This option disables the `Block` packet processing.
    ///
    /// If disabled your node will not act as a normal blockchain node and
    /// reduce overall network quality.
    ///
    /// Default is `true`.
    pub accept_blocks: bool,

    /// Resolve missing messages and fetch them from remote nodes.
    ///
    /// Nodes exchange special `PendingMessages` and `PendingBlocks` packets
    /// to share lists of known pending messages' and blocks' hashes. If this
    /// option is disabled, then upon receiving such packet we won't try to
    /// find out which messages we're missing and won't try to fetch them.
    ///
    /// This option is the main mechanism of pending messages synchronization in
    /// the network.
    ///
    /// If disabled your node will not act as a normal blockchain node and
    /// reduce overall network quality.
    ///
    /// Default is `true`.
    pub fetch_pending_messages: bool,

    /// When specified this function will be used to filter incoming messages
    /// and accept only those for which the provided function returned `true`.
    ///
    /// The function's inputs are
    /// `(address, message, blob_verifying_key)`.
    ///
    /// Default is `None` (every message is accepted).
    pub messages_filter: Option<fn(&Address, &Message, &VerifyingKey) -> bool>,

    /// Amount of time a validator thread will wait before trying to make a new
    /// block. This timeout is needed because validator thread will lock node
    /// handler and prevent other threads to access internal structures which
    /// are needed for the node to function normally. It's also adviced against
    /// issuing new blocks very frequently and recommended to try to batch
    /// multiple blobs within a single block.
    ///
    /// Default is `10s`.
    pub validator_wait_time: Duration,

    /// Amount of time a packet processing thread will sleep between locking
    /// and unlocking the packet stream, so other threads could access it.
    ///
    /// Default is `50ms`.
    pub packet_processing_wait_time: Duration,

    /// Minimal amount of messages needed to form a new block.
    ///
    /// Default is `1`.
    pub validator_min_messages_num: usize,

    /// Maximal amount of messages needed to form a new block.
    ///
    /// Default is `128`.
    pub validator_max_messages_num: usize,

    /// When specified this function will be used by the validator thread to
    /// decide whether a message should be inlined within a new history block.
    ///
    /// Message will be inlined if provided function returns `true`.
    ///
    /// Default is `default_validator_inline_messages_filter()`.
    pub validator_inline_messages_filter: fn(&Address, &Message, &VerifyingKey) -> bool,

    /// Optional callback which is invoked by the node's background threads
    /// when it accepts new messages and blocks.
    ///
    /// This option is meant to be used to collect network telemetry. The
    /// callback must not block for a long time since it's invoked from the
    /// packet processing threads.
    ///
    /// Default is `None`.
    pub event_handler: Option<NodeEventHandler>
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            max_history_length: 32,
            max_message_size: 32 * 1024 * 1024,
            accept_messages: true,
            accept_blocks: true,
            fetch_pending_messages: true,
            messages_filter: None,
            validator_wait_time: Duration::from_secs(10),
            packet_processing_wait_time: Duration::from_millis(50),
            validator_min_messages_num: 1,
            validator_max_messages_num: 128,
            validator_inline_messages_filter: default_validator_inline_messages_filter,
            event_handler: None
        }
    }
}

impl NodeOptions {
    /// Emit an event to the configured event handler, if any.
    #[inline]
    pub fn emit(&self, event: NodeEvent) {
        if let Some(handler) = &self.event_handler {
            handler.call(event);
        }
    }
}

#[derive(Default)]
pub struct Node {
    /// Table of connections to other nodes.
    ///
    /// `[peer_id] => [stream]`
    streams: HashMap<[u8; 32], PacketStream>,

    /// Table of validators signing keys for owned blockchains. These are used
    /// by the node to issue new blocks and send them to the network.
    ///
    /// `[address] => [signing_key]`
    validators: HashMap<Address, SigningKey>,

    /// Table of blockchain history storages which are used to keep track of
    /// blocks history, query messages and so on.
    ///
    /// `[address] => [storage]`
    storages: HashMap<Address, Box<dyn Storage + Send>>
}

impl Node {
    /// Try to initialize packet stream with provided socket address.
    pub fn init_stream(
        &mut self,
        secret_key: impl AsRef<SecretKey>,
        options: impl AsRef<PacketStreamOptions>,
        addr: impl ToSocketAddrs
    ) -> Result<(), NodeError> {
        let stream = TcpStream::connect(addr)
            .map_err(NodeError::TcpStream)?;

        let stream = PacketStream::init(secret_key, options.as_ref(), stream)
            .map_err(NodeError::PacketStream)?;

        self.streams.insert(*stream.peer_id(), stream);

        Ok(())
    }

    /// Try to initialize packet stream with provided socket address and ignore
    /// any errors.
    pub fn try_init_stream(
        self,
        secret_key: impl AsRef<SecretKey>,
        options: impl AsRef<PacketStreamOptions>,
        addr: impl ToSocketAddrs
    ) -> Self {
        let Ok(stream) = TcpStream::connect(addr) else {
            return self;
        };

        let Ok(stream) = PacketStream::init(secret_key, options.as_ref(), stream) else {
            return self;
        };

        self.add_stream(stream)
    }

    /// Add new packet stream.
    #[inline]
    pub fn add_stream(mut self, stream: PacketStream) -> Self {
        self.streams.insert(*stream.peer_id(), stream);

        self
    }

    /// Add validator signing key.
    ///
    /// If set, node will start a background task to issue new blocks for a
    /// blockchain with provided address.
    #[inline]
    pub fn add_validator(
        mut self,
        address: impl Into<Address>,
        signing_key: impl Into<SigningKey>
    ) -> Self {
        self.validators.insert(address.into(), signing_key.into());

        self
    }

    /// Add blockchain storage to the node.
    #[inline]
    pub fn add_storage(
        mut self,
        address: impl Into<Address>,
        storage: impl Storage + Send + 'static
    ) -> Self {
        self.storages.insert(address.into(), Box::new(storage));

        self
    }

    /// Try to synchronize blockchain storages.
    pub fn sync(&mut self) -> Result<(), NodeError> {
        #[cfg(feature = "tracing")]
        tracing::info!("synchronizing node storages");

        // Iterate over available storages.
        for (address, storage) in self.storages.iter_mut() {
            #[cfg(feature = "tracing")]
            tracing::info!(
                address = address.to_base64(),
                "synchronizing storage"
            );

            // Create batched viewer using available connections.
            //
            // FIXME: this won't work if streams don't share blockchain with
            //        provided address and will LOCK THE WHOLE THREAD!!!!!!!!!
            let mut viewer = BatchedViewer::new(
                self.streams.values_mut(),
                address.clone()
            );

            loop {
                // Fetch next block using network nodes and local storage.
                let block = viewer.forward_with_storage(storage.as_ref())
                    .map_err(NodeError::Viewer)?;

                let Some(block) = block else {
                    break;
                };

                #[cfg(feature = "tracing")]
                tracing::debug!(
                    hash = block.hash().to_base64(),
                    timestamp = block.timestamp().unix_timestamp(),
                    "read block"
                );

                // Write fetched block to the storage.
                storage.write_block(&block)
                    .map_err(NodeError::Storage)?;
            }
        }

        Ok(())
    }

    /// Start the node.
    ///
    /// This method will spawn background threads to listen to incoming packets
    /// and process them using provided options.
    ///
    /// All the non-critical errors will be silenced and displayed in tracing
    /// logs only.
    pub fn start(
        self,
        options: NodeOptions
    ) -> Result<NodeHandler, NodeError> {
        #[cfg(feature = "tracing")]
        tracing::info!("starting the node");

        // Prepare pending messages table.
        let mut pending_messages = HashMap::with_capacity(self.storages.len());
        let mut wanted_blocks = HashMap::with_capacity(self.storages.len());

        for address in self.storages.keys() {
            pending_messages.insert(address.clone(), HashMap::new());
            wanted_blocks.insert(address.clone(), HashMap::new());
        }

        // Create the node handler.
        let handler = NodeHandler {
            process_lock: Arc::new(Mutex::new(())),
            streams: Arc::new(RwLock::new(HashMap::with_capacity(self.streams.len()))),
            pending_messages: Arc::new(RwLock::new(pending_messages)),
            wanted_blocks: Arc::new(RwLock::new(wanted_blocks)),
            storages: Arc::new(Mutex::new(self.storages)),
            options: Arc::new(options)
        };

        // Add streams to the handler.
        for (peer_id, stream) in self.streams {
            #[cfg(feature = "tracing")]
            tracing::info!(
                peer_id = base64::encode(peer_id),
                "add node connection"
            );

            handler.add_stream(stream);
        }

        // Start validator threads.
        for (address, signing_key) in self.validators {
            let handler = handler.clone();

            std::thread::spawn(move || {
                validator::run(handler, address, signing_key);
            });
        }

        #[cfg(feature = "tracing")]
        tracing::info!("node started");

        Ok(handler)
    }
}

/// A helper struct that can be used to perform client-side operations with the
/// running node server.
#[derive(Clone)]
pub struct NodeHandler {
    /// Mutex which serializes packet processing of the node's connections.
    ///
    /// Each connection handler locks its incoming stream while processing a
    /// packet and may lock other streams while broadcasting packets. Without
    /// serialization two handler threads could lock two different streams and
    /// then try to lock each other's stream, which would deadlock.
    process_lock: Arc<Mutex<()>>,

    /// Table of connections to other nodes.
    ///
    /// `[peer_id] => [stream]`
    #[allow(clippy::type_complexity)]
    streams: Arc<RwLock<HashMap<[u8; 32], Weak<Mutex<PacketStream>>>>>,

    /// Table of pending messages which are meant to be added into a new block.
    ///
    /// `[address] => ([hash] => [message])`
    pending_messages: Arc<RwLock<HashMap<Address, HashMap<Hash, Message>>>>,

    /// Table of blocks which couldn't be chained to the local history yet.
    ///
    /// `[address] => ([block_hash] => [prev_hash])`
    wanted_blocks: Arc<RwLock<HashMap<Address, HashMap<Hash, Hash>>>>,

    /// Table of blockchain history storages which are used to keep track of
    /// blocks history, query messages and so on.
    ///
    /// `[address] => [storage]`
    storages: Arc<Mutex<HashMap<Address, Box<dyn Storage + Send>>>>,

    /// Node options used by the underlying packets handlers.
    options: Arc<NodeOptions>
}

impl NodeHandler {
    /// Add new packet stream to the node connections pool.
    pub fn add_stream(&self, stream: PacketStream) {
        let peer_id = *stream.peer_id();

        #[cfg(feature = "tracing")]
        tracing::debug!(
            local_id = base64::encode(stream.local_id()),
            peer_id = base64::encode(peer_id),
            "add node connection"
        );

        let stream = Arc::new(Mutex::new(stream));

        let state = handlers::NodeState {
            stream: stream.clone(),
            handler: self.clone()
        };

        self.streams_mut()
            .insert(peer_id, Arc::downgrade(&stream));

        std::thread::spawn(move || {
            handlers::handle(state);
        });
    }

    /// Get table of available packet streams.
    #[inline]
    pub fn streams(
        &self
    ) -> RwLockReadGuard<'_, HashMap<[u8; 32], Weak<Mutex<PacketStream>>>> {
        self.streams.read().expect("failed to lock streams table")
    }

    /// Get mutable table of available packet streams.
    #[inline]
    pub fn streams_mut(
        &self
    ) -> RwLockWriteGuard<'_, HashMap<[u8; 32], Weak<Mutex<PacketStream>>>> {
        self.streams.write().expect("failed to lock streams table")
    }

    /// Get table of pending messages stored for a blockchain with provided
    /// address and run provided callback with it.
    pub fn map_pending_messages<T>(
        &self,
        address: impl AsRef<Address>,
        callback: impl FnOnce(&HashMap<Hash, Message>) -> T
    ) -> Option<T> {
        self.pending_messages.read()
            .expect("failed to lock pending messages table")
            .get(address.as_ref())
            .map(callback)
    }

    /// Get mutable table of pending messages stored for a blockchain with
    /// provided address and run provided callback with it.
    pub fn map_pending_messages_mut<T>(
        &self,
        address: impl AsRef<Address>,
        callback: impl FnOnce(&mut HashMap<Hash, Message>) -> T
    ) -> Option<T> {
        self.pending_messages.write()
            .expect("failed to lock pending messages table")
            .get_mut(address.as_ref())
            .map(callback)
    }

    /// Get mutable storage reference for a blockchain with provided address and
    /// run provided callback with them.
    pub fn map_storage<T>(
        &self,
        address: impl AsRef<Address>,
        callback: impl FnOnce(&mut dyn Storage) -> T
    ) -> Option<T> {
        self.storages.lock()
            .expect("failed to lock storages table")
            .get_mut(address.as_ref())
            .map(|storage| callback(storage.as_mut()))
    }

    /// Send packet to all the available streams.
    ///
    /// This is a blocking method which will wait until all the streams will
    /// receive the packet.
    fn send(&self, packet: Packet) {
        let mut disconnected = Vec::new();

        let lock = self.streams();

        for (peer_id, sender) in lock.iter() {
            match sender.upgrade() {
                Some(sender) => {
                    let mut lock = sender.lock()
                        .expect("failed to lock packet stream");

                    if lock.send(packet.clone()).is_err() {
                        disconnected.push(*peer_id);
                    }
                }

                None => disconnected.push(*peer_id)
            }
        }

        drop(lock);

        if !disconnected.is_empty() {
            let mut lock = self.streams_mut();

            for peer_id in disconnected {
                lock.remove(&peer_id);
            }
        }
    }

    /// Ask connected nodes to share their pending messages for a blockchain
    /// with provided address.
    ///
    /// This is a blocking method which will wait until all the streams will
    /// receive the packet.
    pub fn ask_pending_messages(&self, address: impl Into<Address>) {
        let address: Address = address.into();

        let except = self.pending_messages.read()
            .expect("failed to lock pending messages table")
            .get(&address)
            .map(|messages| {
                messages.keys()
                    .copied()
                    .collect::<Box<[Hash]>>()
            })
            .unwrap_or_default();

        self.send(Packet::AskPendingMessages {
            address,
            except
        });
    }

    /// Send message to all the connected nodes which host a blockchain with
    /// provided address.
    ///
    /// This is a blocking method which will wait until all the streams will
    /// receive the message.
    pub fn send_message(
        &self,
        address: impl Into<Address>,
        message: Message
    ) {
        self.send(Packet::Message {
            address: address.into(),
            message
        });
    }

    /// Send block to all the connected nodes which host a blockchain with
    /// provided address.
    ///
    /// This is a blocking method which will wait until all the streams will
    /// receive the block.
    pub fn send_block(
        &self,
        address: impl Into<Address>,
        block: Block
    ) {
        self.send(Packet::Block {
            address: address.into(),
            block
        });
    }
}
