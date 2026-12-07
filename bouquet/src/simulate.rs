// SPDX-License-Identifier: GPL-3.0-or-later
//
// bouquet
// Copyright (C) 2026  Nikita Podvirnyi <krypt0nn@vk.ru>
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

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::Rng;
use serde::Serialize;

use flowerpot::crypto::base64;
use flowerpot::crypto::hash::Hash;
use flowerpot::crypto::sign::SigningKey;
use flowerpot::crypto::key_exchange::SecretKey;
use flowerpot::message::Message;
use flowerpot::block::Block;
use flowerpot::address::Address;
use flowerpot::storage::Storage;
use flowerpot::storage::ram_storage::RamStorage;
use flowerpot::protocol::network::{
    PacketStream, PacketStreamOptions, PacketStreamEncryption
};
use flowerpot::node::{
    Node, NodeHandler, NodeOptions, NodeEvent, NodeEventHandler
};

/// Amount of time to sleep between network synchronization checks.
const SYNC_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Options of the `blockchain simulate` command.
pub struct SimulateOptions {
    /// Seed for the random numbers generator.
    pub seed: Option<u64>,

    /// Amount of nodes in the simulated network.
    pub nodes: usize,

    /// Amount of random nodes each node connects to, in percent.
    pub sparsity: u8,

    /// Amount of messages to send during the simulation.
    pub messages: usize,

    /// Duration of the messages burst.
    pub burst: Duration,

    /// Path to a file where to write the statistics as a JSON document.
    pub output: Option<PathBuf>,

    /// Validator block issuing interval.
    pub validator_wait: Duration,

    /// Maximal amount of time to wait for the network to synchronize.
    pub timeout: Duration,

    /// Maximal size of a simulated message's data in bytes.
    pub max_message_size: usize
}

/// A single simulated network node.
struct SimNode {
    index: usize,
    listen_addr: SocketAddr,
    peer_id: [u8; 32],
    handler: NodeHandler,
    storage: RamStorage
}

/// A message which was sent by one of the simulated nodes.
struct SentMessage {
    hash: Hash,
    origin: usize,
    at: Instant,
    size: usize
}

/// A raw event emitted by one of the simulated nodes.
struct RawEvent {
    node: usize,
    at: Instant,
    event: NodeEvent
}

/// Telemetry collected during the simulation.
#[derive(Default)]
struct Collector {
    sent: Vec<SentMessage>,
    events: Vec<RawEvent>
}

impl Collector {
    #[inline]
    fn register_sent(
        &mut self,
        hash: Hash,
        origin: usize,
        at: Instant,
        size: usize
    ) {
        self.sent.push(SentMessage {
            hash,
            origin,
            at,
            size
        });
    }

    #[inline]
    fn push(&mut self, node: usize, at: Instant, event: NodeEvent) {
        self.events.push(RawEvent {
            node,
            at,
            event
        });
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct StatsReport {
    count: usize,
    min: f64,
    mean: f64,
    p50: f64,
    p90: f64,
    p99: f64,
    max: f64
}

#[derive(Serialize)]
struct AcceptanceReport {
    /// Index of the node which accepted the message or block.
    node: usize,

    /// Index of the peer which sent the message or block, or `null` if the
    /// data was created locally.
    peer: Option<usize>,

    /// Time since the start of the burst, in milliseconds.
    at_ms: f64
}

#[derive(Serialize)]
struct MessageReport {
    hash: String,
    size: usize,
    origin: usize,

    /// Time since the start of the burst when the message was sent.
    sent_ms: f64,

    /// Nodes which accepted the message, in chronological order. The first
    /// entry is always the message's origin.
    accepted: Vec<AcceptanceReport>,

    /// Hash of the block which included the message.
    block: Option<String>,

    /// Time since the start of the burst when the block including this
    /// message was issued by the validator.
    block_created_ms: Option<f64>,

    /// Time it took for the message to reach the last node which accepted it
    /// as a pending message.
    propagation_ms: Option<f64>,

    /// Time it took for the message to be included in a block.
    to_block_ms: Option<f64>,

    /// Time it took for every node of the network to receive the block which
    /// includes this message.
    to_all_nodes_ms: Option<f64>
}

#[derive(Serialize)]
struct BlockReport {
    hash: String,
    prev_hash: String,
    timestamp: i64,
    messages: Vec<String>,

    /// Time since the start of the burst when the validator issued the block.
    created_ms: Option<f64>,

    /// Nodes which accepted the block, in chronological order. The first
    /// entry is always the validator.
    accepted: Vec<AcceptanceReport>,

    /// Time it took for the block to reach every node of the network.
    propagation_ms: Option<f64>
}

#[derive(Serialize)]
struct NodeReport {
    index: usize,
    peer_id: String,
    listen_addr: String,
    validator: bool,
    peers: Vec<usize>,
    messages_sent: usize,
    messages_received: usize,
    blocks_received: usize,

    /// Time since the start of the burst when the node accepted its first
    /// block.
    first_block_ms: Option<f64>,

    /// Time since the start of the burst when the node accepted its last
    /// block.
    last_block_ms: Option<f64>,

    /// Time since the start of the burst when the node received the tail block
    /// of the blockchain.
    synced_ms: Option<f64>
}

#[derive(Serialize)]
struct EdgeReport {
    /// Node which initiated the connection.
    from: usize,

    /// Node which accepted the connection.
    to: usize,

    from_addr: String,
    to_addr: String
}

#[derive(Serialize)]
struct NetworkReport {
    address: String,
    validator: usize,
    nodes: usize,
    connections: usize,
    sparsity_percent: u8,
    target_degree: usize,
    edges: Vec<EdgeReport>
}

#[derive(Serialize)]
struct MetaReport {
    started_at_unix_ms: u128,
    seed: Option<u64>,
    message_count: usize,
    burst_duration_ms: f64,
    validator_wait_ms: f64,
    max_message_size: usize,
    setup_duration_ms: f64,
    burst_actual_duration_ms: f64,
    fully_synced: bool,
    sync_duration_ms: f64,
    total_duration_ms: f64,
    block_count: usize
}

#[derive(Serialize)]
struct SummaryReport {
    /// Time since the start of the burst when each message was sent.
    message_send_ms: StatsReport,

    /// Time it took for each message to reach the last node which accepted it
    /// as a pending message.
    message_propagation_ms: StatsReport,

    /// Time it took for each message to be included in a block.
    message_to_block_ms: StatsReport,

    /// Time it took for every node to receive the block including each
    /// message.
    message_to_all_nodes_ms: StatsReport,

    /// Time it took for each block to reach every node of the network.
    block_propagation_ms: StatsReport,

    /// Time since the start of the burst when each node received the tail
    /// block of the blockchain.
    node_sync_ms: StatsReport,

    /// Amount of messages in each block.
    messages_per_block: StatsReport
}

#[derive(Serialize)]
struct SimulationReport {
    meta: MetaReport,
    network: NetworkReport,
    nodes: Vec<NodeReport>,
    messages: Vec<MessageReport>,
    blocks: Vec<BlockReport>,
    summary: SummaryReport
}

/// Run the in-memory flowerpot network simulation.
pub fn run(options: SimulateOptions) -> anyhow::Result<()> {
    if options.nodes == 0 {
        anyhow::bail!("amount of nodes must be at least 1");
    }

    if options.sparsity > 100 {
        anyhow::bail!("sparsity must be a percentage in range 0..=100");
    }

    let run_start = Instant::now();

    let started_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let mut rng = super::safe_rng(options.seed);

    // Prepare the blockchain and node identities.
    let validator_signing_key = SigningKey::from_rng(&mut rng);

    let address = Address::new(
        validator_signing_key.verifying_key(),
        rng.next_u32()
    );

    let secret_keys = (0..options.nodes)
        .map(|_| Arc::new(SecretKey::from_rng(&mut rng)))
        .collect::<Vec<_>>();

    let signing_keys = (0..options.nodes)
        .map(|_| SigningKey::from_rng(&mut rng))
        .collect::<Vec<_>>();

    // Force ChaCha8 encryption of every stream.
    let stream_options = PacketStreamOptions {
        encryption_algorithms: vec![PacketStreamEncryption::ChaCha8],
        force_encryption: true
    };

    let setup_start = Instant::now();
    let collector = Arc::new(Mutex::new(Collector::default()));

    println!("starting {} nodes...", options.nodes);

    let mut nodes = Vec::with_capacity(options.nodes);

    for (i, secret_key) in secret_keys.iter().enumerate() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .with_context(|| format!("failed to bind listener of node #{i}"))?;

        let listen_addr = listener.local_addr()
            .with_context(|| format!("failed to read listener address of node #{i}"))?;

        let storage = RamStorage::default();

        let event_collector = collector.clone();

        let node_options = NodeOptions {
            validator_wait_time: options.validator_wait.max(Duration::from_millis(1)),
            packet_processing_wait_time: Duration::from_millis(1),
            validator_min_messages_num: 1,
            validator_inline_messages_filter: |_, _, _| true,

            // Simulated nodes are connected manually and are alive for the
            // whole simulation, so they don't need heartbeats or discovery.
            heartbeat_interval: None,
            ask_nodes_interval: None,
            max_heartbeat_timeout: None,

            event_handler: Some(NodeEventHandler::new(move |event| {
                event_collector.lock()
                    .expect("failed to lock simulation collector")
                    .push(i, Instant::now(), event);
            })),
            ..NodeOptions::default()
        };

        let mut node = Node::default()
            .add_storage(address.clone(), storage.clone());

        // The first node is the blockchain validator.
        if i == 0 {
            node = node.add_validator(
                address.clone(),
                validator_signing_key.clone()
            );
        }

        let handler = node.start(node_options)
            .map_err(|err| anyhow::anyhow!(err.to_string()))
            .with_context(|| format!("failed to start node #{i}"))?;

        // Accept incoming connections in the background.
        let accept_handler = handler.clone();
        let accept_key = secret_key.clone();
        let accept_options = stream_options.clone();

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    break;
                };

                match PacketStream::init(&*accept_key, &accept_options, stream) {
                    Ok(stream) => accept_handler.add_stream(stream),
                    Err(err) => eprintln!("listener of node #{i}: failed to initialize packet stream: {err}")
                }
            }
        });

        let peer_id = PacketStream::endpoint_id(&secret_key.public_key());

        nodes.push(SimNode {
            index: i,
            listen_addr,
            peer_id,
            handler,
            storage
        });
    }

    // Build a fully connected random network graph.
    let (edges, target_degree) = build_network(
        &mut rng,
        options.nodes,
        options.sparsity
    );

    println!(
        "connecting network: {} connections, {} neighbors per node...",
        edges.len(),
        target_degree
    );

    for &(from, to) in &edges {
        let stream = TcpStream::connect(nodes[to].listen_addr)
            .with_context(|| {
                format!(
                    "failed to connect node #{from} to node #{to} at '{}'",
                    nodes[to].listen_addr
                )
            })?;

        let stream = PacketStream::init(
            &*secret_keys[from],
            &stream_options,
            stream
        ).with_context(|| {
            format!("failed to initialize packet stream between nodes #{from} and #{to}")
        })?;

        debug_assert_eq!(stream.peer_id(), &nodes[to].peer_id);
        debug_assert_eq!(stream.local_id(), &nodes[from].peer_id);

        nodes[from].handler.add_stream(stream);
    }

    let setup_duration = setup_start.elapsed();

    println!("setup finished in {:.2}ms", setup_duration.as_secs_f64() * 1000.0);

    // Prepare the messages burst.
    let burst_ms = options.burst.as_millis().max(1) as u64;
    let max_message_size = options.max_message_size.max(1);

    let mut schedule = Vec::with_capacity(options.messages);
    let mut message_hashes = HashSet::with_capacity(options.messages);

    for index in 0..options.messages {
        let offset = Duration::from_millis(rng.next_u64() % burst_ms);
        let origin = rng.next_u32() as usize % options.nodes;

        let size = 1 + (rng.next_u32() as usize) % max_message_size;

        let mut data = vec![0; 8 + size];

        data[..8].copy_from_slice(&(index as u64).to_le_bytes());

        rng.fill_bytes(&mut data[8..]);

        let message = Message::create(&signing_keys[origin], data)
            .with_context(|| format!("failed to create message {index}"))?;

        message_hashes.insert(*message.hash());

        schedule.push((offset, origin, message));
    }

    schedule.sort_by_key(|(offset, _, _)| *offset);

    // Send messages at random moments within the burst window.
    println!(
        "sending {} messages within {:.2}s...",
        options.messages,
        options.burst.as_secs_f64()
    );

    let burst_start = Instant::now();

    for (offset, origin, message) in schedule {
        let elapsed = burst_start.elapsed();

        if offset > elapsed {
            std::thread::sleep(offset - elapsed);
        }

        let sent_at = Instant::now();
        let hash = *message.hash();

        collector.lock()
            .expect("failed to lock simulation collector")
            .register_sent(hash, origin, sent_at, message.data().len());

        // Keep the message in the origin's own pending messages pool, so a
        // validator which generated the message doesn't lose it.
        nodes[origin].handler.map_pending_messages_mut(&address, |pending| {
            pending.insert(hash, message.clone());
        });

        nodes[origin].handler.send_message(address.clone(), message);
    }

    let burst_actual_duration = burst_start.elapsed();

    println!(
        "burst finished in {:.2}ms, waiting for the network to synchronize...",
        burst_actual_duration.as_secs_f64() * 1000.0
    );

    // Wait until every message is collected by the validator, formed into
    // blocks, and every node knows the whole blockchain history.
    let deadline = Instant::now() + options.timeout;
    let mut fully_synced = false;
    let chain;

    loop {
        match check_sync(&nodes, &address, &message_hashes) {
            Ok(Some(synced_chain)) => {
                chain = synced_chain;
                fully_synced = true;

                break;
            }

            Ok(None) => (),

            Err(err) => return Err(err).context("failed to check network synchronization")
        }

        if Instant::now() >= deadline {
            // Take a snapshot of the current state to still provide useful
            // statistics.
            chain = collect_chain(&nodes[0].storage)
                .context("failed to read validator blockchain history")?;

            break;
        }

        std::thread::sleep(SYNC_POLL_INTERVAL);
    }

    let sync_duration = burst_start.elapsed();
    let total_duration = run_start.elapsed();

    let mut collector = collector.lock()
        .expect("failed to lock simulation collector");

    let sent = std::mem::take(&mut collector.sent);
    let events = std::mem::take(&mut collector.events);


    drop(collector);

    let report = build_report(
        ReportContext {
            options: &options,
            nodes: &nodes,
            edges: &edges,
            target_degree,
            address: &address,
            chain: &chain,
            timings: ReportTimings {
                burst_start,
                setup_duration,
                sync_duration,
                burst_actual_duration,
                fully_synced,
                total_duration,
                started_unix_ms
            }
        },
        sent,
        events
    );

    print_summary(&report);

    if let Some(output) = &options.output {
        if let Some(parent) = output.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| {
                    format!(
                        "failed to create parent folder of '{}'",
                        output.display()
                    )
                })?;
        }

        let json = serde_json::to_string_pretty(&report)
            .context("failed to serialize simulation statistics")?;

        std::fs::write(output, json)
            .with_context(|| {
                format!(
                    "failed to write simulation statistics to '{}'",
                    output.display()
                )
            })?;

        println!();
        println!("Statistics written to '{}'", output.display());
    }

    if !fully_synced {
        anyhow::bail!(
            "network did not fully synchronize in {:.2}s",
            options.timeout.as_secs_f64()
        );
    }

    Ok(())
}

/// Build a random, fully connected network graph.
///
/// Return the list of connections and the target amount of neighbors of each
/// node.
fn build_network(
    rng: &mut ChaCha20Rng,
    nodes: usize,
    sparsity: u8
) -> (Vec<(usize, usize)>, usize) {
    if nodes < 2 {
        return (Vec::new(), 0);
    }

    let max_degree = nodes - 1;

    let target_degree = ((max_degree as f64) * (sparsity as f64 / 100.0))
        .round() as usize;

    let target_degree = target_degree.clamp(1, max_degree);

    let mut adjacency = vec![HashSet::new(); nodes];
    let mut connections = HashSet::new();
    let mut edges = Vec::new();

    // Random spanning tree. It guarantees that the whole network is connected.
    let mut order = (0..nodes).collect::<Vec<_>>();

    for i in (1..order.len()).rev() {
        let j = rng.next_u32() as usize % (i + 1);

        order.swap(i, j);
    }

    for pair in order.windows(2) {
        add_edge(
            pair[0],
            pair[1],
            &mut adjacency,
            &mut connections,
            &mut edges
        );
    }

    // Add random connections until every node has the target amount of
    // neighbors.
    for node in 0..nodes {
        let mut attempts = 0;

        while adjacency[node].len() < target_degree {
            let peer = rng.next_u32() as usize % nodes;

            if peer != node {
                add_edge(
                    node,
                    peer,
                    &mut adjacency,
                    &mut connections,
                    &mut edges
                );
            }

            attempts += 1;

            // Safety valve: must never trigger for a valid graph.
            if attempts > nodes * 16 + 16 {
                break;
            }
        }
    }

    (edges, target_degree)
}

fn add_edge(
    a: usize,
    b: usize,
    adjacency: &mut [HashSet<usize>],
    connections: &mut HashSet<(usize, usize)>,
    edges: &mut Vec<(usize, usize)>
) {
    let connection = (a.min(b), a.max(b));

    if !connections.insert(connection) {
        return;
    }

    adjacency[a].insert(b);
    adjacency[b].insert(a);

    // The lower-indexed node initiates the TCP connection.
    edges.push(connection);
}

/// Check if the network is fully synchronized.
///
/// Return the validator's blockchain history if every message is included in
/// a block and every node knows the whole history.
fn check_sync(
    nodes: &[SimNode],
    address: &Address,
    message_hashes: &HashSet<Hash>
) -> anyhow::Result<Option<Vec<Block>>> {
    let validator = &nodes[0];

    let pending_empty = validator.handler
        .map_pending_messages(address, |pending| pending.is_empty())
        .unwrap_or(false);

    if !pending_empty {
        return Ok(None);
    }

    let chain = collect_chain(&validator.storage)?;

    let mut chain_messages = HashSet::new();

    for block in &chain {
        chain_messages.extend(block.ref_messages().iter().copied());

        chain_messages.extend(
            block.inline_messages()
                .iter()
                .map(|message| *message.hash())
        );
    }

    if !message_hashes.is_subset(&chain_messages) {
        return Ok(None);
    }

    if chain.is_empty() {
        for node in nodes {
            if node.storage.tail_block()
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
                .is_some()
            {
                return Ok(None);
            }
        }

        return Ok(Some(chain));
    }

    let tail = *chain.last()
        .expect("chain is not empty")
        .hash();

    let chain_hashes = chain.iter()
        .map(|block| *block.hash())
        .collect::<HashSet<_>>();

    for node in nodes {
        if node.storage.tail_block()
            .map_err(|err| anyhow::anyhow!(err.to_string()))? != Some(tail)
        {
            return Ok(None);
        }

        for hash in &chain_hashes {
            if !node.storage.has_block(hash)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?
            {
                return Ok(None);
            }
        }
    }

    Ok(Some(chain))
}

/// Read the whole blockchain history from the storage.
fn collect_chain(storage: &RamStorage) -> anyhow::Result<Vec<Block>> {
    let mut chain = Vec::new();

    let mut curr_block = storage.root_block()
        .map_err(|err| anyhow::anyhow!(err.to_string()))?;

    while let Some(hash) = curr_block {
        let Some(block) = storage.read_block(&hash)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?
        else {
            break;
        };

        curr_block = storage.next_block(&hash)
            .map_err(|err| anyhow::anyhow!(err.to_string()))?;

        chain.push(block);
    }

    Ok(chain)
}

/// Amount of messages in a block.
fn block_messages(block: &Block) -> Vec<String> {
    let mut messages = block.ref_messages()
        .iter()
        .map(|hash| hash.to_base64())
        .collect::<Vec<_>>();

    messages.extend(
        block.inline_messages()
            .iter()
            .map(|message| message.hash().to_base64())
    );

    messages
}

/// Hashes of the messages in a block.
fn block_message_hashes(block: &Block) -> Vec<Hash> {
    let mut messages = block.ref_messages().to_vec();

    messages.extend(
        block.inline_messages()
            .iter()
            .map(|message| *message.hash())
    );

    messages
}

/// Timing information of the simulation run.
struct ReportTimings {
    burst_start: Instant,
    setup_duration: Duration,
    sync_duration: Duration,
    burst_actual_duration: Duration,
    fully_synced: bool,
    total_duration: Duration,
    started_unix_ms: u128
}

/// Input data of the simulation report.
struct ReportContext<'a> {
    options: &'a SimulateOptions,
    nodes: &'a [SimNode],
    edges: &'a [(usize, usize)],
    target_degree: usize,
    address: &'a Address,
    chain: &'a [Block],
    timings: ReportTimings
}

fn build_report(
    context: ReportContext<'_>,
    sent: Vec<SentMessage>,
    mut events: Vec<RawEvent>
) -> SimulationReport {
    let ReportContext {
        options,
        nodes,
        edges,
        target_degree,
        address,
        chain,
        timings
    } = context;

    let ReportTimings {
        burst_start,
        setup_duration,
        sync_duration,
        burst_actual_duration,
        fully_synced,
        total_duration,
        started_unix_ms
    } = timings;

    let peer_to_node = nodes.iter()
        .map(|node| (node.peer_id, node.index))
        .collect::<HashMap<_, _>>();

    let mut sent_counts = vec![0; nodes.len()];

    for message in &sent {
        sent_counts[message.origin] += 1;
    }

    // Prepare message reports. The origin of each message is registered as
    // the first step of its network path.
    let mut message_index = HashMap::with_capacity(sent.len());
    let mut messages = Vec::with_capacity(sent.len());

    for message in &sent {
        let at_ms = message.at.saturating_duration_since(burst_start)
            .as_secs_f64() * 1000.0;

        message_index.insert(message.hash, messages.len());

        messages.push(MessageReport {
            hash: message.hash.to_base64(),
            size: message.size,
            origin: message.origin,
            sent_ms: at_ms,
            accepted: vec![AcceptanceReport {
                node: message.origin,
                peer: None,
                at_ms
            }],
            block: None,
            block_created_ms: None,
            propagation_ms: None,
            to_block_ms: None,
            to_all_nodes_ms: None
        });
    }

    // Sort the raw events chronologically.
    events.sort_by_key(|event| event.at);

    let mut block_reports = HashMap::<Hash, BlockReport>::new();
    let mut node_acc = vec![NodeAcc::default(); nodes.len()];

    for raw in events {
        let at_ms = raw.at.saturating_duration_since(burst_start)
            .as_secs_f64() * 1000.0;

        match raw.event {
            NodeEvent::MessageAccepted {
                message_hash,
                peer_id,
                ..
            } => {
                let Some(&index) = message_index.get(&message_hash) else {
                    continue;
                };

                messages[index].accepted.push(AcceptanceReport {
                    node: raw.node,
                    peer: peer_id.and_then(|id| peer_to_node.get(&id).copied()),
                    at_ms
                });

                node_acc[raw.node].messages_received += 1;
            }

            NodeEvent::BlockAccepted {
                block,
                peer_id,
                ..
            } => {
                let entry = block_reports
                    .entry(*block.hash())
                    .or_insert_with(|| BlockReport::from_block(&block));

                // Blocks issued by the local validator have no sender.
                if peer_id.is_none() {
                    entry.created_ms = Some(at_ms);
                }

                entry.accepted.push(AcceptanceReport {
                    node: raw.node,
                    peer: peer_id.and_then(|id| peer_to_node.get(&id).copied()),
                    at_ms
                });

                node_acc[raw.node].blocks_received += 1;
                node_acc[raw.node].first_block_ms = Some(
                    node_acc[raw.node].first_block_ms
                        .map_or(at_ms, |first| first.min(at_ms))
                );
                node_acc[raw.node].last_block_ms = Some(
                    node_acc[raw.node].last_block_ms
                        .map_or(at_ms, |last| last.max(at_ms))
                );
            }
        }
    }

    // Merge the validator's history into the collected block reports.
    for block in chain {
        let entry = block_reports
            .entry(*block.hash())
            .or_insert_with(|| BlockReport::from_block(block));

        entry.prev_hash = block.prev_hash().to_base64();
        entry.timestamp = block.timestamp().unix_timestamp();
        entry.messages = block_messages(block);
    }

    // Link messages to the blocks which include them.
    for block in chain {
        let hash = *block.hash();

        let Some(report) = block_reports.get(&hash) else {
            continue;
        };

        let created_ms = report.created_ms;

        let all_nodes_ms = if report.accepted.len() == nodes.len() {
            report.accepted
                .iter()
                .map(|acceptance| acceptance.at_ms)
                .fold(None, |acc: Option<f64>, value| {
                    Some(acc.map_or(value, |acc| acc.max(value)))
                })
        } else {
            None
        };

        for message_hash in block_message_hashes(block) {
            let Some(&index) = message_index.get(&message_hash) else {
                continue;
            };

            messages[index].block = Some(hash.to_base64());
            messages[index].block_created_ms = created_ms;

            messages[index].to_block_ms = created_ms
                .map(|created| (created - messages[index].sent_ms).max(0.0));

            messages[index].to_all_nodes_ms = all_nodes_ms
                .map(|at| (at - messages[index].sent_ms).max(0.0));
        }
    }

    // Calculate message propagation latencies.
    for message in &mut messages {
        let last_acceptance = message.accepted
            .iter()
            .filter(|acceptance| {
                !(acceptance.node == message.origin && acceptance.peer.is_none())
            })
            .map(|acceptance| acceptance.at_ms)
            .fold(None, |acc: Option<f64>, value| {
                Some(acc.map_or(value, |acc| acc.max(value)))
            });

        message.propagation_ms = last_acceptance
            .map(|at| (at - message.sent_ms).max(0.0));

        message.accepted.sort_by(|a, b| a.at_ms.total_cmp(&b.at_ms));
    }

    // Calculate block propagation latencies.
    for report in block_reports.values_mut() {
        report.accepted.sort_by(|a, b| a.at_ms.total_cmp(&b.at_ms));

        report.propagation_ms = match (report.created_ms, report.accepted.len()) {
            (Some(created), accepted) if accepted == nodes.len() => {
                report.accepted
                    .iter()
                    .map(|acceptance| acceptance.at_ms)
                    .fold(None, |acc: Option<f64>, value| {
                        Some(acc.map_or(value, |acc| acc.max(value)))
                    })
                    .map(|last| (last - created).max(0.0))
            }

            _ => None
        };
    }

    // Time when each node received the tail block of the blockchain.
    let mut node_synced_ms = vec![None; nodes.len()];

    if let Some(tail) = chain.last()
        && let Some(report) = block_reports.get(tail.hash())
    {
        for acceptance in &report.accepted {
            node_synced_ms[acceptance.node] = Some(acceptance.at_ms);
        }
    }

    let mut node_reports = Vec::with_capacity(nodes.len());

    for node in nodes {
        let mut peers = edges.iter()
            .filter_map(|&(from, to)| {
                if from == node.index {
                    Some(to)
                } else if to == node.index {
                    Some(from)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        peers.sort_unstable();
        peers.dedup();

        node_reports.push(NodeReport {
            index: node.index,
            peer_id: base64::encode(node.peer_id),
            listen_addr: node.listen_addr.to_string(),
            validator: node.index == 0,
            peers,
            messages_sent: sent_counts[node.index],
            messages_received: node_acc[node.index].messages_received,
            blocks_received: node_acc[node.index].blocks_received,
            first_block_ms: node_acc[node.index].first_block_ms,
            last_block_ms: node_acc[node.index].last_block_ms,
            synced_ms: node_synced_ms[node.index]
        });
    }

    messages.sort_by(|a, b| {
        a.sent_ms.total_cmp(&b.sent_ms)
            .then_with(|| a.hash.cmp(&b.hash))
    });

    let mut blocks = block_reports.into_values().collect::<Vec<_>>();

    blocks.sort_by(|a, b| {
        match (a.created_ms, b.created_ms) {
            (Some(a), Some(b)) => a.total_cmp(&b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal
        }
        .then_with(|| a.hash.cmp(&b.hash))
    });

    let summary = SummaryReport {
        message_send_ms: stats(messages.iter().map(|m| m.sent_ms)),
        message_propagation_ms: stats(messages.iter().filter_map(|m| m.propagation_ms)),
        message_to_block_ms: stats(messages.iter().filter_map(|m| m.to_block_ms)),
        message_to_all_nodes_ms: stats(messages.iter().filter_map(|m| m.to_all_nodes_ms)),
        block_propagation_ms: stats(blocks.iter().filter_map(|b| b.propagation_ms)),
        node_sync_ms: stats(node_synced_ms.into_iter().flatten()),
        messages_per_block: stats(chain.iter().map(|block| {
            (block.ref_messages().len() + block.inline_messages().len()) as f64
        }))
    };

    let edges: Vec<EdgeReport> = edges.iter()
        .map(|&(from, to)| EdgeReport {
            from,
            to,
            from_addr: nodes[from].listen_addr.to_string(),
            to_addr: nodes[to].listen_addr.to_string()
        })
        .collect();

    SimulationReport {
        meta: MetaReport {
            started_at_unix_ms: started_unix_ms,
            seed: options.seed,
            message_count: options.messages,
            burst_duration_ms: options.burst.as_secs_f64() * 1000.0,
            validator_wait_ms: options.validator_wait.as_secs_f64() * 1000.0,
            max_message_size: options.max_message_size,
            setup_duration_ms: setup_duration.as_secs_f64() * 1000.0,
            burst_actual_duration_ms: burst_actual_duration.as_secs_f64() * 1000.0,
            fully_synced,
            sync_duration_ms: sync_duration.as_secs_f64() * 1000.0,
            total_duration_ms: total_duration.as_secs_f64() * 1000.0,
            block_count: chain.len()
        },

        network: NetworkReport {
            address: address.to_base64(),
            validator: 0,
            nodes: nodes.len(),
            connections: edges.len(),
            sparsity_percent: options.sparsity,
            target_degree,
            edges
        },

        nodes: node_reports,
        messages,
        blocks,
        summary
    }
}

#[derive(Clone, Default)]
struct NodeAcc {
    messages_received: usize,
    blocks_received: usize,
    first_block_ms: Option<f64>,
    last_block_ms: Option<f64>
}

impl BlockReport {
    fn from_block(block: &Block) -> Self {
        Self {
            hash: block.hash().to_base64(),
            prev_hash: block.prev_hash().to_base64(),
            timestamp: block.timestamp().unix_timestamp(),
            messages: block_messages(block),
            created_ms: None,
            accepted: Vec::new(),
            propagation_ms: None
        }
    }
}

/// Calculate a summary of the provided values.
fn stats(values: impl IntoIterator<Item = f64>) -> StatsReport {
    let mut values = values.into_iter()
        .filter(|value| value.is_finite())
        .collect::<Vec<_>>();

    if values.is_empty() {
        return StatsReport::default();
    }

    values.sort_by(f64::total_cmp);

    let count = values.len();
    let mean = values.iter().sum::<f64>() / count as f64;

    StatsReport {
        count,
        min: values[0],
        mean,
        p50: percentile(&values, 50.0),
        p90: percentile(&values, 90.0),
        p99: percentile(&values, 99.0),
        max: values[count - 1]
    }
}

fn percentile(sorted: &[f64], percent: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }

    let rank = (percent / 100.0 * sorted.len() as f64).ceil() as usize;

    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn print_stats(label: &str, stats: &StatsReport, unit: &str) {
    if stats.count == 0 {
        println!("  {label}: -");

        return;
    }

    println!(
        "  {label}: min {:.2}{unit}  p50 {:.2}{unit}  p90 {:.2}{unit}  p99 {:.2}{unit}  max {:.2}{unit}  mean {:.2}{unit}",
        stats.min,
        stats.p50,
        stats.p90,
        stats.p99,
        stats.max,
        stats.mean
    );
}

fn print_summary(report: &SimulationReport) {
    let meta = &report.meta;
    let network = &report.network;
    let summary = &report.summary;

    println!();
    println!("Simulation finished");

    println!(
        "          Network: {} nodes, {} connections, sparsity {}% (target degree {})",
        network.nodes,
        network.connections,
        network.sparsity_percent,
        network.target_degree
    );

    println!(
        "          Address: {}", network.address
    );

    println!(
        "            Setup: {:.2}ms, burst: {:.2}ms ({:.2}ms actual)",
        meta.setup_duration_ms,
        meta.burst_duration_ms,
        meta.burst_actual_duration_ms
    );

    println!(
        "         Messages: {} sent, {} blocks issued",
        meta.message_count,
        meta.block_count
    );

    println!(
        "  Synchronization: {} at {:.2}ms since burst start (total {:.2}ms)",
        if meta.fully_synced {
            "fully synchronized"
        } else {
            "NOT fully synchronized"
        },
        meta.sync_duration_ms,
        meta.total_duration_ms
    );

    println!();
    println!("Statistics (ms since burst start):");

    print_stats("                  message send time", &summary.message_send_ms, "ms");
    print_stats("   message propagation to last node", &summary.message_propagation_ms, "ms");
    print_stats("         message -> block inclusion", &summary.message_to_block_ms, "ms");
    print_stats("  message -> every node (via block)", &summary.message_to_all_nodes_ms, "ms");
    print_stats("    block propagation to every node", &summary.block_propagation_ms, "ms");
    print_stats("                node full sync time", &summary.node_sync_ms, "ms");
    print_stats("                 messages per block", &summary.messages_per_block, "");
}
