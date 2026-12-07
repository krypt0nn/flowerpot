// SPDX-License-Identifier: GPL-3.0-or-later
//
// libflowerpot
// Copyright (C) 2025 - 2026  Nikita Podvirnyi <krypt0nn@vk.ru>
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

use std::collections::HashSet;

use crate::crypto::base64;
use crate::protocol::network::PacketStream;
use crate::protocol::packets::Packet;
use crate::node::NodeHandler;

/// Handle `AskNodes` packet.
///
/// Responds with addresses of the most recently active network nodes known to
/// this node. The amount of returned addresses is limited by both the requested
/// `max_nodes` value and the `NodeOptions::max_output_nodes` option.
///
/// Connected peers are reported using their socket addresses as seen by this
/// node. For a peer which accepted our connection it's the address it listens
/// on, while for a peer which dialed us it's its ephemeral address, which may
/// not be reachable by other nodes.
///
/// Return `false` if critical error occured and node connection must be
/// terminated.
pub fn handle(
    stream: &mut PacketStream,
    handler: &NodeHandler,
    max_nodes: u64
) -> bool {
    #[cfg(feature = "tracing")]
    tracing::debug!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        ?max_nodes,
        "handle AskNodes packet"
    );

    let max_nodes = usize::try_from(max_nodes)
        .unwrap_or(usize::MAX)
        .min(handler.options.max_output_nodes);

    let requester_id = *stream.peer_id();
    let requester_addr = stream.peer_addr().ok();

    let mut seen = HashSet::with_capacity(max_nodes);
    let mut nodes = Vec::with_capacity(max_nodes);

    // Known nodes are ordered by their activity, so the most recent ones are
    // shared first.
    for node in handler.known_nodes_info().iter() {
        if nodes.len() >= max_nodes {
            break;
        }

        // The requester doesn't need its own address.
        if node.peer_id() == Some(&requester_id)
            || Some(node.address()) == requester_addr
        {
            continue;
        }

        if node.address().port() != 0
            && !node.address().ip().is_unspecified()
            && seen.insert(node.address())
            {
            nodes.push(node.address());
        }
    }

    #[cfg(feature = "tracing")]
    tracing::debug!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        nodes = nodes.len(),
        "send Nodes packet"
    );

    if let Err(err) = stream.send(Packet::Nodes {
        nodes: nodes.into_boxed_slice()
    }) {
        #[cfg(feature = "tracing")]
        tracing::error!(
            ?err,
            local_id = base64::encode(stream.local_id()),
            peer_id = base64::encode(stream.peer_id()),
            "failed to send Nodes packet"
        );

        return false;
    }

    true
}
