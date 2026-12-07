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

use std::net::SocketAddr;

use crate::crypto::base64;
use crate::protocol::network::PacketStream;
use crate::node::NodeHandler;

/// Handle `Nodes` packet.
///
/// Return `false` if critical error occured and node connection must be
/// terminated.
pub fn handle(
    stream: &mut PacketStream,
    handler: &NodeHandler,
    nodes: &[SocketAddr]
) -> bool {
    #[cfg(feature = "tracing")]
    tracing::debug!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        nodes = nodes.len(),
        "handle Nodes packet"
    );

    // Addresses of our own endpoints are useless in the known nodes list.
    let peer_addr = stream.peer_addr().ok();
    let local_addr = stream.local_addr().ok();

    let addresses = nodes.iter()
        .copied()
        .filter(|address| Some(*address) != peer_addr)
        .filter(|address| Some(*address) != local_addr)
        .filter(|address| address.port() != 0 && !address.ip().is_unspecified())
        .collect::<Vec<SocketAddr>>();

    let added = handler.add_known_nodes(&addresses);

    #[cfg(feature = "tracing")]
    tracing::debug!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        nodes = nodes.len(),
        added,
        "learned new network nodes"
    );

    true
}
