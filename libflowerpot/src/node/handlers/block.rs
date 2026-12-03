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

use crate::crypto::base64;
use crate::crypto::hash::Hash;
use crate::address::Address;
use crate::block::Block;
use crate::storage::StorageWriteResult;
use crate::protocol::network::PacketStream;
use crate::protocol::packets::Packet;
use crate::node::{NodeHandler, NodeEvent};

/// Handle `Block` packet.
///
/// Return `false` if critical error occured and node connection must be
/// terminated.
pub fn handle(
    stream: &mut PacketStream,
    handler: &NodeHandler,
    address: Address,
    block: Block
) -> bool {
    #[cfg(feature = "tracing")]
    tracing::debug!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        address = address.to_base64(),
        block_hash = block.hash().to_base64(),
        "handle Block packet"
    );

    // Verify the block and obtain its hash.
    let (is_valid, block_address) = match block.verify() {
        Ok(result) => result,

        Err(err) => {
            #[cfg(feature = "tracing")]
            tracing::warn!(
                ?err,
                local_id = base64::encode(stream.local_id()),
                peer_id = base64::encode(stream.peer_id()),
                address = address.to_base64(),
                block_hash = block.hash().to_base64(),
                "failed to verify received block"
            );

            return true;
        }
    };

    // Skip the block if it's invalid or has different signer.
    if !is_valid || block_address != address {
        #[cfg(feature = "tracing")]
        tracing::warn!(
            local_id = base64::encode(stream.local_id()),
            peer_id = base64::encode(stream.peer_id()),
            address = address.to_base64(),
            block_hash = block.hash().to_base64(),
            "received invalid block"
        );

        return true;
    }

    #[cfg(feature = "tracing")]
    tracing::info!(
        local_id = base64::encode(stream.local_id()),
        peer_id = base64::encode(stream.peer_id()),
        address = address.to_base64(),
        block_hash = block.hash().to_base64(),
        "received valid block"
    );

    // Try to write this block.
    let write_result = handler.map_storage(
        address.clone(),
        |storage| storage.write_block(&block)
    );

    match write_result {
        Some(Ok(StorageWriteResult::Success)) => {
            #[cfg(feature = "tracing")]
            tracing::info!(
                local_id = base64::encode(stream.local_id()),
                peer_id = base64::encode(stream.peer_id()),
                address = address.to_base64(),
                block_hash = block.hash().to_base64(),
                "indexed block in tracker"
            );

            // Notify event handlers about the newly accepted block.
            handler.options.emit(NodeEvent::BlockAccepted {
                address: address.clone(),
                block: Box::new(block.clone()),
                peer_id: Some(*stream.peer_id())
            });

            // Remove this block from the wanted blocks table.
            if let Some(wanted) = handler.wanted_blocks.write()
                .expect("failed to lock wanted blocks table")
                .get_mut(&address)
            {
                wanted.remove(block.hash());
            }

            // Ask the sender for the blocks which were waiting for this one.
            let successors = handler.wanted_blocks.write()
                .expect("failed to lock wanted blocks table")
                .get_mut(&address)
                .map(|wanted| {
                    let successors = wanted.iter()
                        .filter(|(_, prev_hash)| *prev_hash == block.hash())
                        .map(|(hash, _)| *hash)
                        .collect::<Vec<Hash>>();

                    for hash in &successors {
                        wanted.remove(hash);
                    }

                    successors
                })
                .unwrap_or_default();

            for hash in successors {
                if let Err(err) = stream.send(Packet::AskBlock {
                    address: address.clone(),
                    hash
                }) {
                    #[cfg(feature = "tracing")]
                    tracing::error!(
                        ?err,
                        local_id = base64::encode(stream.local_id()),
                        peer_id = base64::encode(stream.peer_id()),
                        address = address.to_base64(),
                        "failed to send AskBlock packet"
                    );
                }
            }

            // If we've written the block to the storage then broadcast it
            // further.
            super::broadcast(
                &handler.streams,
                &[*stream.peer_id()],
                &Packet::Block {
                    address,
                    block
                }
            );
        }

        Some(Ok(StorageWriteResult::BlockAlreadyStored)) => {
            #[cfg(feature = "tracing")]
            tracing::info!(
                local_id = base64::encode(stream.local_id()),
                peer_id = base64::encode(stream.peer_id()),
                address = address.to_base64(),
                block_hash = block.hash().to_base64(),
                "block was already stored"
            );

            // Forget this block in the wanted blocks table since it's stored
            // now.
            if let Some(wanted) = handler.wanted_blocks.write()
                .expect("failed to lock wanted blocks table")
                .get_mut(&address)
            {
                wanted.remove(block.hash());
            }
        }

        Some(Ok(StorageWriteResult::OutOfHistoryBlock | StorageWriteResult::NotRootBlock)) => {
            // We can't chain this block to our history. Remember it and ask
            // the sender for the missing predecessor. Once the predecessor is
            // stored, we'll ask for this block again.
            let prev_hash = *block.prev_hash();

            handler.wanted_blocks.write()
                .expect("failed to lock wanted blocks table")
                .entry(address.clone())
                .or_default()
                .insert(*block.hash(), prev_hash);

            if let Err(err) = stream.send(Packet::AskBlock {
                address,
                hash: prev_hash
            }) {
                #[cfg(feature = "tracing")]
                tracing::error!(
                    ?err,
                    local_id = base64::encode(stream.local_id()),
                    peer_id = base64::encode(stream.peer_id()),
                    "failed to send AskBlock packet"
                );
            }
        }

        Some(Ok(result)) => {
            #[cfg(feature = "tracing")]
            tracing::warn!(
                local_id = base64::encode(stream.local_id()),
                peer_id = base64::encode(stream.peer_id()),
                address = address.to_base64(),
                block_hash = block.hash().to_base64(),
                ?result,
                "block was not indexed in tracker"
            );
        }

        Some(Err(err)) => {
            #[cfg(feature = "tracing")]
            tracing::warn!(
                ?err,
                local_id = base64::encode(stream.local_id()),
                peer_id = base64::encode(stream.peer_id()),
                address = address.to_base64(),
                block_hash = block.hash().to_base64(),
                "failed to write block to the tracker"
            );
        }

        None => ()
    }

    true
}
