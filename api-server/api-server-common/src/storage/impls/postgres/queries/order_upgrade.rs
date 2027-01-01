// Copyright (c) 2026 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::collections::BTreeMap;

use common::{
    address::Address,
    chain::{
        AccountCommand, Block, ChainConfig, OrderAccountCommand, OrderId, TxInput, TxOutput,
        make_order_id,
    },
    primitives::{BlockHeight, Idable},
};
use serialization::Encode;

use super::{ORDER_OWNER_INDEX, QueryFromConnection};
use crate::storage::storage_api::ApiServerStorageError;

// The history table records only the final update to an order at a given height.
// Reproduce that ordering, including a creation and conclusion in the same block.
fn order_updates(block: &Block) -> Result<BTreeMap<OrderId, bool>, ApiServerStorageError> {
    let mut updates = BTreeMap::new();
    for signed in block.transactions() {
        let tx = signed.transaction();
        for input in tx.inputs() {
            match input {
                TxInput::AccountCommand(_, AccountCommand::ConcludeOrder(id))
                | TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(id)) => {
                    updates.insert(*id, true);
                }
                TxInput::AccountCommand(_, AccountCommand::FillOrder(id, ..))
                | TxInput::OrderAccountCommand(
                    OrderAccountCommand::FillOrder(id, _) | OrderAccountCommand::FreezeOrder(id),
                ) => {
                    updates.insert(*id, false);
                }
                _ => {}
            }
        }
        if tx.outputs().iter().any(|output| matches!(output, TxOutput::CreateOrder(_))) {
            updates.insert(
                make_order_id(tx.inputs())
                    .map_err(|e| ApiServerStorageError::InvalidBlock(e.to_string()))?,
                false,
            );
        }
    }
    Ok(updates)
}

fn storage_error(err: tokio_postgres::Error) -> ApiServerStorageError {
    ApiServerStorageError::LowLevelStorageError(err.to_string())
}

impl QueryFromConnection<'_, '_> {
    /// Called under the scanner's single-writer lock before normal indexing. NULL
    /// marks unprocessed history rows. Commit each batch independently so restart
    /// never needs a genesis rescan. Publish the new cache and version together.
    pub(crate) async fn upgrade_order_index(
        &mut self,
        cfg: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let genesis: Vec<u8> = self
            .tx
            .query_one("SELECT block_id FROM ml.genesis", &[])
            .await
            .map_err(storage_error)?
            .get(0);
        if genesis != cfg.genesis_block_id().encode()
            || self.get_storage_version().await? != Some(31)
        {
            return Err(ApiServerStorageError::InitializationError(
                "Unexpected genesis or version during order migration".into(),
            ));
        }
        // DDL and cache publication can exceed the normal 60-second query budget.
        // Bound lock waits separately and never change the pooled session defaults.
        self.just_execute("SET LOCAL lock_timeout = '5s'").await?;
        self.just_execute("SET LOCAL statement_timeout = '15min'").await?;
        let started: bool = self
            .tx
            .query_one(
                "SELECT to_regclass('ml.pending_order_heights') IS NOT NULL",
                &[],
            )
            .await
            .map_err(storage_error)?
            .get(0);
        if !started {
            logging::log::info!("Preparing order history upgrade from storage version 31");
            self.just_execute("ALTER TABLE ml.orders ADD COLUMN concluded boolean").await?;
            self.just_execute(
                "CREATE INDEX pending_order_heights ON ml.orders (block_height)
                               WHERE concluded IS NULL",
            )
            .await?;
            return Ok(());
        }
        let heights = self
            .tx
            .query(
                "SELECT DISTINCT block_height FROM ml.orders WHERE concluded IS NULL
             ORDER BY block_height LIMIT 128",
                &[],
            )
            .await
            .map_err(storage_error)?;
        if heights.is_empty() {
            logging::log::info!("Rebuilding latest order index for storage version 32");
            return self.finish_order_upgrade().await;
        }
        logging::log::info!(
            "Upgrading order history at {} heights, starting at {}",
            heights.len(),
            heights[0].get::<_, i64>(0)
        );
        for row in heights {
            let height: i64 = row.get(0);
            let mismatch = || {
                ApiServerStorageError::InitializationError(format!(
                    "Cannot verify order history at height {height}"
                ))
            };
            let h = BlockHeight::new(height.try_into().map_err(|_| mismatch())?);
            let id = self.get_main_chain_block_id(h).await?.ok_or_else(mismatch)?;
            let info = self.get_block(id).await?.ok_or_else(mismatch)?;
            if info.height != Some(h) || info.block.block.get_id() != id {
                return Err(mismatch());
            }
            let mut updates = order_updates(&info.block.block)?;
            let rows = self
                .tx
                .query(
                    "SELECT order_id FROM ml.orders WHERE block_height = $1 AND concluded IS NULL",
                    &[&height],
                )
                .await
                .map_err(storage_error)?;
            for row in rows {
                let encoded: String = row.get(0);
                let order = Address::<OrderId>::from_string(cfg, &encoded)
                    .map_err(|_| mismatch())?
                    .into_object();
                let concluded = updates.remove(&order).ok_or_else(mismatch)?;
                self.tx.execute(
                    "UPDATE ml.orders SET concluded = $3 WHERE order_id = $1 AND block_height = $2",
                    &[&encoded, &height, &concluded],
                ).await.map_err(storage_error)?;
            }
            if !updates.is_empty() {
                return Err(mismatch());
            }
        }
        Ok(())
    }

    async fn finish_order_upgrade(&mut self) -> Result<(), ApiServerStorageError> {
        self.just_execute("ALTER TABLE ml.orders ALTER COLUMN concluded SET NOT NULL")
            .await?;
        self.just_execute("DROP INDEX ml.pending_order_heights").await?;
        self.just_execute("DELETE FROM ml.latest_orders_cache").await?;
        self.just_execute(
            "ALTER TABLE ml.latest_orders_cache
            ADD COLUMN conclude_destination bytea NOT NULL, ADD COLUMN concluded boolean NOT NULL",
        )
        .await?;
        self.just_execute("INSERT INTO ml.latest_orders_cache
            (order_id, block_height, creation_block_height, ask_currency, ask_balance, give_currency, give_balance, frozen, conclude_destination, concluded)
            SELECT DISTINCT ON (order_id) order_id, block_height, creation_block_height, ask_currency,
                ask_balance::numeric, give_currency, give_balance::numeric, frozen, conclude_destination, concluded
            FROM ml.orders ORDER BY order_id, block_height DESC").await?;
        self.just_execute(ORDER_OWNER_INDEX).await?;
        self.tx
            .execute(
                "UPDATE ml.misc_data SET value = $1 WHERE name = 'version'",
                &[&32u32.encode()],
            )
            .await
            .map_err(storage_error)?;
        Ok(())
    }
}
