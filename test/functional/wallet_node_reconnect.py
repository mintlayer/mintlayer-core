#!/usr/bin/env python3
#  Copyright (c) 2026 RBB S.r.l
#  opensource@mintlayer.org
#  SPDX-License-Identifier: MIT
#  Licensed under the MIT License;
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#  https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""A running RPC wallet must follow the node across restarts and cookie rotations."""

import asyncio
from pathlib import Path
import shutil

from test_framework.mintlayer import ATOMS_PER_COIN, block_input_data_obj, make_tx, reward_input, tx_input
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet_rpc_controller import WalletRpcController


class WalletNodeReconnect(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["--blockprod-min-peers-to-produce-blocks=0"]]

    def run_test(self):
        asyncio.run(self.async_test())

    def mine(self):
        node = self.nodes[0]
        data = block_input_data_obj.encode({"PoW": {"reward_destination": "AnyoneCanSpend"}})
        block = node.blockprod_generate_block(data.to_hex()[2:], [], [], "FillSpaceFromMempool")
        node.chainstate_submit_block(block)
        tip = node.chainstate_best_block_id()
        self.wait_until(lambda: node.mempool_local_best_block_id() == tip)
        return tip

    async def async_test(self):
        node = self.nodes[0]
        genesis = node.chainstate_best_block_id()
        # Publish the rotated test cookie only after changing chain/mempool state.
        # This makes the gap deterministic regardless of the reconnect timer.
        cookie = Path(node.datadir) / ".cookie"
        wallet_cookie = cookie.with_name("wallet-node.cookie")

        def publish_cookie():
            tmp = wallet_cookie.with_suffix(".tmp")
            tmp.touch(mode=0o600, exist_ok=False)
            shutil.copyfile(cookie, tmp)
            tmp.replace(wallet_cookie)

        publish_cookie()
        args = ["--node-rpc-cookie-file", str(wallet_cookie)]
        async with WalletRpcController(node, self.config, self.log, wallet_args=args) as wallet:
            pid = wallet.process.pid
            call = wallet._write_command
            await wallet.create_wallet()
            key = await wallet.new_public_key()
            destination = {"PublicKey": {"key": {"Secp256k1Schnorr": {"pubkey_data": key}}}}
            info = call("wallet_info")["result"]

            def expect_synced(tip):
                # Do not call wallet_sync: the background worker must catch up on its own.
                self.wait_until(lambda: call("node_best_block_id").get("result") == tip, timeout=60)
                self.wait_until(lambda: call("wallet_best_block")["result"]["id"] == tip, timeout=30)
                assert_equal(wallet.process.pid, pid)
                assert wallet.process.returncode is None

            def mempool_balance():
                return call("account_balance", [0, ["InMempool"], "Unlocked"])["result"]["coins"]["atoms"]

            first = self.mine()
            expect_synced(first)
            self.stop_node(0)
            assert "error" in call("node_best_block_id")
            assert_equal(call("wallet_info")["result"], info)
            self.start_node(0)
            self.mine()
            tip = self.mine()
            tx, txid = make_tx([reward_input(genesis)], [{"Transfer": [{"Coin": ATOMS_PER_COIN}, destination]}])
            node.mempool_submit_transaction(tx, {})
            assert "error" in call("node_best_block_id")
            publish_cookie()
            expect_synced(tip)
            self.wait_until(lambda: mempool_balance() == str(ATOMS_PER_COIN))

            # The next outage loses this unconfirmed payment and replaces the last block.
            self.restart_node(0)
            assert not node.mempool_contains_tx(txid)
            node.chainstate_invalidate_block(tip)
            self.wait_until(lambda: node.mempool_local_best_block_id() == node.chainstate_best_block_id())
            # Include a different payment so the new block cannot have the old id.
            replacement, parent = make_tx([reward_input(genesis)], [10 * ATOMS_PER_COIN, 5 * ATOMS_PER_COIN])
            node.mempool_submit_transaction(replacement, {})
            new_tip = self.mine()
            assert new_tip != tip
            publish_cookie()
            expect_synced(new_tip)
            self.wait_until(lambda: mempool_balance() == "0")
            assert_equal(call("wallet_info")["result"], info)
            # A payment made *after* catch-up must arrive over the new subscription.
            payment, _ = make_tx([tx_input(parent)], [{"Transfer": [{"Coin": 2 * ATOMS_PER_COIN}, destination]}])
            node.mempool_submit_transaction(payment, {})
            self.wait_until(lambda: mempool_balance() == str(2 * ATOMS_PER_COIN))
            expect_synced(self.mine())
            assert_equal(await wallet.get_balance(), "Coins amount: 2")
            self.stop_node(0)
            assert "error" in call("node_best_block_id")
        # Shutdown must not wait for the node to come back.
        assert_equal(wallet.process.returncode, 0)
        self.start_node(0)


if __name__ == "__main__":
    WalletNodeReconnect().main()
