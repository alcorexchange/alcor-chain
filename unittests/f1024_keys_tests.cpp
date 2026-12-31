#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/key_types.hpp>
#include <eosio/chain/snapshot.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/falcon1024.hpp>
#include <fc/io/raw.hpp>

#include <boost/test/unit_test.hpp>

#include <test_contracts.hpp>
#include "snapshot_suites.hpp"
#include "snapshot_tester.hpp"

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;
using mvo = fc::mutable_variant_object;

namespace {

   const symbol tkn = symbol(4, "TKN");

   private_key_type f1024_key() {
      return private_key_type::generate<fc::f1024::private_key_shim>();
   }

   signature_type flip_body(const signature_type& sig) {
      auto bytes = fc::raw::pack(sig);
      bytes.at(80) ^= 1;
      return fc::raw::unpack<signature_type>(bytes);
   }

   struct f1024_tester : validating_tester {
      const private_key_type user_key = f1024_key();
      const private_key_type hybrid_k1 = private_key_type::generate();
      const private_key_type hybrid_f1024 = f1024_key();

      f1024_tester() {
         create_accounts({"eosio.token"_n});
         set_code("eosio.token"_n, test_contracts::eosio_token_wasm());
         set_abi("eosio.token"_n, test_contracts::eosio_token_abi());

         create_account_with_key("faluser"_n, user_key.get_public_key());
         authority hybrid(2, {{hybrid_k1.get_public_key(), 1}, {hybrid_f1024.get_public_key(), 1}});
         hybrid.sort_fields();
         create_account_with_authority("falhyb"_n, hybrid);

         push_action("eosio.token"_n, "create"_n, "eosio.token"_n,
                     mvo()("issuer", "eosio.token")("maximum_supply", "1000000.0000 TKN"));
         push_action("eosio.token"_n, "issue"_n, "eosio.token"_n,
                     mvo()("to", "eosio.token")("quantity", "1000.0000 TKN")("memo", ""));
         push_action("eosio.token"_n, "transfer"_n, "eosio.token"_n,
                     mvo()("from", "eosio.token")("to", "faluser")("quantity", "100.0000 TKN")("memo", ""));
         push_action("eosio.token"_n, "transfer"_n, "eosio.token"_n,
                     mvo()("from", "eosio.token")("to", "falhyb")("quantity", "100.0000 TKN")("memo", ""));
         produce_block();
      }

      transaction_trace_ptr create_account_with_key(account_name a, const public_key_type& key) {
         return create_account_with_authority(a, authority(key));
      }

      transaction_trace_ptr create_account_with_authority(account_name a, const authority& auth) {
         signed_transaction trx;
         trx.actions.emplace_back(vector<permission_level>{{config::system_account_name, config::active_name}},
                                  newaccount{
                                     .creator = config::system_account_name,
                                     .name    = a,
                                     .owner   = auth,
                                     .active  = auth,
                                  });
         set_transaction_headers(trx);
         trx.sign(get_private_key(config::system_account_name, "active"), get_chain_id());
         return push_transaction(trx);
      }

      signed_transaction transfer_trx(account_name from, account_name to, const std::string& quantity) {
         signed_transaction trx;
         trx.actions.emplace_back(get_action("eosio.token"_n, "transfer"_n, {{from, config::active_name}},
                                             mvo()("from", from)("to", to)("quantity", quantity)("memo", "f1024")));
         set_transaction_headers(trx);
         return trx;
      }

      transaction_trace_ptr transfer(account_name from, account_name to, const std::string& quantity, const private_key_type& key) {
         auto trx = transfer_trx(from, to, quantity);
         trx.sign(key, get_chain_id());
         return push_transaction(trx);
      }

      asset balance(account_name a) {
         return get_currency_balance("eosio.token"_n, tkn, a);
      }
   };

   const char f1024_verify_wast[] = R"=====(
(module
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (import "env" "f1024_verify" (func $f1024_verify (param i32 i32 i32 i32 i32 i32) (result i32)))
 (memory $0 3)
 (data (i32.const 0) "f1024_verify returned an unexpected result\00")
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (local $size i32) (local $sig i32) (local $pub i32) (local $msg i32)
  (set_local $size (call $action_data_size))
  (drop (call $read_action_data (i32.const 64) (get_local $size)))
  (set_local $sig (i32.const 76))
  (set_local $pub (i32.add (get_local $sig) (i32.load (i32.const 68))))
  (set_local $msg (i32.add (get_local $pub) (i32.load (i32.const 72))))
  (call $eosio_assert
   (i32.eq
    (call $f1024_verify
     (get_local $msg) (i32.sub (i32.add (i32.const 64) (get_local $size)) (get_local $msg))
     (get_local $sig) (i32.load (i32.const 68))
     (get_local $pub) (i32.load (i32.const 72)))
    (i32.load (i32.const 64)))
   (i32.const 0))
 )
)
)=====";

   const char set_producers_wast[] = R"=====(
(module
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "set_proposed_producers" (func $set_proposed_producers (param i32 i32) (result i64)))
 (memory $0 1)
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (local $size i32)
  (set_local $size (call $action_data_size))
  (drop (call $read_action_data (i32.const 0) (get_local $size)))
  (drop (call $set_proposed_producers (i32.const 1) (i32.sub (get_local $size) (i32.const 1))))
 )
)
)=====";

   std::vector<char> verify_call(int32_t expected, const std::vector<char>& sig, const std::vector<char>& pub, const std::vector<char>& msg) {
      std::vector<char> data(12);
      const uint32_t sig_size = sig.size(), pub_size = pub.size();
      std::memcpy(data.data(), &expected, 4);
      std::memcpy(data.data() + 4, &sig_size, 4);
      std::memcpy(data.data() + 8, &pub_size, 4);
      data.insert(data.end(), sig.begin(), sig.end());
      data.insert(data.end(), pub.begin(), pub.end());
      data.insert(data.end(), msg.begin(), msg.end());
      return data;
   }

}

BOOST_AUTO_TEST_SUITE(f1024_keys)

BOOST_AUTO_TEST_CASE(account_signature_and_hybrid) try {
   f1024_tester t;
   BOOST_CHECK(!is_block_signing_key_type(f1024_key_type));
   BOOST_CHECK(is_supported_key_type(f1024_key_type, 2));
   BOOST_CHECK_EQUAL(t.control->get_authorization_manager().get_permission({"faluser"_n, config::active_name}).auth.to_authority().keys.at(0).key.which(), f1024_key_type);

   t.transfer("faluser"_n, "eosio.token"_n, "1.0000 TKN", t.user_key);
   BOOST_CHECK_EQUAL(t.balance("faluser"_n), asset::from_string("99.0000 TKN"));
   t.produce_block();

   auto bad = t.transfer_trx("faluser"_n, "eosio.token"_n, "1.0000 TKN");
   bad.signatures.push_back(flip_body(t.user_key.sign(bad.sig_digest(t.get_chain_id(), bad.context_free_data))));
   BOOST_CHECK_EXCEPTION(t.push_transaction(bad), unsatisfied_authorization, fc_exception_message_contains("does not verify"));

   flat_set<public_key_type> recovered;
   auto both = t.transfer_trx("falhyb"_n, "eosio.token"_n, "1.0000 TKN");
   both.sign(t.hybrid_k1, t.get_chain_id());
   both.sign(t.hybrid_f1024, t.get_chain_id());
   both.get_signature_keys(t.get_chain_id(), fc::time_point::maximum(), recovered);
   BOOST_REQUIRE_EQUAL(recovered.size(), 1u);
   BOOST_CHECK_EQUAL(*recovered.begin(), t.hybrid_k1.get_public_key());
   auto none = t.transfer_trx("falhyb"_n, "eosio.token"_n, "1.0000 TKN");
   BOOST_CHECK_EXCEPTION(t.push_transaction(none), unsatisfied_authorization,
                         fc_exception_message_contains("declares authority"));
   auto only_k1 = t.transfer_trx("falhyb"_n, "eosio.token"_n, "1.0000 TKN");
   only_k1.sign(t.hybrid_k1, t.get_chain_id());
   BOOST_CHECK_EXCEPTION(t.push_transaction(only_k1), unsatisfied_authorization, fc_exception_message_contains("declares authority"));
   auto only_f = t.transfer_trx("falhyb"_n, "eosio.token"_n, "1.0000 TKN");
   only_f.sign(t.hybrid_f1024, t.get_chain_id());
   BOOST_CHECK_EXCEPTION(t.push_transaction(only_f), unsatisfied_authorization, fc_exception_message_contains("declares authority"));
   t.push_transaction(both);
   BOOST_CHECK_EQUAL(t.balance("falhyb"_n), asset::from_string("99.0000 TKN"));
   t.produce_block();

   auto twice = t.transfer_trx("faluser"_n, "eosio.token"_n, "1.0000 TKN");
   twice.sign(t.user_key, t.get_chain_id());
   twice.sign(t.user_key, t.get_chain_id());
   BOOST_CHECK_EXCEPTION(t.push_transaction(twice), tx_duplicate_sig, fc_exception_message_contains("more than one signature"));

   const auto rotated = f1024_key();
   t.set_authority("faluser"_n, config::active_name, authority(rotated.get_public_key()), config::owner_name,
                   {{"faluser"_n, config::owner_name}}, {t.user_key});
   BOOST_CHECK_EXCEPTION(t.transfer("faluser"_n, "eosio.token"_n, "1.0000 TKN", t.user_key), unsatisfied_authorization,
                         fc_exception_message_contains("does not verify"));
   t.transfer("faluser"_n, "eosio.token"_n, "1.0000 TKN", rotated);
   BOOST_CHECK_EQUAL(t.balance("faluser"_n), asset::from_string("98.0000 TKN"));
   t.produce_block();

   const auto linked_owner = private_key_type::generate();
   const auto linked_f1024 = f1024_key();
   t.create_account_with_key("fallink"_n, linked_owner.get_public_key());
   t.push_action("eosio.token"_n, "transfer"_n, "eosio.token"_n,
                 mvo()("from", "eosio.token")("to", "fallink")("quantity", "10.0000 TKN")("memo", ""));
   t.set_authority("fallink"_n, "pq"_n, authority(linked_f1024.get_public_key()), config::active_name,
                   {{"fallink"_n, config::owner_name}}, {linked_owner});
   t.set_authority("fallink"_n, config::active_name, authority(permission_level{"fallink"_n, "pq"_n}), config::owner_name,
                   {{"fallink"_n, config::owner_name}}, {linked_owner});
   t.transfer("fallink"_n, "eosio.token"_n, "1.0000 TKN", linked_f1024);
   BOOST_CHECK_EQUAL(t.balance("fallink"_n), asset::from_string("9.0000 TKN"));

   t.produce_block();
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(f1024_verify_host_function) try {
   validating_tester t;
   t.create_accounts({"falhost"_n});
   t.set_code("falhost"_n, f1024_verify_wast);
   t.produce_block();

   const auto sk = f1024_key();
   const auto pk = sk.get_public_key();
   const auto digest = fc::sha256::hash(std::string("host"));
   const auto sig = sk.sign(digest);
   const auto packed_sig = fc::raw::pack(sig);
   const auto packed_pub = fc::raw::pack(pk);
   std::vector<char> falcon(packed_sig.begin() + 1 + 1 + fc::f1024::hint_size, packed_sig.end());
   std::vector<char> pub(packed_pub.begin() + 1, packed_pub.end());
   std::vector<char> msg(digest.data(), digest.data() + digest.data_size());
   BOOST_REQUIRE_EQUAL(falcon.size(), fc::f1024::falcon_signature_size);
   BOOST_REQUIRE_EQUAL(pub.size(), fc::f1024::public_key_size);

   auto call = [&](const std::vector<char>& data) {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{"falhost"_n, config::active_name}}, "falhost"_n, "verify"_n, data);
      t.set_transaction_headers(trx);
      trx.sign(base_tester::get_private_key("falhost"_n, "active"), t.get_chain_id());
      return t.push_transaction(trx);
   };

   call(verify_call(0, falcon, pub, msg));
   auto flipped = falcon;
   flipped[40] ^= 1;
   call(verify_call(-1, flipped, pub, msg));
   call(verify_call(-1, std::vector<char>(falcon.begin(), falcon.end() - 1), pub, msg));
   call(verify_call(-1, falcon, std::vector<char>(pub.begin(), pub.end() - 1), msg));
   BOOST_CHECK_EXCEPTION(call(verify_call(0, flipped, pub, msg)), eosio_assert_message_exception,
                         eosio_assert_message_is("f1024_verify returned an unexpected result"));
   t.produce_block();
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(required_keys_and_snapshot) try {
   f1024_tester t;
   auto trx = t.transfer_trx("faluser"_n, "eosio.token"_n, "1.0000 TKN");
   auto required = t.control->get_authorization_manager().get_required_keys(
      trx, {t.user_key.get_public_key(), t.hybrid_k1.get_public_key()});
   BOOST_REQUIRE_EQUAL(required.size(), 1u);
   BOOST_CHECK(*required.begin() == t.user_key.get_public_key());

   auto hybrid = t.transfer_trx("falhyb"_n, "eosio.token"_n, "1.0000 TKN");
   required = t.control->get_authorization_manager().get_required_keys(
      hybrid, {t.hybrid_k1.get_public_key(), t.hybrid_f1024.get_public_key(), t.user_key.get_public_key()});
   BOOST_CHECK(required == flat_set<public_key_type>({t.hybrid_k1.get_public_key(), t.hybrid_f1024.get_public_key()}));

   t.produce_block();
   t.control->abort_block();
   auto writer = variant_snapshot_suite::get_writer();
   t.control->write_snapshot(writer);
   snapshotted_tester snap(t.get_config(), variant_snapshot_suite::get_reader(variant_snapshot_suite::finalize(writer)), 0);
   BOOST_CHECK(snap.control->get_authorization_manager().get_permission({"faluser"_n, config::active_name}).auth.to_authority().keys.at(0).key == t.user_key.get_public_key());

   signed_transaction transfer;
   transfer.actions.emplace_back(snap.get_action("eosio.token"_n, "transfer"_n, {{"faluser"_n, config::active_name}},
                                                mvo()("from", "faluser")("to", "eosio.token")("quantity", "1.0000 TKN")("memo", "snap")));
   snap.set_transaction_headers(transfer);
   transfer.sign(t.user_key, snap.get_chain_id());
   snap.push_transaction(transfer);
   BOOST_CHECK_EQUAL(snap.get_currency_balance("eosio.token"_n, tkn, "faluser"_n), asset::from_string("99.0000 TKN"));
   snap.produce_block();

   auto bin_writer = buffered_snapshot_suite::get_writer();
   t.control->write_snapshot(bin_writer);
   snapshotted_tester bin_snap(t.get_config(), buffered_snapshot_suite::get_reader(buffered_snapshot_suite::finalize(bin_writer)), 1);
   BOOST_CHECK(bin_snap.control->get_authorization_manager().get_permission({"faluser"_n, config::active_name}).auth.to_authority().keys.at(0).key == t.user_key.get_public_key());
   signed_transaction bin_transfer;
   bin_transfer.actions.emplace_back(bin_snap.get_action("eosio.token"_n, "transfer"_n, {{"faluser"_n, config::active_name}},
                                                        mvo()("from", "faluser")("to", "eosio.token")("quantity", "1.0000 TKN")("memo", "binsnap")));
   bin_snap.set_transaction_headers(bin_transfer);
   bin_transfer.sign(t.user_key, bin_snap.get_chain_id());
   bin_snap.push_transaction(bin_transfer);
   BOOST_CHECK_EQUAL(bin_snap.get_currency_balance("eosio.token"_n, tkn, "faluser"_n), asset::from_string("99.0000 TKN"));
   bin_snap.produce_block();
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(f1024_cannot_sign_blocks) try {
   validating_tester t;
   t.create_accounts({"falset"_n, "falprod"_n});
   t.set_code("falset"_n, set_producers_wast);
   t.push_action(config::system_account_name, "setpriv"_n, config::system_account_name, mvo()("account", "falset")("is_priv", 1));
   t.produce_block();

   const auto key = f1024_key().get_public_key();
   const auto packed = fc::raw::pack(std::vector<legacy::producer_key>{{"falprod"_n, key}});
   std::vector<char> data{0};
   data.insert(data.end(), packed.begin(), packed.end());
   signed_transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{"falset"_n, config::active_name}}, "falset"_n, "propose"_n, data);
   t.set_transaction_headers(trx);
   trx.sign(base_tester::get_private_key("falset"_n, "active"), t.get_chain_id());
   BOOST_CHECK_EXCEPTION(t.push_transaction(trx), wasm_execution_error,
                         fc_exception_message_contains("these keys sign transactions only, not blocks"));
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
