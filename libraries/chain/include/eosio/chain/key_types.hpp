#pragma once
#include <eosio/chain/types.hpp>

#include <fc/static_variant.hpp>

namespace eosio::chain {

   /// Variant indexes of the alcor-chain key types, the same in public_key_type and signature_type.
   inline constexpr size_t em_key_type = fc::get_index<public_key_type::storage_type, fc::em::public_key_shim>();
   inline constexpr size_t ed_key_type = fc::get_index<public_key_type::storage_type, fc::ed::public_key_shim>();
   inline constexpr size_t f1024_key_type = fc::get_index<public_key_type::storage_type, fc::f1024::public_key_shim>();
   static_assert(em_key_type == 3 && ed_key_type == 4 && f1024_key_type == 5);
   static_assert(em_key_type == fc::get_index<signature_type::storage_type, fc::em::signature_shim>());
   static_assert(ed_key_type == fc::get_index<signature_type::storage_type, fc::ed::signature_shim>());
   static_assert(f1024_key_type == fc::get_index<signature_type::storage_type, fc::f1024::signature_shim>());

   /// EM, ED, and FN-DSA-1024 keys sign accounts from genesis. They are not counted in num_supported_key_types:
   /// that counter is the recoverable key types, and raising it to 6 would send F1024 through recover_key.
   inline constexpr bool is_wallet_key_type(size_t which) {
      return which == em_key_type || which == ed_key_type || which == f1024_key_type;
   }

   /**
    * Whether a key type may be used in an account authority. K1 and R1 come from genesis and WA with the
    * WEBAUTHN_KEY protocol feature, both counted in protocol_state_object::num_supported_key_types. EM, ED,
    * and FN-DSA-1024 are supported from genesis.
    */
   inline constexpr bool is_supported_key_type(size_t which, uint32_t num_supported_key_types) {
      return which < num_supported_key_types || is_wallet_key_type(which);
   }

   /// EM, ED, and FN-DSA-1024 keys sign transactions only, never blocks.
   inline constexpr bool is_block_signing_key_type(size_t which) {
      return !is_wallet_key_type(which);
   }

} // namespace eosio::chain
