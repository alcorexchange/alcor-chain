#include <fc/crypto/falcon512.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/crypto/public_key.hpp>
#include <fc/crypto/signature.hpp>

namespace fc::f512 {
   bool signature_shim::hint_matches(const public_key_shim& pub) const {
      if (!valid() || !pub.valid())
         return false;
      const auto dig = fc::sha256::hash(pub.bytes.data(), static_cast<uint32_t>(pub.bytes.size()));
      return std::memcmp(bytes.data() + 1, dig.data(), hint_size) == 0;
   }

   bool public_key_shim::verify(const sha256& digest, const signature_shim& sig) const {
      if (!valid() || !sig.hint_matches(*this))
         return false;
      return falcon512_verify_padded(
                reinterpret_cast<const uint8_t*>(sig.bytes.data() + 1 + hint_size),
                reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                reinterpret_cast<const uint8_t*>(bytes.data())) == 0;
   }

   public_key_shim signature_shim::recover(const sha256&, bool) const {
      FC_THROW_EXCEPTION(exception, "FN-DSA-512 signatures do not recover a public key");
   }

   signature_shim private_key_shim::sign(const sha256& digest, bool) const {
      FC_ASSERT(valid(), "FN-DSA-512 private key is not a 1281-byte key");
      uint8_t raw[falcon_signature_size];
      FC_ASSERT(falcon512_sign_padded(raw, reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                                      reinterpret_cast<const uint8_t*>(bytes.data())) == 0,
                "FN-DSA-512 signing failed");
      const auto pub = get_public_key();
      const auto dig = fc::sha256::hash(pub.bytes.data(), static_cast<uint32_t>(pub.bytes.size()));
      signature_shim sig;
      sig.bytes.resize(signature_size);
      sig.bytes[0] = static_cast<char>(envelope_version);
      std::memcpy(sig.bytes.data() + 1, dig.data(), hint_size);
      std::memcpy(sig.bytes.data() + 1 + hint_size, raw, falcon_signature_size);
      return sig;
   }

   public_key_shim private_key_shim::get_public_key() const {
      FC_ASSERT(valid(), "FN-DSA-512 private key is not a 1281-byte key");
      uint8_t pk[public_key_size];
      FC_ASSERT(falcon512_make_public(pk, reinterpret_cast<const uint8_t*>(bytes.data())) == 0,
                "FN-DSA-512 public key could not be derived");
      public_key_shim pub;
      pub.bytes.assign(reinterpret_cast<char*>(pk), reinterpret_cast<char*>(pk) + public_key_size);
      return pub;
   }

   private_key_shim private_key_shim::generate() {
      uint8_t pk[public_key_size];
      uint8_t sk[private_key_size];
      FC_ASSERT(falcon512_keypair(pk, sk) == 0, "FN-DSA-512 key generation failed");
      private_key_shim key;
      key.bytes.assign(reinterpret_cast<char*>(sk), reinterpret_cast<char*>(sk) + private_key_size);
      return key;
   }
}

namespace fc::crypto {
   bool public_key::matches_f512_hint(const signature& sig) const {
      const auto* pk = std::get_if<f512::public_key_shim>(&_storage);
      const auto* s = std::get_if<f512::signature_shim>(&sig._storage);
      return pk && s && s->hint_matches(*pk);
   }

   bool public_key::verify_f512(const sha256& digest, const signature& sig) const {
      const auto* pk = std::get_if<f512::public_key_shim>(&_storage);
      const auto* s = std::get_if<f512::signature_shim>(&sig._storage);
      return pk && s && pk->verify(digest, *s);
   }
}

static_assert(sizeof(fc::crypto::public_key) < 512, "an FN-DSA-512 key must not be stored inside fc::crypto::public_key");
static_assert(sizeof(fc::crypto::signature) < 512, "an FN-DSA-512 signature must not be stored inside fc::crypto::signature");
static_assert(sizeof(fc::crypto::private_key) < 512, "an FN-DSA-512 private key must not be stored inside fc::crypto::private_key");
