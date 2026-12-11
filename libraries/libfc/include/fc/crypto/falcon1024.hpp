#pragma once
#include <fc/crypto/sha256.hpp>
#include <fc/exception/exception.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" {
int falcon1024_keypair(uint8_t pk[1793], uint8_t sk[2305]);
int falcon1024_make_public(uint8_t pk[1793], const uint8_t sk[2305]);
int falcon1024_sign_padded(uint8_t sig[1280], const uint8_t *m, size_t mlen, const uint8_t sk[2305]);
int falcon1024_verify_padded(const uint8_t sig[1280], const uint8_t *m, size_t mlen, const uint8_t pk[1793]);
}

/**
 * FN-DSA-1024 (Falcon-1024) account keys.
 *
 * Public key and signature variant index 5 (0 K1, 1 R1, 2 WA, 3 EM, 4 ED).
 * Private key variant index 4 (0 K1, 1 R1, 2 EM, 3 ED). String prefixes are
 * PUB_F1024_, SIG_F1024_, and PVT_F1024_.
 *
 * The public key is the 1793-byte Falcon-1024 key and is stored once, on the
 * account authority. A signature does not carry it. The signature is 1289 bytes:
 * version 1, the first 8 bytes of SHA-256 of the public key, then the 1280-byte
 * padded Falcon signature (header 0x3A). The signed message for an account is
 * the 32-byte transaction digest.
 *
 * Falcon has no public-key recovery. Verification is integer-only.
 */
namespace fc::f1024 {
   inline constexpr size_t public_key_size       = 1793;
   inline constexpr size_t private_key_size      = 2305;
   inline constexpr size_t falcon_signature_size = 1280;
   inline constexpr size_t hint_size             = 8;
   inline constexpr size_t signature_size        = 1 + hint_size + falcon_signature_size;

   inline constexpr uint8_t public_header    = 0x0A;
   inline constexpr uint8_t private_header   = 0x5A;
   inline constexpr uint8_t signature_header = 0x3A;
   inline constexpr uint8_t envelope_version = 1;

   struct signature_shim;

   struct public_key_shim {
      using data_type = public_key_shim;

      std::vector<char> bytes;

      public_key_shim() = default;

      const public_key_shim& serialize() const { return *this; }

      bool valid() const {
         return bytes.size() == public_key_size && static_cast<uint8_t>(bytes[0]) == public_header;
      }

      bool operator==(const public_key_shim& o) const { return bytes == o.bytes; }
      bool operator<(const public_key_shim& o) const { return bytes < o.bytes; }

      bool verify(const sha256& digest, const signature_shim& sig) const;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const public_key_shim& k) {
         FC_ASSERT(k.bytes.size() == public_key_size, "FN-DSA-1024 public key is ${n} bytes", ("n", k.bytes.size()));
         ds.write(k.bytes.data(), public_key_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, public_key_shim& k) {
         k.bytes.resize(public_key_size);
         ds.read(k.bytes.data(), public_key_size);
         FC_ASSERT(k.valid(), "FN-DSA-1024 public key must be 1793 bytes starting with 0x0A");
         return ds;
      }
   };

   struct signature_shim {
      using data_type = signature_shim;

      std::vector<char> bytes;

      signature_shim() = default;

      const signature_shim& serialize() const { return *this; }

      bool valid() const {
         return bytes.size() == signature_size
            && static_cast<uint8_t>(bytes[0]) == envelope_version
            && static_cast<uint8_t>(bytes[1 + hint_size]) == signature_header;
      }

      bool operator==(const signature_shim& o) const { return bytes == o.bytes; }
      bool operator<(const signature_shim& o) const { return bytes < o.bytes; }

      bool hint_matches(const public_key_shim& pub) const;

      public_key_shim recover(const sha256& digest, bool check_canonical) const;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const signature_shim& k) {
         FC_ASSERT(k.bytes.size() == signature_size, "FN-DSA-1024 signature is ${n} bytes", ("n", k.bytes.size()));
         ds.write(k.bytes.data(), signature_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, signature_shim& k) {
         k.bytes.resize(signature_size);
         ds.read(k.bytes.data(), signature_size);
         FC_ASSERT(k.valid(), "FN-DSA-1024 signature must be version 1 and a 1280-byte padded Falcon signature");
         return ds;
      }
   };

   struct private_key_shim {
      using data_type = private_key_shim;
      using public_key_type = public_key_shim;
      using signature_type = signature_shim;

      std::vector<char> bytes;

      private_key_shim() = default;

      const private_key_shim& serialize() const { return *this; }

      bool valid() const {
         return bytes.size() == private_key_size && static_cast<uint8_t>(bytes[0]) == private_header;
      }

      bool operator==(const private_key_shim& o) const { return bytes == o.bytes; }
      bool operator<(const private_key_shim& o) const { return bytes < o.bytes; }

      signature_shim sign(const sha256& digest, bool require_canonical = true) const;
      public_key_shim get_public_key() const;
      static private_key_shim generate();

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const private_key_shim& k) {
         FC_ASSERT(k.bytes.size() == private_key_size, "FN-DSA-1024 private key is ${n} bytes", ("n", k.bytes.size()));
         ds.write(k.bytes.data(), private_key_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, private_key_shim& k) {
         k.bytes.resize(private_key_size);
         ds.read(k.bytes.data(), private_key_size);
         FC_ASSERT(k.valid(), "FN-DSA-1024 private key must be 2305 bytes starting with 0x5A");
         return ds;
      }
   };
}
