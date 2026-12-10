#include <boost/test/unit_test.hpp>

#include <fc/crypto/falcon512.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/crypto/public_key.hpp>
#include <fc/crypto/signature.hpp>
#include <fc/io/raw.hpp>

using namespace fc::crypto;
using namespace fc;

BOOST_AUTO_TEST_SUITE(f512_keys)

BOOST_AUTO_TEST_CASE(sign_verify_and_wire_form) {
   const auto sk = private_key::generate<f512::private_key_shim>();
   const auto pk = sk.get_public_key();
   BOOST_REQUIRE(pk.valid());
   BOOST_REQUIRE_EQUAL(pk.which(), 5u);

   const auto digest = sha256::hash(std::string("fn-dsa-512"));
   const auto other = sha256::hash(std::string("other digest"));
   const auto sig = sk.sign(digest);
   BOOST_REQUIRE(sig.is_f512());
   BOOST_REQUIRE(pk.matches_f512_hint(sig));
   BOOST_REQUIRE(pk.verify_f512(digest, sig));
   BOOST_REQUIRE(!pk.verify_f512(other, sig));
   BOOST_REQUIRE(pk.verify_f512(digest, sk.sign(digest)));

   const auto packed_pub = raw::pack(pk);
   const auto packed_sig = raw::pack(sig);
   const auto packed_sk = raw::pack(sk);
   BOOST_REQUIRE_EQUAL(packed_pub.size(), 1 + f512::public_key_size);
   BOOST_REQUIRE_EQUAL(packed_sig.size(), 1 + f512::signature_size);
   BOOST_REQUIRE_EQUAL(packed_sk.size(), 1 + f512::private_key_size);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_pub[0]), 5);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_pub[1]), f512::public_header);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_sig[0]), 5);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_sig[1]), f512::envelope_version);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_sig[1 + 1 + f512::hint_size]), f512::signature_header);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_sk[0]), 4);
   BOOST_CHECK_EQUAL(static_cast<unsigned char>(packed_sk[1]), f512::private_header);

   BOOST_CHECK(pk == public_key(pk.to_string({})));
   BOOST_CHECK(sig == signature(sig.to_string({})));
   BOOST_CHECK_EQUAL(sk.to_string({}).compare(0, 9, "PVT_F512_"), 0);
   BOOST_CHECK_EQUAL(pk.to_string({}).compare(0, 9, "PUB_F512_"), 0);
   BOOST_CHECK_EQUAL(sig.to_string({}).compare(0, 9, "SIG_F512_"), 0);
   BOOST_CHECK_EQUAL(private_key(sk.to_string({})).get_public_key(), pk);

   auto hint = packed_sig;
   hint[2] ^= 0xff;
   const auto hint_sig = raw::unpack<signature>(hint);
   BOOST_CHECK(!pk.matches_f512_hint(hint_sig));
   BOOST_CHECK(!pk.verify_f512(digest, hint_sig));

   auto body = packed_sig;
   body.back() ^= 0x01;
   const auto bad = raw::unpack<signature>(body);
   BOOST_CHECK(pk.matches_f512_hint(bad));
   BOOST_CHECK(!pk.verify_f512(digest, bad));

   auto version = packed_sig;
   version[1] ^= 0x01;
   BOOST_CHECK_THROW(raw::unpack<signature>(version), fc::exception);
   BOOST_CHECK_THROW(public_key(sig, digest), fc::exception);
}

BOOST_AUTO_TEST_SUITE_END()
