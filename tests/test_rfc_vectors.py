"""Published test vectors for the two primitives `hash_to_group` composes.

Neither is ours. RFC 9380 Appendix K.3 covers `expand_message_xmd` with SHA-512,
which this repository implements; RFC 9496 Appendix A covers the one-way map and
the group, which libsodium provides. Together they establish that our composition
rests on standard behaviour rather than on self-consistency -- the property a
byte-exact interop target cannot claim on its own word.

This matters more than a cross-implementation check, and is not a substitute for
one. If our expansion were subtly wrong and a counterparty built from this
reference, they would inherit the fault and the emitted vectors would encode it:
two implementations agreeing on a wrong answer, with a third joiner failing.
"""
from __future__ import annotations

import pytest
from rbcl import crypto_core_ristretto255_from_hash, crypto_scalarmult_ristretto255_base

from psi_discovery.group import expand_message_xmd

# --- RFC 9380 Appendix K.3, expand_message_xmd(SHA-512) ----------------------
K3_DST = b"QUUX-V01-CS02-with-expander-SHA512-256"
Q128 = b"q128_" + b"q" * 128
A512 = b"a512_" + b"a" * 512

K3 = [
    (b"", 0x20, "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba"),
    (b"abc", 0x20, "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc"),
    (b"abcdef0123456789", 0x20,
     "087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58"),
    (Q128, 0x20, "7336234ee9983902440f6bc35b348352013becd88938d2afec44311caf8356b3"),
    (A512, 0x20, "57b5f7e766d5be68a6bfe1768e3c2b7f1228b3e4b3134956dd73a59b954c66f4"),
    (b"", 0x80,
     "41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921"
     "b052b62eaed99b46f72f2ef4cc96bfaf254ebbbec091e1a3b9e4fb5e5b619d2e"
     "0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7e"
     "b00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961"),
    (b"abc", 0x80,
     "7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11"
     "bdd7732d8b38adb4a0edc26a0cef4bb45217135456e58fbca1703cd6032cb134"
     "7ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b48843"
     "1851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1"),
    (b"abcdef0123456789", 0x80,
     "3f721f208e6199fe903545abc26c837ce59ac6fa45733f1baaf0222f8b7acb04"
     "24814fcb5eecf6c1d38f06e9d0a6ccfbf85ae612ab8735dfdf9ce84c372a77c8"
     "f9e1c1e952c3a61b7567dd0693016af51d2745822663d0c2367e3f4f0bed827f"
     "eecc2aaf98c949b5ed0d35c3f1023d64ad1407924288d366ea159f46287e61ac"),
    (Q128, 0x80,
     "b799b045a58c8d2b4334cf54b78260b45eec544f9f2fb5bd12fb603eaee70db7"
     "317bf807c406e26373922b7b8920fa29142703dd52bdf280084fb7ef69da78af"
     "df80b3586395b433dc66cde048a258e476a561e9deba7060af40adf30c64249c"
     "a7ddea79806ee5beb9a1422949471d267b21bc88e688e4014087a0b592b695ed"),
    (A512, 0x80,
     "05b0bfef265dcee87654372777b7c44177e2ae4c13a27f103340d9cd11c86cb2"
     "426ffcad5bd964080c2aee97f03be1ca18e30a1f14e27bc11ebbd650f305269c"
     "c9fb1db08bf90bfc79b42a952b46daf810359e7bc36452684784a64952c343c5"
     "2e5124cd1f71d474d5197fefc571a92929c9084ffe1112cf5eea5192ebff330b"),
]


@pytest.mark.parametrize("msg,length,expected", K3,
                         ids=[f"{i}" for i in range(1, len(K3) + 1)])
def test_rfc9380_k3_expand_message_xmd_sha512(msg, length, expected) -> None:
    assert expand_message_xmd(msg, K3_DST, length).hex() == expected


def test_the_two_lengths_are_not_a_prefix_of_each_other() -> None:
    """K.3 covers len_in_bytes 0x20 and 0x80 for the same msg, which pins the
    property that catches the commonest implementation bug: `len_in_bytes` is
    bound into `b_0`, so a fixed-length stream that gets sliced fails here while
    passing every determinism and distinctness check."""
    short = expand_message_xmd(b"abc", K3_DST, 0x20)
    long = expand_message_xmd(b"abc", K3_DST, 0x80)
    assert short != long[: len(short)]


def test_an_oversize_dst_is_refused_rather_than_silently_hashed() -> None:
    """A deliberate, bounded deviation from RFC 9380 §5.3.3, which specifies
    hashing a DST longer than 255 bytes rather than rejecting it.

    Unreachable in this protocol: §2's tag is `HATM-PSI-v1.0:` concatenated with a
    16-character digest, 30 bytes. Refusing is the safer failure for a value that
    should never occur, and it is recorded here so that a future profile with a
    longer tag finds the limitation instead of a wrong answer.
    """
    with pytest.raises(ValueError, match="255"):
        expand_message_xmd(b"m", b"D" * 256, 64)


# --- RFC 9496 Appendix A, the group and its one-way map ----------------------
A3 = [
    ("5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffe8b4dc772c1"
     "4d98b696a1bbfb5ca32c436cc61c16563790306c79eaca7705668b47dffe5bb6",
     "3066f82a1a747d45120d1740f14358531a8f04bbffe6a819f86dfe50f44a0a46"),
    ("f116b34b8f17ceb56e8732a60d913dd10cce47a6d53bee9204be8b44f6678b27"
     "0102a56902e2488c46120e9276cfe54638286b9e4b3cdb470b542d46c2068d38",
     "f26e5b6f7d362d2d2a94c5d0e7602cb4773c95a2e5c31a64f133189fa76ed61b"),
    ("8422e1bbdaab52938b81fd602effb6f89110e1e57208ad12d9ad767e2e25510c"
     "27140775f9337088b982d83d7fcf0b2fa1edffe51952cbe7365e95c86eaf325c",
     "006ccd2a9e6867e6a2c5cea83d3302cc9de128dd2a9a57dd8ee7b9d7ffe02826"),
    ("165d697a1ef3d5cf3c38565beefcf88c0f282b8e7dbd28544c483432f1cec767"
     "5debea8ebb4e5fe7d6f6e5db15f15587ac4d4d4a1de7191e0c1ca6664abcc413",
     "ae81e7dedf20a497e10c304a765c1767a42d6e06029758d2d7e8ef7cc4c41179"),
    ("a836e6c9a9ca9f1e8d486273ad56a78c70cf18f0ce10abb1c7172ddd605d7fd2"
     "979854f47ae1ccf204a33102095b4200e5befc0465accc263175485f0e17ea5c",
     "e2705652ff9f5e44d3e841bf1c251cf7dddb77d140870d1ab2ed64f1a9ce8628"),
]


@pytest.mark.parametrize("uniform,expected", A3)
def test_rfc9496_a3_one_way_map(uniform, expected) -> None:
    assert crypto_core_ristretto255_from_hash(bytes.fromhex(uniform)).hex() == expected


def test_rfc9496_a1_generator() -> None:
    assert crypto_scalarmult_ristretto255_base((1).to_bytes(32, "little")).hex() == (
        "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
