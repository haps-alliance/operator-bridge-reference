"""§6.8 — the canary, and §6.2/§6.3's pairing and scheduling.

The canary is the one check for a *wrong empty result*: two parties whose
parameters or encodings diverge can still produce agreeing counts and two
clean audit records. The tests below pin its string grammar, the ordering
that keeps it from being silently filtered away, and the verify-then-strip
composition that is the whole mechanism -- reversed, it can no longer tell a
healthy exchange from a broken one.
"""
from __future__ import annotations

import pytest

from psi_discovery import canary as C
from psi_discovery.pairs import (
    CALL_OFFSET_FLOOR_S, CALL_OFFSET_SPREAD_S, designated_initiator, pair_id,
    send_offset_s, validate_interval, validate_operator_id,
)

PAIR = pair_id("alpha", "bravo")


class TestCanaryString:
    def test_the_shape_is_k_pair_cycle(self) -> None:
        assert C.canary_string(PAIR, 5_785_633) == f"k:{PAIR}:5785633"

    def test_an_unsorted_pair_is_refused(self) -> None:
        """`canary_string` takes a `pair_id`, and a pair id is sorted by
        construction (§6.2); handing it the two operators in the wrong order
        is a caller bug this refuses rather than silently accepting."""
        with pytest.raises(ValueError, match="not a pair id"):
            C.canary_string("bravo~alpha", 5_785_633)

    def test_a_pair_id_without_a_tilde_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not a pair id"):
            C.canary_string("alphabravo", 5_785_633)

    @pytest.mark.parametrize("bad_cycle", [-1, "5785633", True, 1.5])
    def test_a_bad_cycle_is_refused(self, bad_cycle) -> None:
        with pytest.raises(ValueError, match="cycle"):
            C.canary_string(PAIR, bad_cycle)

    def test_the_string_matches_the_elements_module_grammar(self) -> None:
        """The canary is round-trippable through the same parser every declared
        element is."""
        from psi_discovery.element import parse
        s = C.canary_string(PAIR, 5_785_633)
        assert parse(s) == ("k", PAIR, 5_785_633)


class TestAppendAfterFilter:
    def test_the_canary_is_appended_last(self) -> None:
        """§6.3: build, cap-check, filter, append the canary, *then* shuffle.
        Appending last (never inserted, never prepended) is what
        `canary.FAIL_CLOSED` rests on: nothing upstream of this call can have
        pruned it, because it was not part of the declaration to prune."""
        declared = ["d:830800fffffffff:16:0", "d:831000fffffffff:16:0"]
        k = C.canary_string(PAIR, 5_785_633)
        out = C.append_after_filter(declared, k)
        assert out == [*declared, k]
        assert out[-1] == k

    def test_appending_does_not_mutate_the_input(self) -> None:
        declared = ["d:830800fffffffff:16:0"]
        C.append_after_filter(declared, "k:x")
        assert declared == ["d:830800fffffffff:16:0"]


class TestVerifyAndStrip:
    def test_verify_passes_silently_when_present(self) -> None:
        k = C.canary_string(PAIR, 1)
        assert C.verify(["d:a:1:1", k, "d:b:1:1"], k) is None

    def test_a_missing_canary_raises_rather_than_returning_false(self) -> None:
        """A boolean invites being ignored, and an ignored canary is a green
        light with no bulb behind it."""
        k = C.canary_string(PAIR, 1)
        with pytest.raises(C.CanaryFailed, match="untrustworthy"):
            C.verify(["d:a:1:1", "d:b:1:1"], k)

    def test_strip_removes_only_the_canary(self) -> None:
        k = C.canary_string(PAIR, 1)
        real = ["d:a:1:1", "d:b:1:1"]
        assert C.strip([*real, k], k) == real

    def test_strip_leaves_a_declaration_with_no_canary_unchanged(self) -> None:
        real = ["d:a:1:1", "d:b:1:1"]
        assert C.strip(real, "k:never-present:1") == real


class TestVerifyBeforeStripOrdering:
    """[hatm.v1.canary.NOT_A_MATCH]: 'Verification happens before stripping.'
    Composed the other way around, `strip` deletes the only entry `verify`
    could ever find, so the check can no longer distinguish a healthy exchange
    from a broken one -- it answers the same way regardless of what actually
    matched. That collapse, not merely 'a different answer', is why the order
    is load-bearing rather than a stylistic preference between two equivalent
    call sequences.
    """

    def test_the_correct_order_lets_a_genuine_match_through(self) -> None:
        k = C.canary_string(PAIR, 1)
        matched = ["d:a:1:1", k]
        C.verify(matched, k)                    # does not raise: canary was seen
        reported = C.strip(matched, k)
        assert reported == ["d:a:1:1"]

    def test_stripping_first_makes_every_outcome_the_same(self) -> None:
        """Whether or not the canary was genuinely present, stripping first
        removes the evidence before `verify` ever runs -- so a `_close` that
        got the order backwards would report CANARY_FAILED on cycles that
        matched fine and ones that did not alike, indistinguishably."""
        k = C.canary_string(PAIR, 1)
        healthy = ["d:a:1:1", k]                  # the canary really did match
        broken = ["d:a:1:1"]                      # it really did not

        for matched in (healthy, broken):
            stripped_first = C.strip(matched, k)  # wrong order: strip, then "verify"
            with pytest.raises(C.CanaryFailed):
                C.verify(stripped_first, k)


class TestPairsAndRoles:
    def test_the_pair_id_is_sorted_and_tilde_joined(self) -> None:
        assert pair_id("bravo", "alpha") == pair_id("alpha", "bravo") == "alpha~bravo"

    def test_a_pair_needs_two_distinct_operators(self) -> None:
        with pytest.raises(ValueError, match="distinct"):
            pair_id("alpha", "alpha")

    def test_operator_id_grammar_is_refused_not_normalised(self) -> None:
        """§6.2: a party MUST refuse an identifier outside the grammar rather
        than normalising it -- the id is a hash input, so folding case would
        make two spellings of one row derive different values."""
        for bad in ("AL", "al", "-alpha", "alpha-", "a" * 33, "alpha_bravo"):
            with pytest.raises(ValueError, match="OPERATOR_ID"):
                validate_operator_id(bad)
        assert validate_operator_id("alpha") == "alpha"

    def test_interval_below_the_floor_is_refused(self) -> None:
        with pytest.raises(ValueError, match="300"):
            validate_interval(299)
        assert validate_interval(300) == 300

    def test_interval_must_be_an_int(self) -> None:
        with pytest.raises(ValueError, match="must be an int"):
            validate_interval(300.0)
        with pytest.raises(ValueError, match="must be an int"):
            validate_interval(True)

    def test_roles_alternate_by_parity(self) -> None:
        assert designated_initiator("alpha", "bravo", 100) == "alpha"
        assert designated_initiator("alpha", "bravo", 101) == "bravo"


class TestSendOffset:
    def test_the_send_offset_never_precedes_the_skew_floor(self) -> None:
        assert all(send_offset_s(PAIR, c) >= CALL_OFFSET_FLOOR_S for c in range(500))

    def test_the_send_offset_leaves_the_cycle_room(self) -> None:
        assert all(
            send_offset_s(PAIR, c) < CALL_OFFSET_FLOOR_S + CALL_OFFSET_SPREAD_S
            for c in range(500))

    def test_the_offset_spreads_pairs_within_one_cycle(self) -> None:
        """The point of the spread: N(N-1)/2 initiators must not fire together."""
        pairs = [pair_id("alpha", p) for p in ("bravo", "charlie", "delta", "echo")]
        assert len({send_offset_s(p, 5_957_603) for p in pairs}) > 1

    def test_colliding_pairs_do_not_collide_permanently(self) -> None:
        """Why `cycle` is bound as well as `pair_id`."""
        a, b = pair_id("alpha", "bravo"), pair_id("charlie", "delta")
        assert any(send_offset_s(a, c) != send_offset_s(b, c) for c in range(200))
