"""Exercise the review contract without a scanner or Git history in shallow CI."""

from __future__ import annotations

import json
import unittest
from copy import deepcopy
from pathlib import Path

from scripts.check_sentinel_moves import BASELINE, MOVES, verify

ROOT = Path(__file__).resolve().parents[1]


class MoveReviewTests(unittest.TestCase):
    def setUp(self):
        self.original = (ROOT / BASELINE).read_bytes()
        self.rows = json.loads(self.original)["findings"]
        self.review = json.loads((ROOT / MOVES).read_bytes())
        self.moves = self.review["moves"]
        self.matches = []
        for index, _, line, fingerprint in self.moves:
            match = deepcopy(self.rows[index])
            match["line"] = match["evidence"]["line"] = line
            match["fingerprint"] = fingerprint
            self.matches.append(match)

    def check(self):
        return verify(self.original, self.review, self.matches)

    def test_only_reviewed_locations_change(self):
        candidate = self.check()
        self.moves.reverse()
        self.matches.reverse()
        self.assertEqual(candidate, self.check())
        data = json.loads(candidate)
        restored = data["findings"]
        self.assertEqual(len(restored), 436)
        self.assertEqual(len({r["fingerprint"] for r in restored}), 436)
        for index, old, new, fp in self.moves:
            row = restored[index]
            self.assertEqual((row["line"], row["evidence"]["line"]), (new, new))
            self.assertEqual(row["fingerprint"], fp)
            row["line"] = row["evidence"]["line"] = old
            row["fingerprint"] = self.rows[index]["fingerprint"]
        self.assertEqual(data, json.loads(self.original))

    def test_wrong_source_and_partial_review_refuse(self):
        with self.assertRaises(ValueError):
            verify(self.original + b" ", self.review, self.matches)
        self.moves.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_exact_match_is_reserved_before_any_moves(self):
        self.matches.append(self.rows[self.moves[-1][0]])
        with self.assertRaises(ValueError):
            self.check()

    def test_source_and_destination_are_single_use(self):
        self.moves.append(self.moves[0])
        with self.assertRaises(ValueError):
            self.check()
        self.moves.pop()
        self.moves[1][2:] = self.moves[0][2:]
        with self.assertRaises(ValueError):
            self.check()

    def test_same_file_and_line_do_not_authorize_new_content(self):
        self.matches[0]["evidence"]["token_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_or_duplicate_destination_refuses(self):
        item = self.matches.pop()
        with self.assertRaises(ValueError):
            self.check()
        self.matches.extend([item, item])
        with self.assertRaises(ValueError):
            self.check()
