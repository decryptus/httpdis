# -*- coding: utf-8 -*-
import unittest

from httpdis.content_disposition import build_header, parse_headers


class ContentDispositionTests(unittest.TestCase):
    def test_invalid_disposition_tokens_are_rejected(self):
        with self.assertRaises(ValueError) as caught:
            parse_headers('bad type; filename=a.txt')
        self.assertIn('Invalid Content-Disposition type', str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            build_header('report.txt', disposition='invalid/type')
        self.assertIn('Invalid Content-Disposition type', str(caught.exception))

    def test_extended_filename_takes_precedence_over_plain_parameter(self):
        parsed = parse_headers(
            "ATTACHMENT; size=42; filename=\"fallback.txt\"; filename*=UTF-8''caf%C3%A9.txt"
        )
        self.assertEqual(parsed.disposition, 'attachment')
        self.assertEqual(parsed.filename_unsafe, u'caf\u00e9.txt')

    def test_unrelated_parameter_does_not_replace_plain_filename(self):
        parsed = parse_headers('inline; size=10; filename="report.pdf"')
        self.assertEqual(parsed.disposition, 'inline')
        self.assertEqual(parsed.filename_unsafe, 'report.pdf')

    def test_combined_quote_backslash_and_unicode_filename(self):
        filename = u'a\\"b caf\u00e9.txt'
        header = build_header(filename)
        self.assertIn('filename="a\\\\\\"b caf_.txt"', header)
        self.assertIn("filename*=UTF-8''a%5C%22b%20caf%C3%A9.txt", header)
        self.assertEqual(parse_headers(header).filename_unsafe, filename)
