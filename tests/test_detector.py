import unittest

from src import detector, parsers
from src.policy import Policy

THRESHOLDS = {"max_label_length": 40, "min_entropy": 3.5, "min_entropy_length": 24}
RANDOM_LABEL = "mzxw6ytboi4dqmbrgezdgnbvgy3tqojq"


def types(text):
    return [f.data_type for f in detector.scan_text(text)]


class DetectorTests(unittest.TestCase):
    def test_cnic_formats(self):
        self.assertEqual(types("id 35202-1234567-1 ok"), ["cnic"])
        self.assertEqual(types('{"cnic": "3520212345671"}'), ["cnic"])
        self.assertEqual(types("95202-1234567-1"), [])       # invalid province digit
        self.assertEqual(types("35202-123456-1"), [])        # too short
        self.assertEqual(types("order 3520212345671"), [])   # bare digits without keyword

    def test_luhn_and_cards(self):
        self.assertTrue(detector.luhn_valid("4111111111111111"))
        self.assertFalse(detector.luhn_valid("4111111111111112"))
        self.assertEqual(types("card 4111-1111-1111-1111"), ["credit_card"])
        self.assertEqual(types("card 4111111111111112"), [])

    def test_api_keys_and_passwords(self):
        self.assertEqual(types("AKIAIOSFODNN7EXAMPLE"), ["api_key"])
        self.assertEqual(types("api_key=abcdEFGH1234abcdEFGH"), ["api_key"])
        self.assertEqual(types('{"password": "FakeP@ss123"}'), ["password"])
        self.assertEqual(types("password=********"), [])
        self.assertEqual(types("please reset your password today"), [])

    def test_masking(self):
        self.assertEqual(detector.mask_value("cnic", "35202-1234567-1"), "35202-*******-1")
        self.assertEqual(detector.mask_value("credit_card", "4111 1111 1111 1111"), "*" * 12 + "1111")
        self.assertEqual(detector.mask_value("password", "secretvalue"), "********")
        self.assertNotIn("1234567", detector.redact("cnic=35202-1234567-1"))

    def test_entropy_and_dns(self):
        self.assertEqual(detector.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(detector.shannon_entropy("abcd"), 2.0)
        self.assertIsNone(detector.detect_dns_tunnel("www.example.com", THRESHOLDS))
        self.assertIsNone(detector.detect_dns_tunnel("a" * 30 + ".example.com", THRESHOLDS))
        medium = detector.detect_dns_tunnel(RANDOM_LABEL + ".exfil.lab", THRESHOLDS)
        self.assertFalse(medium.high_confidence)
        high = detector.detect_dns_tunnel(RANDOM_LABEL * 2 + ".exfil.lab", THRESHOLDS)
        self.assertTrue(high.high_confidence)


class ParserAndPolicyTests(unittest.TestCase):
    def test_multipart_and_chunked(self):
        body = (b'--XX\r\nContent-Disposition: form-data; name="password"\r\n\r\nFakeP@ss123\r\n--XX--\r\n')
        head = (b"POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XX\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n")
        request = parsers.parse_http_requests(head + b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))[0]
        self.assertTrue(request.complete)
        self.assertEqual(types("\n".join(request.texts)), ["password"])

    def test_malformed_input_is_safe(self):
        for data in (b"", b"\x00" * 40, b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
                     b"DATA\r\nContent-Type: multipart/mixed; boundary=\r\n\r\n"):
            parsers.parse_http_requests(data)
            parsers.extract_smtp_texts(data)
            parsers.parse_dns_queries(data)
        looped = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
        self.assertEqual(parsers.parse_dns_queries(looped), [])
        self.assertIsNone(parsers.parse_ftp_data_endpoint("PORT 999,1,1,1,1,1"))

    def test_trusted_destinations_cannot_be_spoofed(self):
        policy = Policy({"trusted_destinations": ["10.0.0.5", "trusted.lab"]},
                        resolver=lambda host: {"10.0.0.9"})
        self.assertTrue(policy.is_trusted("10.0.0.5"))
        self.assertTrue(policy.is_trusted("10.0.0.9", "trusted.lab"))
        self.assertFalse(policy.is_trusted("10.6.6.6", "trusted.lab"))


if __name__ == "__main__":
    unittest.main()
