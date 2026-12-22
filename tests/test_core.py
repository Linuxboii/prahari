import unittest

from prahari.core import analyse, classify, decode, parse

LINE = '{ip} - - [14/Dec/2026:09:00:{s:02d} +0000] "GET {t} HTTP/1.1" {st} 10 "-" "{ua}"'


def req(target, agent="Mozilla/5.0", status=200):
    return parse(LINE.format(ip="192.0.2.1", s=0, t=target, st=status, ua=agent))


def names(target, **kw):
    return {n for n, _ in classify(req(target, **kw))}


class ParseTests(unittest.TestCase):
    def test_common_format_without_agent(self):
        r = parse('192.0.2.1 - bob [14/Dec/2026:09:00:00 +0530] "POST /a HTTP/1.1" 302 -')
        self.assertEqual((r.method, r.target, r.status, r.size), ("POST", "/a", 302, 0))

    def test_garbage_is_skipped(self):
        self.assertIsNone(parse("not a log line"))
        self.assertIsNone(parse('1.1.1.1 - - [99/Foo/2026] "GET / HTTP/1.1" 200 1'))

    def test_binary_request_line(self):
        self.assertIsNotNone(parse('1.1.1.1 - - [14/Dec/2026:09:00:00 +0000] "\\x16\\x03" 400 0 "-" "-"'))


class ClassifyTests(unittest.TestCase):
    def test_attacks(self):
        self.assertIn("sqli", names("/?id=1+union+all+select+1"))
        self.assertIn("traversal", names("/?f=../../../x"))
        self.assertIn("rce", names("/?h=1;id"))
        self.assertIn("xss", names("/?q=%3Cscript%3E"))
        self.assertIn("ssrf", names("/?url=http://169.254.169.254/latest"))
        self.assertIn("sensitive-file", names("/.git/config"))

    def test_double_encoding(self):
        self.assertEqual(decode("%252e%252e%252f"), "../")
        self.assertIn("traversal", names("/?f=%252e%252e%252f%252e%252e%252fetc"))

    def test_log4shell_in_header(self):
        self.assertIn("log4shell", names("/", agent="${jndi:ldap://x/a}"))
        self.assertIn("log4shell", names("/", agent="${${lower:j}ndi:ldap://x}") | names("/", agent="${${::-j}ndi:x}"))

    def test_benign(self):
        for t in ("/blog/how-to-select-a-union", "/search?q=order+by+phone", "/?theme=dark&id=42"):
            self.assertEqual(names(t), set(), t)


class AnalyseTests(unittest.TestCase):
    def test_burst(self):
        lines = [LINE.format(ip="192.0.2.5", s=i, t=f"/p{i}", st=404, ua="x") for i in range(25)]
        src, parsed, _ = analyse(lines)
        self.assertEqual((parsed, src["192.0.2.5"].categories["error-burst"]), (25, 25))

    def test_answered_payload(self):
        src, _, _ = analyse([LINE.format(ip="192.0.2.5", s=1, t="/?f=../../etc/passwd", st=200, ua="x")])
        self.assertEqual(src["192.0.2.5"].answered[0][0], "traversal")


if __name__ == "__main__":
    unittest.main()
