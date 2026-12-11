import unittest

from qnxbuild_lens import ParseError, parse


class ParserTests(unittest.TestCase):
    def test_block_with_attributes(self):
        text = "[virtual=x86_64,elf] .bootstrap = {\n  procnto-smp-instr\n}\n"
        statements = parse(text)
        self.assertEqual(len(statements), 1)
        statement = statements[0]
        self.assertEqual(statement.name, ".bootstrap")
        self.assertTrue(statement.is_block)
        self.assertEqual(statement.attr("virtual"), "x86_64")
        self.assertEqual(statement.attr("elf"), "")
        self.assertEqual([e.text for e in statement.entries], ["procnto-smp-instr"])

    def test_sticky_attributes(self):
        text = "[search=/proc/boot]\n[a=b] one = { x }\ntwo = { y }\n"
        statements = parse(text)
        self.assertEqual(len(statements), 2)
        self.assertEqual(statements[0].attr("a"), "b")
        # sticky search survives, declared attributes do not leak
        self.assertEqual(statements[1].attr("search"), "/proc/boot")
        self.assertIsNone(statements[1].attr("a"))

    def test_single_entry_statement(self):
        text = "[type=link] /usr/lib/ldqnx.so.2=/proc/boot/libc.so\n"
        statement = parse(text)[0]
        self.assertFalse(statement.is_block)
        self.assertEqual(statement.entries[0].text, "/usr/lib/ldqnx.so.2=/proc/boot/libc.so")

    def test_comments_and_blank_lines_are_ignored(self):
        text = "# a comment\n\n  [perms=0644] /etc/passwd = passwd\n"
        statements = parse(text)
        self.assertEqual(len(statements), 1)
        self.assertEqual(statements[0].line, 3)

    def test_unterminated_block_raises(self):
        with self.assertRaises(ParseError):
            parse(".bootstrap = {\n  procnto\n")

    def test_unterminated_attribute_raises(self):
        with self.assertRaises(ParseError):
            parse("[virtual=x86_64 .bootstrap = { procnto }\n")

import os
import tempfile
import unittest

from qnxbuild_lens import run_checks
from qnxbuild_lens import parse

CLEAN = open(os.path.join(os.path.dirname(__file__), "clean.build")).read()
BROKEN = open(os.path.join(os.path.dirname(__file__), "broken.build")).read()


def codes(findings):
    return {f.check for f in findings}


class CheckTests(unittest.TestCase):
    def test_clean_example_has_no_errors(self):
        findings = run_checks(parse(CLEAN))
        self.assertEqual([f for f in findings if f.severity == "error"], [])

    def test_broken_example_trips_expected_checks(self):
        found = codes(run_checks(parse(BROKEN)))
        for expected in {
            "bootstrap-no-procnto",
            "attr-conflict",
            "script-no-shebang",
            "perms-not-octal",
            "duplicate-destination",
            "empty-block",
        }:
            self.assertIn(expected, found)

    def test_missing_bootstrap(self):
        findings = run_checks(parse("[+script] .script = { #!/bin/sh\n echo hi }\n"))
        self.assertIn("bootstrap-missing", codes(findings))

    def test_link_target_undefined(self):
        text = "[virtual=x86_64] .bootstrap = { procnto }\n[type=link] /usr/lib/x=/proc/boot/missing.so\n"
        self.assertIn("link-target-undefined", codes(run_checks(parse(text))))

    def test_raw_without_offset(self):
        text = "[virtual=x86_64] .bootstrap = { procnto }\n[+raw] /proc/boot/blob = blob.bin\n"
        self.assertIn("raw-without-offset", codes(run_checks(parse(text))))

    def test_host_root_checks(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "proc/boot"))
            open(os.path.join(root, "proc/boot", "hello"), "w").close()
            text = (
                "[search=/proc/boot]\n"
                "[virtual=x86_64] .bootstrap = { procnto }\n"
                "/proc/boot/hello = hello\n"
                "/proc/boot/absent = absent\n"
            )
            found = codes(run_checks(parse(text), host_root=root))
            self.assertIn("module-file-missing", found)
            self.assertNotIn("search-path-missing", found)

    def test_boot_script_missing(self):
        text = "[virtual=x86_64] .bootstrap = { procnto }\n"
        self.assertIn("boot-script-missing", codes(run_checks(parse(text))))

    def test_image_attribute_must_be_numeric(self):
        text = (
            "[virtual=x86_64] .bootstrap = { procnto }\n"
            "[+script] .script = { #!/bin/sh\n }\n"
            "[image=notanumber] /data = { x }\n"
        )
        self.assertIn("image-attr-invalid", codes(run_checks(parse(text))))

    def test_unknown_attribute_is_noted(self):
        text = (
            "[virtual=x86_64] .bootstrap = { procnto }\n"
            "[+script] .script = { #!/bin/sh\n }\n"
            "[bogus=1] /x = y\n"
        )
        self.assertIn("unknown-attribute", codes(run_checks(parse(text))))

    def test_required_attribute(self):
        text = "[virtual=x86_64] .bootstrap = { procnto }\n"
        found = codes(run_checks(parse(text), required_attrs=["image"]))
        self.assertIn("required-attribute-missing", found)


if __name__ == "__main__":
    unittest.main()
