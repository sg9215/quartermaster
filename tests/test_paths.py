"""Path reasoning matrix: resolve_target / link_escapes / entry_dir_of."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import quartermaster as qm


class ResolveTarget(unittest.TestCase):
    # benign
    def test_plain_name(self):
        self.assertEqual(qm.resolve_target("readme.txt"),
                         ("readme.txt", False))

    def test_nested_path(self):
        self.assertEqual(qm.resolve_target("src/lib/util.py"),
                         ("src/lib/util.py", False))

    def test_dots_inside_root(self):
        self.assertEqual(qm.resolve_target("a/./b/../c"),
                         ("a/c", False))

    def test_backslash_separators_normalized(self):
        self.assertEqual(qm.resolve_target("src\\util.py"),
                         ("src/util.py", False))

    def test_empty_and_dot_components(self):
        self.assertEqual(qm.resolve_target("./a//b/"), ("a/b", False))

    # escapes
    def test_parent_traversal(self):
        self.assertEqual(qm.resolve_target("../evil.txt"),
                         ("evil.txt", True))

    def test_deep_traversal(self):
        target, esc = qm.resolve_target("../../../etc/cron.d/evil")
        self.assertTrue(esc)
        self.assertEqual(target, "etc/cron.d/evil")

    def test_absolute_unix(self):
        target, esc = qm.resolve_target("/etc/passwd")  # foundry:ignore
        self.assertTrue(esc)
        self.assertTrue(target.startswith("(absolute)"))

    def test_windows_drive(self):
        target, esc = qm.resolve_target("C:\\Windows\\evil.bat")
        self.assertTrue(esc)
        self.assertTrue(target.startswith("(absolute)"))

    def test_windows_unc_backslashes(self):
        _, esc = qm.resolve_target("\\\\attacker\\share\\pwned")
        self.assertTrue(esc)

    def test_relative_then_traverse_back(self):
        self.assertEqual(qm.resolve_target("a/b/../../../z"),
                         ("z", True))

    def test_trailing_dotslash_traversal(self):
        self.assertEqual(qm.resolve_target("ok/../.."),
                         ("", True))

    # boundaries
    def test_lone_dot(self):
        self.assertEqual(qm.resolve_target("."), ("", False))

    def test_lone_dotdot(self):
        self.assertEqual(qm.resolve_target(".."), ("", True))

    def test_empty_name(self):
        self.assertEqual(qm.resolve_target(""), ("", False))


class LinkEscapes(unittest.TestCase):
    def test_absolute_target_escapes(self):
        self.assertTrue(qm.link_escapes("lib", "/etc/passwd"))  # foundry:ignore

    def test_in_root_relative(self):
        self.assertFalse(qm.link_escapes("lib", "libc.so"))

    def test_child_relative(self):
        self.assertFalse(qm.link_escapes("lib", "sub/lib"))

    def test_parent_relative_escapes(self):
        self.assertTrue(qm.link_escapes("lib", "../../etc/shadow"))  # foundry:ignore

    def test_parent_then_back_in(self):
        # ../a resolves above the entry dir but still inside the root
        self.assertFalse(qm.link_escapes("lib", "../a"))

    def test_drive_letter_target(self):
        self.assertTrue(qm.link_escapes("lib", "C:/evil"))

    def test_backslash_absolute(self):
        self.assertTrue(qm.link_escapes("lib", "\\\\srv\\share"))


class EntryDir(unittest.TestCase):
    def test_dir_of_nested(self):
        self.assertEqual(qm.entry_dir_of("src/lib/util.py"), "/src/lib")

    def test_dir_of_top_level(self):
        self.assertEqual(qm.entry_dir_of("readme.txt"), "/")


if __name__ == "__main__":
    unittest.main()


import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
