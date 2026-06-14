import unittest

from rpc_service_monitor.cli import expand_windows_path, extract_file_from_image_path


class PathParsingTests(unittest.TestCase):
    def test_expand_nt_prefix(self):
        self.assertEqual(
            expand_windows_path(r"\??\C:\Windows\System32\cmd.exe"),
            r"C:\Windows\System32\cmd.exe",
        )

    def test_extract_quoted_image_path(self):
        path = extract_file_from_image_path(
            r'"%SystemRoot%\System32\svchost.exe" -k netsvcs'
        )
        self.assertIsNotNone(path)
        self.assertTrue(path.lower().endswith(r"\system32\svchost.exe"))

    def test_extract_unquoted_image_path_with_args(self):
        path = extract_file_from_image_path(r"C:\Windows\System32\cmd.exe /c exit 0")
        self.assertEqual(path, r"C:\Windows\System32\cmd.exe")


if __name__ == "__main__":
    unittest.main()
