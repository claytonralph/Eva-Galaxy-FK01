# SPDX-License-Identifier: Apache-2.0
import os
import stat
import tempfile
import unittest
from pathlib import Path
from eva_fk1 import create_secret_file

class SecretHelperTests(unittest.TestCase):
    def test_public_helper_uses_packaged_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            identity = root / "identity"
            identity.mkdir()
            secret = root / "disposable-secret"
            self.assertEqual(Path(create_secret_file(identity, secret)), secret)
            self.assertEqual(len(bytes.fromhex(secret.read_text())), 32)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(secret.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                create_secret_file(identity, secret)
