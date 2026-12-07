import os, unittest
from pathlib import Path
from eva_fk1 import Session, Chat, verified_engine, bridge_path
class SDKTests(unittest.TestCase):
    def test_native_paths(self):
        d=Path(os.environ["EVA_SDK_NATIVE"])
        self.assertEqual(len(verified_engine(d)), 2)
        self.assertTrue(Path(bridge_path(d)).is_file())
        self.assertIsNone(Session(d).process)
        self.assertIsNone(Chat(d).process)
