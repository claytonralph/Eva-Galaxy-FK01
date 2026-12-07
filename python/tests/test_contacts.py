# SPDX-License-Identifier: Apache-2.0
import base64
import json
import tempfile
import unittest
from pathlib import Path
from eva_fk1.contacts import Contacts,pin_file_digest,MAX_BOOK

def public_fixture(fill=0):
    def block(name,data):
        b=base64.b64encode(data).decode()
        return ("-----BEGIN "+name+"-----\n"+"\n".join(b[i:i+64] for i in range(0,len(b),64))+"\n-----END "+name+"-----\n").encode()
    return block("PUBLIC KEY",bytes.fromhex("302a300506032b6570032100")+bytes([fill])*32)+block("EVA-GALAXY ML-DSA-65 PUBLIC KEY",bytes([fill])*1952)

class ContactTest(unittest.TestCase):
    def test_contact_file_change(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"identity.pub";p.write_bytes(public_fixture())
            c=Contacts();first=c.add("Alice",p);self.assertEqual(c.select("Alice"),first)
            with self.assertRaises(ValueError):c.add("Alice",p)
            p.write_bytes(public_fixture(1))
            with self.assertRaises(ValueError):c.select("Alice")
            c.remove("Alice");self.assertFalse(c.items)
    def test_private_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"private.key"
            for data in (b"-----BEGIN PRIVATE KEY-----",b"arbitrary file",public_fixture()+b"trailing text"):
                p.write_bytes(data)
                with self.assertRaises(ValueError):pin_file_digest(p)
    def test_explicit_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"identity.pub";p.write_bytes(public_fixture())
            c=Contacts();first=c.add("Alice",p);book=Path(d)/"contacts.json";c.save_new(book)
            with self.assertRaises(FileExistsError):c.save_new(book)
            self.assertEqual(Contacts.load(book).select("Alice"),first)
            p.unlink()
            restored=Contacts.load(book);self.assertEqual(restored.items["Alice"],first)
            with self.assertRaises(OSError):restored.select("Alice")
    def test_malformed_book(self):
        with tempfile.TemporaryDirectory() as d:
            b=Path(d)/"contacts.json"
            for raw in (b'{"version":1,"version":1,"contacts":[]}',b'{"version":true,"contacts":[]}',b'{"version":1,"contacts":null}',b'x'*(MAX_BOOK+1)):
                b.write_bytes(raw)
                with self.assertRaises(ValueError):Contacts.load(b)
            for path in ("relative.pub","//example.invalid/file"):
                b.write_text(json.dumps({"version":1,"contacts":[{"label":"Alice","path":path,"sha256":"a"*64}]}))
                with self.assertRaises(ValueError):Contacts.load(b)
if __name__=="__main__":unittest.main()
