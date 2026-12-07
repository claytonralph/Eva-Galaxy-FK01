# SPDX-License-Identifier: Apache-2.0
"""Explicit public contact-book persistence; no implicit trust or secrets."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import unicodedata
from dataclasses import dataclass

MAX_BOOK=256*1024
MAX_CONTACTS=64
@dataclass(frozen=True)
class Contact:
    label:str
    path:Path
    digest:str

def label_value(label):
    if not isinstance(label,str):raise ValueError("Invalid contact label")
    label=label.strip()
    if not label or len(label)>48 or any(unicodedata.category(c).startswith("C") for c in label):
        raise ValueError("Contact label must be 1–48 printable characters")
    return label

def local_path(value):
    s=os.fspath(value)
    if not isinstance(s,str) or not s or len(s)>4096 or any(unicodedata.category(c).startswith("C") for c in s):
        raise ValueError("Invalid local file path")
    if s.startswith(("//","\\\\")):raise ValueError("Network and device paths are not supported")
    p=Path(s)
    if not p.is_absolute():raise ValueError("Choose an absolute local path")
    if os.name=="nt" and (not re.fullmatch(r"[A-Za-z]:",p.drive) or ":" in s[2:]):
        raise ValueError("Choose a local drive file")
    return p

def pin_file_digest(path):
    p=local_path(local_path(path).resolve(strict=True))
    if not p.is_file():raise ValueError("Select a regular public identity file")
    with p.open("rb") as f:b=f.read(8193)
    if len(b)>8192 or not b:raise ValueError("Invalid public identity file size")
    # Native composite public identity: exactly two public PEM blocks.
    # This is a format check, not cryptographic validation or authentication.
    normalized=b.replace(b"\r\n",b"\n")
    pattern=(rb"-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PUBLIC KEY-----\n"
             rb"-----BEGIN EVA-GALAXY ML-DSA-65 PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END EVA-GALAXY ML-DSA-65 PUBLIC KEY-----\n?")
    match=re.fullmatch(pattern,normalized)
    if not match:raise ValueError("Select a composite public identity file, not a private identity")
    try:ed,pq=(base64.b64decode(x.replace(b"\n",b""),validate=True) for x in match.groups())
    except ValueError as e:raise ValueError("Invalid public PEM encoding") from e
    if len(ed)!=44 or not ed.startswith(bytes.fromhex("302a300506032b6570032100")) or len(pq)!=1952:
        raise ValueError("Invalid composite public identity format")
    return p,hashlib.sha256(b).hexdigest()

def unique_object(pairs):
    obj={}
    for k,v in pairs:
        if k in obj:raise ValueError("Duplicate contact-book field")
        obj[k]=v
    return obj

class Contacts:
    def __init__(self):self.items={}
    def add(self,label,path):
        label=label_value(label)
        if label in self.items or len(self.items)>=MAX_CONTACTS:raise ValueError("Duplicate contact or contact limit reached")
        p,h=pin_file_digest(path)
        c=Contact(label,p,h);self.items[label]=c;return c
    def select(self,label):
        c=self.items[label]
        p,h=pin_file_digest(c.path)
        if p!=c.path or h!=c.digest:raise ValueError("Public pin file changed; independently verify and add it again")
        return c
    def remove(self,label):del self.items[label]
    def save_new(self,path):
        p=local_path(path)
        rows=[{"label":c.label,"path":str(c.path),"sha256":c.digest} for c in self.items.values()]
        data=(json.dumps({"version":1,"contacts":rows},ensure_ascii=False,indent=2)+"\n").encode("utf-8")
        if len(data)>MAX_BOOK:raise ValueError("Contact book exceeds size limit")
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
    @classmethod
    def load(cls,path):
        p=local_path(path)
        if p.is_symlink() or not p.is_file():raise ValueError("Select a regular contact-book file")
        with p.open("rb") as f:data=f.read(MAX_BOOK+1)
        if len(data)>MAX_BOOK:raise ValueError("Contact book exceeds size limit")
        doc=json.loads(data.decode("utf-8"),object_pairs_hook=unique_object)
        if not isinstance(doc,dict) or set(doc)!={"version","contacts"} or type(doc["version"]) is not int or doc["version"]!=1 or not isinstance(doc["contacts"],list) or len(doc["contacts"])>MAX_CONTACTS:
            raise ValueError("Invalid contact-book format")
        result=cls()
        for row in doc["contacts"]:
            if not isinstance(row,dict) or set(row)!={"label","path","sha256"} or not isinstance(row["path"],str) or not isinstance(row["sha256"],str) or not re.fullmatch("[a-f0-9]{64}",row["sha256"]):
                raise ValueError("Invalid contact record")
            label=label_value(row["label"])
            if label!=row["label"] or label in result.items:raise ValueError("Duplicate or invalid label")
            # Import does not open referenced files or select any peer.
            result.items[label]=Contact(label,local_path(row["path"]),row["sha256"])
        return result
