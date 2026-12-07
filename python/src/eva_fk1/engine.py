# SPDX-License-Identifier: Apache-2.0
# Modified for SDK v0.1.0: package-relative secret helper import.
"""Desktop adapter for the immutable, experimental v0.3 engine."""
import hashlib
import ipaddress
import os
from pathlib import Path
import queue
import re
import subprocess
from . import native_process
import threading
import unicodedata

HASHES = {
    "posix": {
        "evagalaxy-v03": "6bf110f69ac8442642143a026158254975592b4f2b917fed4c8ec5b02c2562bb",
        "eva-signerd": "9f2714af9c91247d5409671c002f78dbd6e50da92a42a3aac9c471ff0d274e2d",
    },
    "nt": {
        "evagalaxy-v03.exe": "3f7621558f5de410a69fe75d974cee9cc9a05ed70fd4d77f62418613f9fa03ab",
        "eva-signerd.exe": "95f5853b6daf1391b85f3356aae6b4e14063d2fd49157ba1af213b1220afa5e6",
    },
}
PROFILES = ("lock-s", "lock-s-apex")
MAX_TEXT = 4096

def verified_engine(directory):
    directory = Path(directory).resolve(strict=True)
    paths = []
    for name, expected in HASHES[os.name].items():
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing verified engine component: " + name)
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise ValueError("Engine hash mismatch: " + name)
        paths.append(str(path))
    return tuple(paths)

PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

def endpoint_address(value, server=False, lan=False):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isascii() or not port.isdecimal():
        raise ValueError("Enter a numeric IPv4 address and port")
    ip = ipaddress.IPv4Address(host)
    if str(ip) != "127.0.0.1" and not (lan and any(ip in n for n in PRIVATE_NETWORKS)):
        raise ValueError("Use loopback or explicitly enable a private IPv4 network")
    n = int(port)
    if not (0 if server else 1) <= n <= 65535:
        raise ValueError("Invalid port")
    return f"{ip}:{n}"

def loopback_address(value, server=False):
    return endpoint_address(value, server, False)

def separate_secret(directory, secret, *, new=False):
    if not directory or not secret:
        raise ValueError("Select an identity directory and a separately stored passphrase file")
    folder=Path(directory).resolve(strict=False)
    path=Path(secret).resolve(strict=not new)
    # Resolve aliases before comparison; normcase covers Windows case variations.
    parent=os.path.normcase(str(folder))
    target=os.path.normcase(str(path))
    try:
        if os.path.commonpath([parent,target])==parent:
            raise ValueError("Passphrase file must be outside the identity directory")
    except ValueError as exc:
        # commonpath raises on distinct Windows drives, which are separate.
        if str(exc).startswith("Passphrase"):raise
        if os.name!="nt" or folder.drive.lower()==path.drive.lower():raise
    if folder.exists():
        for ancestor in path.parents:
            if ancestor.exists() and os.path.samefile(folder,ancestor):
                raise ValueError("Passphrase file must be outside the identity directory")
    if new:
        if path.exists():raise FileExistsError("Choose a new passphrase file")
    else:
        if not path.is_file():raise ValueError("Select a regular passphrase file")
        if path.stat().st_nlink!=1:raise ValueError("Hard-linked passphrase files are not supported")
    return path

def create_secret_file(directory, secret):
    from .private_secret import create_secret_file as create_private
    return create_private(directory, secret)


def identity_args(directory, secret=""):
    args = ["-dir", str(Path(directory).absolute())]
    path=separate_secret(directory,secret)
    args += ["-passphrase-file", str(path)]
    return args

def endpoint_args(role, profile, identity, peer, address, secret="", consent=False, ledger="", lan=False):
    if role not in ("client", "server") or profile not in PROFILES:
        raise ValueError("Select an explicit role and profile")
    directory = Path(identity).resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("Identity must be a directory")
    public = Path(peer).resolve(strict=True)
    if not public.is_file():
        raise ValueError("Peer pin must be a file")
    args = [role, "-profile", profile, "-identity", str(directory), "-peer", str(public),
            "-address", endpoint_address(address, role=="server", lan)]
    if role == "server":
        args += ["-once"]
    args += identity_args(identity, secret)[2:]
    if consent:
        if not ledger or Path(ledger).exists():
            raise ValueError("Select a new receipt directory")
        args += ["-echo-dir", str(Path(ledger).absolute())]
    elif ledger:
        raise ValueError("Explicit consent required to create receipts")
    return args

def validate_message(message):
    if not message or any(unicodedata.category(c) in ('Cc','Cf','Cs','Zl','Zp') for c in message):
        raise ValueError("Enter one nonempty line without control characters")
    if len(message.encode("utf-8")) > MAX_TEXT:
        raise ValueError("Message exceeds desktop limit of 4096 UTF-8 bytes")
    return message

def parse_line(line, lan=False):
    if line.startswith("LISTEN "):
        return ("listen",endpoint_address(line[7:], lan=lan))
    match = re.fullmatch(r"CONFIRMED epoch=([1-9][0-9]*) (.*)",line)
    if match:
        return ("confirmed",(int(match.group(1)),match.group(2)))
    raise ValueError("Unexpected engine stdout record")

class Session:
    """Own one child; UI polls events. No shell, no persistent message log."""
    def __init__(self, directory):
        self.app,self.signer=verified_engine(directory)
        self.events=queue.Queue(maxsize=128)
        self.process=None
        self.role=None
        self.pending=None
        self.lock=threading.Lock()
        self.reader_done=threading.Event()
        self.closing=False
        self.failed=False
        self.terminal=threading.Event()
        self.final=None

    def _emit(self,event):
        try:
            self.events.put(event,timeout=1)
        except queue.Full:
            # Report terminal state separately even if the event queue is full.
            self.failed=True
            p=self.process
            if p and p.poll() is None:
                p.terminate()

    def operation(self,name,directory,secret=""):
        if name not in ("keygen","identity-check"):
            raise ValueError("Unsupported identity operation")
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("Stop active session first")
        self.app,self.signer=verified_engine(Path(self.app).parent)
        cmd=[self.app,name,*identity_args(directory,secret),"-signer",self.signer]
        result=native_process.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,
                              text=True,encoding="utf-8",errors="replace",timeout=35,check=False)
        if result.returncode:
            raise RuntimeError("Identity operation failed; check selected paths and secret mode")
        return result.stdout[:4096]

    def start(self,role,profile,identity,peer,address,secret="",consent=False,ledger="",lan=False):
        if self.process is not None:
            raise RuntimeError("Create a new session controller after stopping")
        args=endpoint_args(role,profile,identity,peer,address,secret,consent,ledger,lan)
        self.app,self.signer=verified_engine(Path(self.app).parent)
        self.role=role
        self.process=native_process.popen([self.app,*args,"-signer",self.signer],
            stdin=subprocess.PIPE if role=="client" else subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
            encoding="utf-8",errors="strict",bufsize=1)
        p=self.process
        def drain_stdout():
            try:
                for line in p.stdout:
                    kind,value=parse_line(line.rstrip("\r\n"),lan)
                    if kind=="listen" and (role!="server" or value.rpartition(":")[0]!=address.rpartition(":")[0]):
                        raise ValueError("Unexpected listener address")
                    if kind=="confirmed":
                        with self.lock:
                            if self.role!='client' or self.pending!=value[1]:
                                self._emit(("error","Unexpected echo; session stopped"))
                                p.terminate()
                                return
                            self.pending=None
                    self._emit((kind,value))
            except Exception:
                self._emit(("error","Engine output failed validation"))
                if p.poll() is None: p.terminate()
            finally:
                self.reader_done.set()
        def drain_stderr():
            # Show only the fixed-format public fingerprints, not raw diagnostics.
            try:
                for line in p.stderr:
                    match=re.fullmatch(r'peer Ed25519 SHA-256 ([0-9a-f]{64}); ML-DSA-65 SHA-256 ([0-9a-f]{64})',line.strip())
                    if match:self._emit(('peer-pins',match.groups()))
            except (OSError,UnicodeError):
                self.failed=True
        stdout=threading.Thread(target=drain_stdout,daemon=True)
        stderr=threading.Thread(target=drain_stderr,daemon=True)
        stdout.start();stderr.start()
        def watch():
            code=p.wait()
            stdout.join(timeout=2);stderr.join(timeout=2)
            with self.lock:
                unresolved=self.pending is not None
                self.pending=None
            for stream in (p.stdin,p.stdout,p.stderr):
                if stream and not stream.closed: stream.close()
            self.final=(code if not self.failed else -1,unresolved or self.failed)
            self.terminal.set()
            self._emit(("exit",self.final))
        threading.Thread(target=watch,daemon=True).start()
        self._emit(("started",role))

    def send(self,message):
        message=validate_message(message)
        with self.lock:
            p=self.process
            if self.role!="client" or p is None or p.poll() is not None or self.pending is not None or self.closing or self.failed:
                raise RuntimeError("Client unavailable or awaiting confirmation")
            if p.stdin.closed:
                raise RuntimeError("Client is closing")
            self.pending=message
            try:
                p.stdin.write(message+"\n")
                p.stdin.flush()
            except (OSError,ValueError):
                self.pending=None
                raise RuntimeError("Engine input closed")
        return message

    def stop(self):
        p=self.process
        if p is None or p.poll() is not None: return
        with self.lock:
            if self.closing:return
            self.closing=True
        if self.role=="client":
            # EOF requests the engine's bounded graceful close.
            with self.lock:
                if p.stdin and not p.stdin.closed: p.stdin.close()
            try: p.wait(timeout=35);return
            except subprocess.TimeoutExpired: pass
        self.failed=True  # forced termination is not graceful completion
        if p.poll() is None:p.terminate()
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill();p.wait(timeout=5)
