# SPDX-License-Identifier: Apache-2.0
"""Local GUI-to-native bridge. Never executes received content."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import subprocess
from . import native_process
import threading
import time
from .engine import verified_engine, endpoint_address, validate_message, PROFILES, separate_secret

SMALL_FILE=128*1024
MAX_FILE=8*1024*1024
CHUNK=64*1024
MAX_FRAME=200*1024
ACK_TIMEOUT=35.0
MANAGED_OVERLAY_RANGE=ipaddress.IPv4Network("100.64.0.0/10")

def private_network_endpoint(value,server=False,lan=False):
    """Explicit private-network consent; never infer that an address is trusted."""
    host,sep,port=value.rpartition(":")
    if sep and port.isascii() and port.isdecimal():
        ip=ipaddress.IPv4Address(host)
        if ip in MANAGED_OVERLAY_RANGE:
            if not lan:raise ValueError("Explicit managed VPN consent required")
            n=int(port)
            if not (0 if server else 1)<=n<=65535:raise ValueError("Invalid port")
            return f"{ip}:{n}"
    return endpoint_address(value,server,lan)

def bridge_error_category(line):
    # Fixed categories only; never retain raw stderr, paths or message content.
    if not isinstance(line,bytes) or not line.startswith(b"GENESIS session ended:"):return None
    reason=line[len(b"GENESIS session ended:"):].lower()
    for terms,label in (((b"timeout",b"deadline",b"timed out"),"timeout"),((b"unexpected acknowledgement",b"outstanding message",b"application sequence"),"application-sequence"),((b"unresolved",),"unresolved-record"),((b"signer",),"signer"),((b"closed",b"eof",b"reset",b"broken pipe"),"connection-closed")):
        if any(term in reason for term in terms):return label
    return "native-error"
def bridge_path(directory):
    d=Path(directory).resolve(strict=True)
    name="genesis-chat.exe" if os.name=="nt" else "genesis-chat"
    path=d/name
    line=(d/"BRIDGE-SHA256.txt").read_text(encoding="ascii").strip()
    match=re.fullmatch(r"([0-9a-f]{64})  "+re.escape(name),line)
    if not match or path.is_symlink() or not path.is_file():
        raise ValueError("Missing chat bridge or package hash")
    with path.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=match[1]:
            raise ValueError("Chat bridge hash mismatch")
    return str(path)

def file_message(path):
    p=Path(path)
    if not p.is_file() or p.is_symlink():raise ValueError("Select a regular file")
    with p.open("rb") as f:data=f.read(MAX_FILE+1)
    if not data or len(data)>MAX_FILE:raise ValueError("File size must be 1 to 8 MiB")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}",p.name) or p.name.endswith((".", " ")):
        raise ValueError("Use a portable ASCII filename, at most 80 characters")
    stem=p.name.split(".",1)[0].upper()
    if stem in {"CON","PRN","AUX","NUL"} or re.fullmatch(r"(COM|LPT)[0-9]",stem):raise ValueError("Reserved filename")
    return {"v":2,"kind":"file","name":p.name,"data":data}

def transfer_frames(name,data):
    if not isinstance(data,bytes) or not 0<len(data)<=MAX_FILE:
        raise ValueError("Invalid file payload")
    if len(data)<=SMALL_FILE:
        yield {"v":2,"kind":"file","name":name,"data":base64.b64encode(data).decode("ascii")},len(data)
        return
    yield {"v":2,"kind":"file-start","name":name,"size":len(data),"digest":hashlib.sha256(data).hexdigest()},0
    for off in range(0,len(data),CHUNK):
        chunk=data[off:off+CHUNK]
        yield {"v":2,"kind":"file-chunk","offset":off,"data":base64.b64encode(chunk).decode("ascii")},len(chunk)
    yield {"v":2,"kind":"file-end"},0

class NativeEventGuard:
    """Defence in depth at the local native-to-desktop event boundary."""
    RECORDS=frozenset(("text","file","file-start","file-chunk","file-end"))
    def __init__(self):
        self.ready=False
        self.listening=False
        self.closed=False
        self.received=0
        self.submitted=0
        self.acked=0
    @staticmethod
    def positive_uint(value):
        return type(value) is int and 0<value<=2**64-1
    def accept(self,event):
        if not isinstance(event,dict) or self.closed:
            raise ValueError("Invalid native event lifecycle")
        kind=event.get("event")
        if kind=="listen":
            if self.listening or self.ready:raise ValueError("Unexpected listen event")
            self.listening=True
            return
        if kind=="ready":
            if self.ready:raise ValueError("Duplicate readiness event")
            self.ready=True
            return
        if not self.ready:raise ValueError("Event before authenticated readiness")
        if kind in ("local-close","peer-closed"):
            self.closed=True
            return
        if kind not in self.RECORDS and kind not in ("ack","submitted"):
            raise ValueError("Unexpected native event")
        ident=event.get("id")
        if not self.positive_uint(ident):raise ValueError("Invalid native record ID")
        if kind!="submitted" and not self.positive_uint(event.get("epoch")):
            raise ValueError("Invalid authenticated epoch observation")
        if kind in self.RECORDS:
            if ident!=self.received+1:raise ValueError("Unexpected received record ID")
            self.received=ident
        elif kind=="submitted":
            if ident!=self.submitted+1 or self.submitted!=self.acked:
                raise ValueError("Unexpected submitted record ID")
            self.submitted=ident
        else:
            if ident!=self.acked+1 or ident!=self.submitted:
                raise ValueError("Unexpected acknowledgement ID")
            self.acked=ident

class Incoming:
    def __init__(self):
        self.data=None
    def consume(self,e):
        kind=e["event"]
        if kind=="file-start":
            size=e["size"];name=e["name"];digest=e["digest"]
            if self.data is not None or type(size) is not int or not SMALL_FILE<size<=MAX_FILE or not re.fullmatch(r"[0-9a-f]{64}",digest):
                raise ValueError("Invalid incoming transfer start")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}",name) or name.endswith(("."," ")):
                raise ValueError("Invalid incoming filename")
            stem=name.split(".",1)[0].upper()
            if stem in {"CON","PRN","AUX","NUL"} or re.fullmatch(r"(COM|LPT)[0-9]",stem):
                raise ValueError("Reserved filename")
            self.size=size;self.name=name;self.digest=digest;self.data=bytearray()
        elif kind=="file-chunk":
            if self.data is None or e.get("offset",0)!=len(self.data):
                raise ValueError("Invalid incoming offset")
            chunk=base64.b64decode(e["data"],validate=True)
            if not 0<len(chunk)==min(CHUNK,self.size-len(self.data)):
                raise ValueError("Invalid incoming chunk size")
            self.data.extend(chunk)
        elif kind=="file-end":
            if self.data is None or len(self.data)!=self.size or hashlib.sha256(self.data).hexdigest()!=self.digest:
                raise ValueError("Incomplete incoming transfer")
            result={"event":"file","name":self.name,"data":bytes(self.data),"epoch":e["epoch"]}
            self.data=None
            return result
        else:
            raise ValueError("Unknown transfer event")
        return None

def save_file(path,data):
    if not isinstance(data,bytes) or not 0<len(data)<=MAX_FILE:raise ValueError("Invalid file")
    # The user supplies the destination. Never create or overwrite automatically.
    with Path(path).open("xb") as f:f.write(data)

class AttachmentEvents(queue.Queue):
    """Retain at most one complete attachment in the controller event queue."""
    def __init__(self):
        super().__init__(maxsize=16)
        self.file_queued=False
    def _put(self,event):
        # Queue's mutex is held by put(). An extra completed attachment is
        # replaced with a lightweight notice, not another large payload.
        if event.get("event")=="file":
            if self.file_queued:
                event={"event":"file-not-retained","name":event["name"]}
            else:
                self.file_queued=True
        super()._put(event)
    def _get(self):
        event=super()._get()
        if event.get("event")=="file":self.file_queued=False
        return event

class Chat:
    def __init__(self,directory):
        self.app,self.signer=verified_engine(directory)
        self.bridge=bridge_path(directory)
        self.events=AttachmentEvents()
        self.outgoing=queue.Queue(maxsize=1)
        self.terminal=threading.Event()
        self.final=None;self.ready=False;self.pending=False;self.closing=False
        self.process=None;self.failed=False
        self.lock=threading.Lock()
        self.frames=None;self.inflight_bytes=0;self.acknowledged_bytes=0
        self.inflight_id=None;self.next_id=0;self.ack_deadline=None
        self.watch_stop=threading.Event()
        self.incoming=Incoming()
        self.native_error=None
        self.event_guard=NativeEventGuard()
    def progress(self):
        with self.lock:return self.acknowledged_bytes
    def _queue_next(self):
        try:
            frame,count=next(self.frames)
        except StopIteration:
            self.frames=None;self.pending=False;self.inflight_bytes=0
            return False
        self.inflight_bytes=count
        self.next_id+=1;self.inflight_id=self.next_id
        self.outgoing.put_nowait(frame)
        self.ack_deadline=time.monotonic()+ACK_TIMEOUT
        return True
    def emit(self,e):
        try:self.events.put(e,timeout=1)
        except queue.Full:
            self.failed=True
            if self.process.poll() is None:self.process.terminate()
    def start(self,role,profile,identity,peer,address,secret="",lan=False):
        if self.process is not None:raise RuntimeError("New controller required")
        if role not in ("client","server") or profile not in PROFILES:raise ValueError("Explicit role and profile required")
        self.app,self.signer=verified_engine(Path(self.app).parent)
        self.bridge=bridge_path(Path(self.bridge).parent)
        d=Path(identity).resolve(strict=True);p=Path(peer).resolve(strict=True)
        if not d.is_dir() or not p.is_file():raise ValueError("Select identity and authenticated peer pin")
        args=[self.bridge,"-role",role,"-profile",profile,"-identity",str(d),"-peer",str(p),"-signer",self.signer,"-address",private_network_endpoint(address,role=="server",lan)]
        if lan:args+=["-lan"]
        s=separate_secret(d,secret)
        args+=["-passphrase-file",str(s)]
        proc=self.process=native_process.popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def reader():
            try:
                while True:
                    line=proc.stdout.readline(MAX_FRAME+4096)
                    if not line:break
                    if not line.endswith(b"\n"):raise ValueError("Oversized bridge event")
                    e=json.loads(line)
                    self.event_guard.accept(e)
                    kind=e.get("event")
                    if kind=="ready":self.ready=True
                    elif kind=="ack":
                        with self.lock:
                            if not self.pending or e.get("id")!=self.inflight_id:raise ValueError("Unexpected acknowledgement")
                            self.acknowledged_bytes+=self.inflight_bytes
                            self.inflight_id=None
                            self.ack_deadline=None
                            if self.closing:
                                self.frames=None
                                continue
                            if self._queue_next():continue
                    elif kind=="submitted":
                        # Internal records must not fill the UI event queue.
                        continue
                    elif kind in ("file-start","file-chunk","file-end"):
                        e=self.incoming.consume(e)
                        if e is None:continue
                    elif kind=="file":
                        data=base64.b64decode(e["data"],validate=True)
                        if not 0<len(data)<=SMALL_FILE:raise ValueError("Invalid file event")
                        e["data"]=data
                    elif kind not in ("listen","text","local-close","peer-closed"):raise ValueError("Unexpected bridge event")
                    self.emit(e)
            except Exception:
                self.failed=True
                self.emit({"event":"error","text":"Bridge output failed validation"})
                if proc.poll() is None:proc.terminate()
            finally:
                proc.stdout.close()
        def writer():
            try:
                while True:
                    e=self.outgoing.get()
                    if e is None:return
                    raw=json.dumps(e,ensure_ascii=False,separators=(",",":")).encode("utf-8")
                    if len(raw)>MAX_FRAME:raise ValueError("Local frame too large")
                    proc.stdin.write(raw+b"\n");proc.stdin.flush()
            except (OSError,ValueError):
                self.failed=True
                if proc.poll() is None:proc.terminate()
            finally:
                try:proc.stdin.close()
                except OSError:self.failed=True
        def stderr():
            try:
                # Drain in bounded pieces, including any overlong diagnostic line.
                while True:
                    line=proc.stderr.readline(4096)
                    if not line:break
                    category=bridge_error_category(line)
                    if category is not None:
                        with self.lock:self.native_error=category
            finally:
                proc.stderr.close()
        def watchdog():
            while not self.watch_stop.wait(.1):
                with self.lock:
                    expired=(not self.closing and self.pending and self.ack_deadline is not None
                             and time.monotonic()>=self.ack_deadline)
                    if expired:
                        self.failed=True
                        self.closing=True
                        self.frames=None
                if expired:
                    if proc.poll() is None:
                        try:proc.terminate()
                        except OSError:pass
                    self.emit({"event":"error","text":"Peer bridge acknowledgement deadline expired; transfer unresolved"})
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:proc.kill()
                        except OSError:pass
                    return
        threads=[threading.Thread(target=fn,daemon=True) for fn in (reader,writer,stderr,watchdog)]
        for t in threads:t.start()
        def watch():
            code=proc.wait()
            self.watch_stop.set()
            # Wake a writer waiting for another request after remote closure.
            # A queued unsent frame remains unresolved; never report success.
            with self.lock:self.closing=True
            try:self.outgoing.put_nowait(None)
            except queue.Full:
                try:
                    abandoned=self.outgoing.get_nowait()
                    if abandoned is not None:self.failed=True
                except queue.Empty:pass
                try:self.outgoing.put_nowait(None)
                except queue.Full:self.failed=True
            for t in threads:t.join(timeout=3)
            if any(t.is_alive() for t in threads):self.failed=True
            with self.lock:
                self.final=(code if not self.failed else -1,self.pending or self.failed or self.incoming.data is not None)
                self.frames=None;self.incoming.data=None;self.ack_deadline=None
            self.terminal.set()
            self.emit({"event":"exit","code":self.final[0],"unresolved":self.final[1],"native_error":self.native_error})
        threading.Thread(target=watch,daemon=True).start()
    def send(self,frame):
        with self.lock:
            if not self.ready or self.closing or self.pending or self.failed or self.process.poll() is not None:raise RuntimeError("Session not ready or acknowledgement pending")
            if frame.get("kind")=="file":
                self.frames=transfer_frames(frame["name"],frame["data"])
            else:
                self.frames=iter(((frame,0),))
            self.acknowledged_bytes=0
            self.pending=True
            try:self._queue_next()
            except Exception:
                self.pending=False;self.frames=None;self.ack_deadline=None;self.inflight_id=None
                raise
    def text(self,message):self.send({"v":2,"kind":"text","text":validate_message(message)})
    def stop(self):
        p=self.process
        if not p or p.poll() is not None:return
        with self.lock:
            if self.closing and not self.failed:return
            self.closing=True
            graceful=self.ready and not self.failed and not self.pending and self.incoming.data is None
        if graceful:
            self.outgoing.put(None,timeout=2)
            try:p.wait(timeout=18);return
            except subprocess.TimeoutExpired:pass
        self.failed=True
        if p.poll() is None:p.terminate()
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
