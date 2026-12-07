# SPDX-License-Identifier: Apache-2.0
import base64, hashlib, unittest
from eva_fk1.chat_adapter import Incoming,transfer_frames,file_message,save_file,MAX_FILE,CHUNK,SMALL_FILE,AttachmentEvents,bridge_error_category,NativeEventGuard,private_network_endpoint
from pathlib import Path
import tempfile
class TransferTests(unittest.TestCase):
    def test_roundtrip_and_ack_counts(self):
        data=bytes(range(256))*4097
        frames=list(transfer_frames("sample.bin",data))
        self.assertEqual(sum(n for _,n in frames),len(data))
        self.assertEqual(frames[0][0]["kind"],"file-start")
        self.assertEqual(frames[-1][0]["kind"],"file-end")
        rx=Incoming()
        for frame,n in frames:
            e={**frame,"event":frame["kind"],"epoch":1}
            result=rx.consume(e)
        self.assertEqual(result["data"],data)
        self.assertIsNone(rx.data)
    def test_incomplete(self):
        rx=Incoming()
        f=next(transfer_frames("sample.bin",b"x"*200000))[0]
        rx.consume({**f,"event":"file-start"})
        with self.assertRaises(ValueError):rx.consume({"event":"file-end","epoch":1})
    def test_limit(self):
        with self.assertRaises(ValueError):next(transfer_frames("sample.bin",b"x"*(MAX_FILE+1)))
    def test_wrong_digest(self):
        rx=Incoming()
        frames=list(transfer_frames("sample.bin",b"x"*200000))
        for frame,_ in frames[:-1]:
            e={**frame,"event":frame["kind"]}
            if e["event"]=="file-start":e["digest"]="0"*64
            rx.consume(e)
        with self.assertRaises(ValueError):rx.consume({"event":"file-end","epoch":1})
    def test_boundaries_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/"sample.bin"
            for n in (1,SMALL_FILE,SMALL_FILE+1,MAX_FILE):
                data=b"x"*n
                p.write_bytes(data)
                f=file_message(p)
                self.assertEqual(f["data"],data)
                frames=transfer_frames(f["name"],f["data"])
                self.assertEqual(sum(count for _,count in frames),n)
            p.write_bytes(b"x"*(MAX_FILE+1))
            with self.assertRaises(ValueError):file_message(p)
            with self.assertRaises(FileExistsError):save_file(p,b"replacement")
            self.assertEqual(p.stat().st_size,MAX_FILE+1)
    def test_offset_and_duplicate_rejected(self):
        rx=Incoming()
        frames=list(transfer_frames("sample.bin",b"x"*(SMALL_FILE+1)))
        start={**frames[0][0],"event":"file-start"}
        rx.consume(start)
        with self.assertRaises(ValueError):rx.consume(start)
        chunk={**frames[1][0],"event":"file-chunk"}
        rx.consume(chunk)
        with self.assertRaises(ValueError):rx.consume(chunk)
    def test_attachment_event_queue_budget(self):
        q=AttachmentEvents()
        a={"event":"file","name":"first.bin","data":b"x"*MAX_FILE}
        b={"event":"file","name":"second.bin","data":b"y"*MAX_FILE}
        q.put(a);q.put(b);q.put({"event":"ack","id":3})
        self.assertIs(q.get_nowait(),a)
        self.assertEqual(q.get_nowait(),{"event":"file-not-retained","name":"second.bin"})
        self.assertEqual(q.get_nowait(),{"event":"ack","id":3})
        q.put(b)
        self.assertIs(q.get_nowait(),b)
        self.assertFalse(q.file_queued)
    def test_native_diagnostics_no_raw_text(self):
        cases=((b"GENESIS session ended: deadline exceeded at private/path","timeout"),
               (b"GENESIS session ended: unexpected acknowledgement","application-sequence"),
               (b"GENESIS session ended: unresolved application acknowledgement","unresolved-record"),
               (b"GENESIS session ended: signer failed","signer"),
               (b"GENESIS session ended: EOF","connection-closed"),
               (b"GENESIS session ended: private message and path","native-error"),
               (b"other private text",None))
        for raw,expected in cases:
            self.assertEqual(bridge_error_category(raw),expected)

class NativeEventGuardTests(unittest.TestCase):
    def test_ordered_bidirectional_events(self):
        g=NativeEventGuard()
        g.accept({"event":"listen"})
        g.accept({"event":"ready"})
        for n in range(1,5):
            g.accept({"event":"submitted","id":n})
            g.accept({"event":"text","id":n,"epoch":n})
            g.accept({"event":"ack","id":n,"epoch":n+1})
        g.accept({"event":"peer-closed"})
        self.assertEqual((g.received,g.submitted,g.acked),(4,4,4))
        with self.assertRaises(ValueError):g.accept({"event":"text","id":5,"epoch":5})
    def test_no_data_before_ready(self):
        for event in ("text","file","file-start","file-chunk","file-end","ack","submitted","local-close"):
            with self.assertRaises(ValueError):
                NativeEventGuard().accept({"event":event,"id":1,"epoch":1})
    def test_repeated_ready_and_listen(self):
        g=NativeEventGuard();g.accept({"event":"listen"})
        with self.assertRaises(ValueError):g.accept({"event":"listen"})
        g.accept({"event":"ready"})
        with self.assertRaises(ValueError):g.accept({"event":"ready"})
        with self.assertRaises(ValueError):g.accept({"event":"listen"})
    def test_epoch_and_id_validation(self):
        for value in (None,0,-1,True,"1",1.0,2**64):
            for key in ("id","epoch"):
                g=NativeEventGuard();g.accept({"event":"ready"})
                event={"event":"text","id":1,"epoch":1}
                event[key]=value
                with self.assertRaises(ValueError):g.accept(event)
    def test_received_sequence(self):
        g=NativeEventGuard();g.accept({"event":"ready"})
        g.accept({"event":"file-start","id":1,"epoch":1})
        for ident in (1,3):
            with self.assertRaises(ValueError):g.accept({"event":"file-chunk","id":ident,"epoch":2})
        g.accept({"event":"file-chunk","id":2,"epoch":2})
        g.accept({"event":"file-end","id":3,"epoch":3})
    def test_ack_sequence(self):
        g=NativeEventGuard();g.accept({"event":"ready"})
        with self.assertRaises(ValueError):g.accept({"event":"ack","id":1,"epoch":1})
        g.accept({"event":"submitted","id":1})
        with self.assertRaises(ValueError):g.accept({"event":"submitted","id":2})
        with self.assertRaises(ValueError):g.accept({"event":"ack","id":2,"epoch":1})
        g.accept({"event":"ack","id":1,"epoch":1})
        with self.assertRaises(ValueError):g.accept({"event":"ack","id":1,"epoch":1})
        g.accept({"event":"submitted","id":2})
        g.accept({"event":"ack","id":2,"epoch":2})

class ManagedOverlayPolicyTests(unittest.TestCase):
    def test_explicit_overlay_consent(self):
        for host in ("100.64.0.1","100.127.255.254"):
            for server in (True,False):
                self.assertEqual(private_network_endpoint(host+":7443",server,True),host+":7443")
                with self.assertRaises(ValueError):private_network_endpoint(host+":7443",server,False)
    def test_no_public_or_invalid_endpoints(self):
        for address in ("100.63.255.254:7443","100.128.0.1:7443","0.0.0.0:7443","224.0.0.1:7443","192.0.2.1:7443","100.64.0.1:0","100.64.0.1:65536","100.64.0.1:-1","localhost:7443"):
            with self.assertRaises(ValueError):private_network_endpoint(address,False,True)
    def test_existing_local_policy(self):
        self.assertEqual(private_network_endpoint("127.0.0.1:0",True,False),"127.0.0.1:0")
        self.assertEqual(private_network_endpoint("192.168.1.2:7443",False,True),"192.168.1.2:7443")
        with self.assertRaises(ValueError):private_network_endpoint("192.168.1.2:7443",False,False)

if __name__=="__main__":unittest.main()
