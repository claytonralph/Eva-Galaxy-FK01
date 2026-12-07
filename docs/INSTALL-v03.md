# Installation and ordinary experimental operation

Use the native amd64 executable set for your platform. Verify SHA-256 hashes against the candidate artifact manifest. Start with a new directory and trusted executable path. Store any secret file in a separate, access-controlled location; never put its contents in a command-line argument. Unix private files and audit directories must deny group/other access. Windows requires actual ACL configuration and inspection; Unix mode bits do not prove Windows protection. Use a separately managed account or service where supported by your deployment, but the default child runs under the same account.

Generate disposable identities:
```
evagalaxy-v03 keygen -dir alice
evagalaxy-v03 keygen -dir bob
```
For passphrase storage, explicitly supply -passphrase-file PATH to an existing separately protected high-entropy secret file. The exact bytes are used. PBKDF2-SHA-256 600,000 iterations derives a KEK with random salt; it is not persisted. Select that same mode when running identity-check, rewrap or an endpoint. The raw storage.key mode is compatible but does not independently protect the KEK. Do not co-locate secrets for meaningful protection.

Authenticate and exchange the public identity files separately. Run a local server and client in separate terminals:
```
evagalaxy-v03 server -profile lock-s -identity bob -peer alice/identity.pub -address 127.0.0.1:7443 -once
evagalaxy-v03 client -profile lock-s -identity alice -peer bob/identity.pub -address 127.0.0.1:7443
```
On Windows use the .exe names. Type one line per message; EOF initiates a bounded final closure. The server echoes confirmed messages, not a general chat user interface. Select lock-s-apex explicitly on both sides for the experimental native ML-DSA TLS opening. No downgrade. -stats reports local metrics to stderr. -min-turn-spacing permits slower spacing than the one-second default. -audit-dir selects an existing suitable directory.

Optional ECHO-R: give both endpoints -echo-dir NEW_DIRECTORY; the server must use -once. The paths are separate and must not exist. A mismatched consent profile is refused. Review each completed or incomplete ledger using:
```
echo-receipt-review -ledger-v1 -pub alice/identity.pub bob/identity.pub CLIENT_LEDGER
```
The public keys must be independently authenticated. Retain or delete receipts according to your experimental data policy; deletion cannot revoke copies.

Storage maintenance: identity-check -dir DIR checks both public pins; rewrap -dir DIR -out NEW_DIR writes a new verified encrypted copy; choose -passphrase-file for existing passphrase storage and -new-passphrase-file for new passphrase storage. For offline legacy composite PEM import use eva-signerd import-pem -key OLD.key -public OLD.pub -out NEW_DIR -passphrase-file PATH. Stop affected endpoints before changing paths. Copies are not revoked by rewrapping. For suspected compromise, stop endpoints, remove the old peer pin out of band, generate a new signing identity, authenticate both new public keys and update the configuration before restarting. No secure-erasure guarantee.
