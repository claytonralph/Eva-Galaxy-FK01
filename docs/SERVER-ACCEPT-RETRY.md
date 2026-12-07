# Server accept retry

The CLI server now exits its accept loop when the listener is closed. Other accept errors are retried with exponential backoff from 10 ms to 1 s, reset after a successful session setup. This is necessary because the Eva-Galaxy Listener.Accept method combines TCP accept and TLS/FK-1 setup, so a handshake rejection is also returned as an error and must not terminate the listener.

This avoids a persistent-error busy loop. It does not impose a connection concurrency limit, an idle-session timeout or a handshake-rate security guarantee. A peer can still occupy an in-progress handshake until the existing handshake deadline. Session handlers still need their own lifecycle bounds.
