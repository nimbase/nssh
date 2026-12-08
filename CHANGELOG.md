# Changelog

## Unreleased

- TCP forwarding, slice B (`ssh -R` shape): `tcpip-forward`/
  `cancel-tcpip-forward` global request builders + answers (bound port
  reported, port-0 allocation via `getsockname`), server-side
  `ForwardListener` (policy-checked bind, accept opens
  `forwarded-tcpip`, pre-confirm originator bytes buffered and replayed,
  established streams survive cancel via `routeChannel`), client-side
  `forwarded-tcpip` accept bridged to a configured local target
  (`serveForwardedTcpip`). Global replies surface as `cevGlobalOk`
  (bound port in `status`, 0 when the server reports none) /
  `cevGlobalFail`. New tests (codec, listener lifecycle, full -R
  loopback with cancel) and interop cases F (system `ssh -R` through
  our listener) and G (our client requests -R from system sshd, incl.
  cancel); `examples/fwd_rloopback.nim`. Fire-and-forget `tcpip-forward`
  (wantReply=false) is served silently for explicit ports; port 0
  without reply is declined (the allocation could never be reported),
  and cancel answers only go out when a reply was asked (a stray
  SUCCESS would corrupt the peer's next global request). Interop notes: this sshd
  answers explicit-port forwards with bare SUCCESS (client falls back
  to the requested port); `SO_REUSEPORT` lets a duplicate bind succeed,
  so duplicate forwards are the app's table to refuse.
  Known limitation (from slice A): powpow discards socket bytes
  arriving after our SHUT_WR.
- TCP forwarding, slice A (`ssh -L` shape): `openDirectTcpipChannel`
  builder + `direct-tcpip` parser (RFC 4254 §7.2) in `channel` with
  explicit `confirmChannel`/`denyChannel` (no auto-confirm; OPEN_FAILURE
  reasons surface on `cevOpenFailure.status`), unknown channel types
  (e.g. `forwarded-tcpip`) refused cleanly without raising. New
  `forward` module: `ForwardBridge` pumps (channel <-> powpow socket,
  EOF half-close via socket shutdown, target close delivers EOF+CLOSE,
  shut-window overflow tears down instead of growing past
  `MaxPendingSend`), `serveDirectTcpip` (callback policy, default deny;
  dial failure denies with connect-failed). New `test_forward` suite
  (codec, policy, bridge, live loopback echo incl. EOF chain) and
  interop case E (system `ssh -L` through our server, echo round trip);
  `examples/fwd_loopback.nim`.
  Known limitation: powpow discards socket bytes arriving after our
  SHUT_WR, so a target that replies only after observing EOF loses its
  reply. Remote forwarding (`tcpip-forward`/`forwarded-tcpip`) deferred.
- SFTP client compliance: id-matched replies (`packetId`/`expectResponse`;
  pipelined responses resolve independently, mismatches raise instead of
  misattributing), `SftpError` instead of `doAssert` on all client paths,
  one-shot helpers (`statPath`/`lstatPath`/`fstatHandle`,
  `setstat`/`fsetstat`/`lsetstat` paths, `remove`/`mkdir`/`rmdir`/`rename`/
  `realpath`/`readlink`/`symlink`/`posixRename`/`hardlink`/`fsync`/
  `copyData` paths, `statvfs`/`fstatvfs`, `expandPath`/`homeDirectory`,
  `usersGroups` with a new `readUsersGroupsReply` decoder),
  `listDir` (READDIR-until-EOF), `readAll` (capped), `negotiateLimits`
  with `effectiveChunk` clamping, `downloadFileAsync` mirroring
  `uploadFileAsync`. `StreamUploader.push`/`drainAcks` track pending ids
  so shared-client responses are never swallowed. New interop case D:
  our client vs system `sshd`/`sftp-server` (put/get/stat/rename/symlink/
  statvfs/limits/posix-rename/copy-data/users-groups, all green).
- Fixed `OsBackend.remove` rejecting symlinks with absolute virtual
  targets (e.g. SFTP-created `/alias` -> `/real.txt`): dangling links
  are now removable like OpenSSH.

- SFTP client (`sftp_client`): builders for every v3 op plus all OpenSSH
  extensions, decoded `SftpResponse` queue, sync memory-flat
  `uploadFile`/`downloadFile`, `readChunkAsync`/`writeChunkAsync` and
  `uploadFileAsync` via powpow `ThreadPool` (`postToLoop` back to the SSH
  loop), and `StreamUploader` pipelined writes with `needsPause`/
  `drainAcks` backpressure (`mux.pendingBytes`, `cevWindowAdjust`).
  `examples/sftp_client_loopback.nim`, `examples/sftp_stream.nim`.
- SFTP OpenSSH extensions (PROTOCOL §4): server advertises versions in
  `VERSION`, dispatches `EXTENDED` for `posix-rename`, `statvfs`/
  `fstatvfs` (full 11-field `SftpStatvfs`), `hardlink`, `fsync`,
  `lsetstat`, `limits` (`SftpLimits` via `defaultLimits`),
  `expand-path`, `copy-data`, `home-directory`, `users-groups-by-id`.
  New `OsBackend` methods, `ReadOnlyBackend` denies, `denyExtensions`
  (also on `MatchRule`/`serverFor`).
- Async SFTP server (`sftp_async`): `SftpAsyncServer` reassembles on the
  loop thread and runs `serveOne` on `ThreadPool` workers (FIFO, one op
  at a time per connection), posting responses via `postToLoop`.
- SYMLINK wire order now follows OpenSSH (target then link, PROTOCOL
  §4.1); the old link-first order was incompatible with system `sftp`.
- `ChannelMux.pendingBytes` exposes the stashed-behind-window total for
  streaming backpressure.

- Memory-flat bulk transfer. `sendData`/`sendExtendedData` now accept
  everything (queue-all): what fits the peer window frames at once,
  the rest waits in a bounded per-channel stash (`MaxPendingSend`,
  4 MB, raises instead of growing) and flushes on WINDOW_ADJUST.
  Previously the remainder was silently dropped when the window shut.
  WINDOW_ADJUST emits `cevWindowAdjust` (`status` = granted bytes) so
  bulk senders can pace; `sendEof` flushes best-effort; `sendClose`
  frees the stash.
- Receiver re-grants its channel window as DATA is consumed, so
  streams wider than one window keep flowing (previously any transfer
  past 1 MB died with "window exceeded").
- Single-buffer CTR packets: encode into the final buffer, CTR-XOR in
  place via new `ctrCryptInPlace`, append the tag without `&` copies.
  MAC ordering preserved (plaintext-side first for plain CTR,
  ciphertext-side for ETM; verified before decrypt on receive).
  SFTP reassembly dispatches from a view and compacts its buffer
  instead of re-slicing per packet.
- `examples/bench_sftp.nim`: 32 MB SFTP upload + 32 MB download
  through the encrypted loopback, streamed and verified
  incrementally: ~100 MB/s each way at under 4 MB peak RSS.

- RFC 4253 §9 rekeying: KEXINIT in open state starts/responds to
  re-exchange under the old encryption (no role change, no second
  KEXINIT, fresh ephemeral per exchange). NEWKEYS flips send/recv to
  pending keys per direction (§7.3); sequence numbers continue, never
  reset (§6.4); session_id stays the first H (§7.2). App messages queue
  during rekey (§7.1), transport control flows. Emits `evRekeyDone`.
- Automatic rekey triggers: 1 GB sent/recv, 1M packets, 3600s
  (RFC 4253 §9 RECOMMENDED 1 GB / 1 hour), plus 2^16-packet seqno
  margin. `requestRekey`/`needsRekey`/`setRekeyPolicy`/`rekeyStats`.
- Client host-key verification: `VerifyMode` (`vmAutoTrust`/`vmStrict`/
  `vmTofu`), `knownHostsFile` + `onHostKey` on `newSshClient`/`dial`,
  new `knownhosts` module (parse/match/append, `[host]:port`,
  `ssh-ed25519` only, hashed entries rejected explicitly).
- Opt-in keepalive: `setKeepalive`/`pollKeepalive` + `keepaliveIntervalMs`
  / `idleTimeoutMs` on client/server; `poll` drives timers, sends
  `IGNORE`, disconnects on idle timeout.
- `wire.dispatch` and client/server expose `onRekey` (`evRekeyDone`
  falls back to `onReady` for legacy loops).
- Channels: `window-change` (RFC 4254 §6.7) and `signal` (§6.9) events +
  senders, `subsystem` (§6.5) event + sender with app-declinable reply
  (`replyChannelRequest`), `pty-req`/`env` senders, `exit-signal` sender;
  `pty-req` dims/modes now preserved in `cevPty` (cols/rows/widthPx/
  heightPx/data) instead of discarded.
- Asymmetric negotiation (RFC 4253 §7.1): C2S/S2C cipher and MAC selected
  independently per direction; `SshSession` carries `cipherC2s/cipherS2c` /
  `macC2s/macS2c` (+ pending) with `newSessionKeysAsym` key schedule
  (C2S letters A/C/E, S2C B/D/F). ETM-mixed directions decode per recv
  state. `cipherKind`/`macKind` remain as deprecated C2S readers.
- SFTP subsystem server v3 (`draft-ietf-secsh-filexfer-02`): new `sftp`
  module (packet codec, ATTRS, full OPEN/CLOSE/READ/WRITE/STAT/LSTAT/
  FSTAT/SETSTAT/FSETSTAT/OPENDIR/READDIR/REMOVE/MKDIR/RMDIR/REALPATH/
  RENAME/READLINK/SYMLINK dispatch, handle table, split-packet
  reassembly), pluggable `SftpBackend` (sandboxed `OsBackend` root,
  `ReadOnlyBackend`, `denyTypes` request filter), new `sftp_match`
  module (static + system passwd/group identity resolvers,
  first-match-wins Match User/Group rules with `%u`/`%h`/`%g` root
  expansion, umask, startDir). ATTRS permissions carry full `st_mode`
  type bits (OpenSSH `get` refused files without `S_IFREG`).
  `examples/sftp_loopback.nim`, `tests/test_sftp.nim` (12),
  `tests/test_sftp_match.nim` (9).
- Explicit subsystem authorization (russh-style): `channel` no longer
  auto-replies SUCCESS to `subsystem`; the app must answer every
  `cevSubsystem` with `replyChannelRequest(id, ok)` or the client
  hangs. SFTP pumps must answer `cevEof` with `sendEof` + `sendClose`
  (RFC 4254 §5.3 half-close; OpenSSH waits for our CLOSE). Covered by
  a new `test_interop` case C (system `sftp` batch: put/ls/rename/get/
  rm/mkdir/rmdir, clean exit 0) and a `test_channel_ext` half-close
  unit test.

- CTR+ETM framing follows OpenSSH: packet length travels in clear, only the
  rest is CTR-encrypted with the running counter (send and receive paths).
- GCM nonce is the full 12-byte KEX-derived IV, +1 per packet (was
  `IV[0..4] || u64be(0)`), fixing interop with OpenSSH for both GCM sizes.
- `test_interop`: helper returns bool (no vacuous `check` in helpers),
  unique tmpdirs per case, guaranteed server/loop cleanup, expanded matrix
  (group14 × GCM/ETM, hmac-sha2-512 family, non-ETM hmac-sha2-256), our
  client vs `sshd` with forced algorithms (`B2`), no hardcoded `sshd` path,
  no fixed home-dir workdir.
- `macOffer` plumbing on `dial` and `newSshServer`.
- `cipherOffer`/`macOffer` are typed `seq[CipherKind]`/`seq[MacKind]`
  (the enums already carry the wire strings as values).
- `newSshServer` and `newSshClient` own their event loop internally
  (`srv.poll`/`srv.run`, `cli.poll`/`cli.run`); `dial` is an alias of
  `newSshClient`.
- Send and receive sequence numbers raise instead of wrapping at 2^32
  (last-resort guard; automatic rekey triggers fire long before).
- Auth layers swallow `IGNORE`/`DEBUG` mid-handshake instead of failing.
- Unknown message types queue `UNIMPLEMENTED` with the packet sequence
  number (`evPacket.seqno`, threaded through `onPacket`/`feed`/`authFeed`).
- Loopback coverage: aes256-gcm, aes256-ctr+hmac-sha2-256,
  aes128-ctr+hmac-sha2-256-etm, asymmetric/disjoint negotiation rejection,
  rekey round trips (all ciphers, simultaneous, queueing, triggers),
  known-hosts, keepalive, seq rollover guard, UNIMPLEMENTED content.

## 0.1.0

- Initial pure-Nim SSH client and server: version exchange, KEXINIT
  negotiation, curve25519-sha256 + diffie-hellman-group14-sha256,
  ssh-ed25519 host keys, chacha20-poly1305 / AES-CTR / AES-GCM transport,
  password + publickey auth, session/exec/shell channels over powpow.
