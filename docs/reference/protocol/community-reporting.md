# Private community reporting

On Linux, [community_reporting] enables a private, node-local queue for
Onyx members over a TLS connection. The default configuration disables the
capability. A report stays on the node that issued its receipt. It does not
enter a room, direct-message history, the mesh, or a push payload.

## Configure the queue

Create a dedicated directory outside the website tree. It must already exist
with mode `0700` and must be owned by the daemon user. All ancestors must be
controlled by the operator. Use a local filesystem and a separate directory
for each daemon. Never publish this directory or include it in a public
backup export.

```toml
[community_reporting]
directory = "/var/lib/onyx/community-reports"
recipient = "Community care team"
reviewer_account = "care-team"
```

All three values are required to enable the capability. Use a real staffed
role for the recipient and an existing signed-in account for the reviewer.
The reviewer receives no general operator privileges and general operators
receive no report access through this configuration. Account authentication
and a daemon TLS listener must be available. Configure this at process start.

## Member flow

1. Request `onyx/report` on the TLS connection.
2. Send `REPORT INFO` after IRC registration. The server sends
   `NOTICE <nick> :REPORT INFO <recipient>` from its server prefix, including
   for a registered guest.
3. After showing the recipient and exact text to the member, submit
   `REPORT SUBMIT <request-id> <target-nick> <reason> :<note>` from a signed-in
   account. The request ID must be 32 lowercase hexadecimal characters.
   Generate it randomly and retain it for the same retry. See the protocol
   limits below. Obtain fresh INFO after reconnecting or a server handoff.
   The server refuses submission if the current recipient has not been
   disclosed on that connection and process.
4. Only `NOTICE <nick> :REPORT STORED <request-id> <receipt>` from the server
   confirms acceptance. The server sends this after syncing both the record
   and the current queue directory. Repeating the same ID with the same
   content returns the same receipt while a different payload returns
   `REQUEST_CONFLICT`.

Reports include the reporter's account, the target nickname, the chosen
reason and the submitted note. No private transcript or attachment is
automatically collected. The note may be empty and is limited to 240 UTF-8
bytes without control or line-separator characters. The allowed reasons are
`harassment`, `spam`, `impersonation`, and `other`.

Negotiating `standard-replies` enables a prefixless `FAIL REPORT <code>` on
the same socket. Otherwise the server sends `NOTICE <nick> :FAIL REPORT
<code>: <message>`. A request may also include a label if
`labeled-response` was negotiated. Correlate any failure to the active
request.

## Reviewer workflow

Use the configured reviewer account, TLS, and `onyx/report`:

- `REPORT LIST [after-receipt]` lists open receipt IDs in order with
  `REPORT CASE <receipt>` lines. An incomplete page ends in
  `REPORT MORE <after-receipt>`, otherwise it ends in `REPORT END`.
- `REPORT READ <receipt>` returns
  `REPORT DETAIL <receipt> <open|resolved> <reporter> <target> <reason> :<note>`
  as a server notice to the reviewer's socket. Use a client that keeps these
  notices private and excludes them from transcripts, telemetry, and previews.
- `REPORT RESOLVE <receipt>` removes the case from the open list and returns
  `REPORT RESOLVED <receipt>`. A resolved case still retains its receipt and
  payload for review and duplicate suppression.

The queue is bounded to 2,048 records and fails closed when full or
inaccessible. Bounded write admission permits up to three attempts per
account and twelve per node in a rolling minute. Storage operations run
synchronously and require a healthy low-latency local filesystem. Set a retention policy and archive or prune resolved files
during a stopped-node maintenance window. Retaining a record retains its
receipt replay protection. Separate nodes require separate queue review.
