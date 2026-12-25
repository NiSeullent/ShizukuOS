# Public root certificates

`cacert.pem` is the unmodified curl project conversion of Mozilla's root store
(NSS `certdata.txt`), dated 2026-12-03, 113 certificates.

- Source: https://curl.se/ca/cacert-2026-12-03.pem (https://curl.se/docs/caextract.html)
- SHA-256: `e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12`
- License: Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/ (the notice is in the file header).

`tools/mbedtls.py` refuses to build with a file that does not match this hash. It compiles the
certificates into `secur32.dll` (Schannel's trust anchors) and also ships the file unchanged as
`C:\SHZ\CERTS\CACERT.PEM`.

The roots are a snapshot: a root Mozilla removes stays trusted until this file is replaced. To
update, download a newer dated bundle, check it against the `.sha256` file curl.se publishes next
to it, and change the file, the hash in `tools/mbedtls.py` and this README together.
Mozilla's per-root restrictions (for instance "distrust after" dates) are not expressed in PEM and
are therefore not applied.
