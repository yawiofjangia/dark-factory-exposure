# Exposure Stage 1

Build and start the service from this directory.

```sh
docker build -t exposure-stage-1 . && docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check readiness at `http://localhost:8080/health`. Initialize the fleet and its tokens with
`POST /_test/reset` before sending authenticated requests.

The container stores its journal in `/data/exposure.sqlite3` and generates an export signing
key at `/data/exposure.sqlite3.export-key` on first start. Both files survive a restart of the
same container. The signing key also survives `POST /_test/reset`.

Send the JSON body from `GET /_test/export` to `POST /_test/import` to restore a signed
snapshot. Import verifies provenance within a shared trust domain. For transfer to a fresh
container, provision the sender's key file separately from the export, mount it read-only,
and set `EXPOSURE_EXPORT_KEY_FILE` to its absolute path inside the receiver. The receiver
uses that file for both signing and verification. Use a private channel to transfer and
store the key. Existing Stage 1 journals still load, and they can be exported again in the
signed format.

Run the standalone HTTP checks with Python 3.9 or later.

```sh
python3 -B -m unittest -v
```
