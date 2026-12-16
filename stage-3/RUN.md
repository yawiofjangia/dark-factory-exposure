# Exposure Stage 3

Build and start the service from this directory.

```sh
docker build -t exposure-stage-3 . && docker run --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
```

Check readiness at `http://localhost:8080/health`. Initialize the fleet and its tokens with
`POST /_test/reset` before sending authenticated requests.

Open `http://localhost:8080/dashboard` and enter the operations token to view fleet metrics and
open exposures. All dashboard assets are served from the container.

Use `as_of` on deployment, exposure or summary reads to retrieve the fleet state at the end
of a day. For example, `GET /summary?as_of=12` includes every accepted change through day 12.

The container stores its journal in `/data/exposure.sqlite3` and generates an export signing
key at `/data/exposure.sqlite3.export-key` on first start. Both files survive a restart of the
same container. The signing key also survives `POST /_test/reset`.

Send the JSON body from `GET /_test/export` to `POST /_test/import` to restore a signed
snapshot. Import verifies provenance within a shared trust domain. For transfer to a fresh
container, provision the sender's key file separately from the export, mount it read-only,
and set `EXPOSURE_EXPORT_KEY_FILE` to its absolute path inside the receiver. The receiver
uses that file for both signing and verification. Use a private channel to transfer and
store the key.

To migrate a Stage 2 fleet, obtain its genuine signed export and separately provision its
`exposure.sqlite3.export-key` from the Stage 2 data directory. Run the following from the
directory containing `stage2.export-key` and `stage2-export.json`. The detached Stage 3
receiver listens on loopback port 8081, and the import starts after the health check succeeds.

```sh
docker run -d --name exposure-stage-3-migration -e PORT=8080 -p 127.0.0.1:8081:8080 \
  --mount type=bind,source="$(pwd)/stage2.export-key",target=/trust/stage2.export-key,readonly \
  -e EXPOSURE_EXPORT_KEY_FILE=/trust/stage2.export-key exposure-stage-3 && \
curl --fail --silent --show-error --retry 60 --retry-all-errors --retry-delay 1 \
  --retry-max-time 60 --max-time 2 http://127.0.0.1:8081/health && \
curl --fail --silent --show-error --max-time 15 \
  -H 'Content-Type: application/json' --data-binary @stage2-export.json \
  http://127.0.0.1:8081/_test/import
```

Migrated Stage 2 packages retain their ecosystems and their releases have empty requirements.
Historical reads can start at the highest accepted day in the Stage 2 export. Retries retain
the original response status and body. Exports from this receiver use the Stage 3 format and
preserve the migration's historical boundary. A signed Stage 1 export also works with its
own trust file and starts history on the day recorded by that export.

Run the standalone HTTP checks with Python 3.9 or later.

```sh
python3 -B -m unittest -v
```

The migration tests use the sibling `stage-1/` and `stage-2/` folders by default. Set
`EXPOSURE_STAGE1_DIR` and `EXPOSURE_STAGE2_DIR` to the frozen source folders if checking
Stage 3 elsewhere.
