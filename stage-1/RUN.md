# Exposure Stage 1

Build and start the service from this directory.

```sh
docker build -t exposure-stage-1 . && docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check readiness at `http://localhost:8080/health`. Initialize the fleet and its tokens with
`POST /_test/reset` before sending authenticated requests.

The container stores its journal in `/data/exposure.sqlite3`. Restart the same container to
retain its data. To move the state to a different container, export it with `GET /_test/export`
and send the returned JSON as the body of `POST /_test/import`.

Run the standalone HTTP checks with Python 3.9 or later.

```sh
python3 -B -m unittest -v
```
