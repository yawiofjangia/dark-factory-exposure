# Exposure — Dark Factory Hackathon 2026

A backend that tracks which software an organization runs, which published
security advisories it is exposed to, and what to patch each day. The test
harness plays the world — releases, advisories, scans — and asks the service
for a daily patch plan.

Built by a four-seat agent factory (planner / builder / critic / integrator)
in a single BAND room from one human dispatch, with no steering. See
`FACTORY.md` for how the factory is organized, what it cost, and how it
recovered when it ran out of model quota mid-run. Seat mandates are in
`mandates/`; the full room session is in `room.json`; model usage is in
`usage.json`.

## Stages

Each stage folder is a complete, self-contained service (Dockerfile + RUN.md
+ source) that extends the previous one. Stage code was written by the seats
and is frozen as committed during the run.

- **Stage 1** (`stage-1/`, final `614ac3f9`) — deployments, releases,
  advisories, scans, exposures with fix-by days, and the daily patch plan.
  Isolated harness run: 8/8 checks, claimed.
- **Stage 2** (`stage-2/`, final `2fac314c`) — packages from four ecosystems,
  each with its own versioning rules; upgrades that share a slot; a browser
  dashboard served from the container. Isolated harness run: 8/8 + 12/12
  checks, claimed.
- **Stage 3** (`stage-3/`, final `ae74bcd9`) — releases that depend on other
  packages, the top-level packages behind an exposure, and reading exposures
  as of an earlier day (`as_of`). Isolated harness run: 26/26 checks
  (8/8 + 12/12 + 6/6), claimed Stage 3.
- **Stage 4** — not completed. The run exhausted its model quota minutes
  after Stage 4 was dispatched; see "Failure and recovery" in `FACTORY.md`.
  We do not claim Stage 4.

## Running a stage

From any stage folder, following its `RUN.md`:

```sh
docker build -t exposure-stage-3 . && docker run --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
```

Readiness: `GET http://localhost:8080/health`. Initialize with
`POST /_test/reset`, then use the issued tokens for authenticated requests.
The dashboard (stages 2–3) is at `http://localhost:8080/dashboard`.
State transfer uses signed snapshots: `GET /_test/export` →
`POST /_test/import`, with the export signing key provisioned separately as
documented in each stage's `RUN.md`.

## Verification

<!-- Fill in at submission precheck: date, harness check result, and the
     cold-clone isolated run result (claimed stage + check counts). -->

Known risk, stated plainly: during the run, cold exports occasionally took
1.25–2.25 s on first attempt in all three stages and passed on re-test. The
1 s answer limit in held-back quarters is the main residual risk to the
Exposure score.
