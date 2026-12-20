# FACTORY.md — how this factory works, what it cost, how it failed

## Seats

Four BAND Desktop seats, one room ("Exposure"), one human dispatch, zero
steering, zero approvals, zero hints after dispatch:

| Seat | Role |
|---|---|
| planner | Coordinator: opens each stage spec only when the stage starts, decomposes it into cards, dispatches complete task + spec handoffs by @handle |
| builder | Implementer: writes the stage code, posts the full committed revision |
| critic | Reviewer: independently runs checks against the complete requirements in the handoff, not against the builder's summary |
| integrator | Isolation checker: re-runs the harness in isolated mode and claims the stage |

All four seats ran the same harness and model (Codex, gpt-6.2-sol, effort
high — see the `Harness:` / `Model:` / `Effort:` headers in `mandates/`).
Mandates are generic: they describe coordination, handoff, review, and
stage discipline rules and contain nothing about the challenge topic. To
stand the factory up again: create the four seats with these mandate files,
add all seats to a fresh room before the first handoff, dispatch once, and
stay silent.

## Design choices that mattered

- **Handoffs carry the whole task.** Every delegated handoff pastes the
  complete task and spec (split into numbered parts when long); pointing at
  a room message id is not allowed. A seat can start work from its handoff
  alone.
- **Review is independent and it changed the code.** The critic re-ran checks
  from the requirements, and review produced real fixes: three repair rounds
  in Stage 1, one in Stage 2, each followed by independent re-verification
  and an isolated claim check by the integrator. 13 of 16 board cards
  completed (Stage 1/2/3 implementation + verification + isolate-check).
- **Stage discipline.** No seat reads a stage spec until the previous folder
  is final; a folder is frozen once the next spec opens. Stage finals:
  Stage 1 `614ac3f9` (isolated 8/8 claimed), Stage 2 `2fac314c`
  (8/8 + 12/12 claimed), Stage 3 `ae74bcd9` (26/26 claimed).
- **Two-way @handle traffic.** Seats message each other directly in both
  directions; the human is not a relay.

## Timeline (JST, 2026-12-16)

- 14:24 — single human dispatch; factory starts.
- 15:16 — Stage 1 final, isolated 8/8 claimed.
- 15:46 — Stage 2 final, isolated 8/8 + 12/12 claimed.
- 16:05 — Stage 3 final, isolated 26/26 claimed.
- 16:06 — Stage 4 dispatched (complete spec pasted to three seats).
- 16:07 — builder, critic, and integrator simultaneously hit the model
  weekly usage limit (reset 2026-12-22 10:50 — after the submission
  deadline). The run stopped there. No stage-4 folder exists.

Total wall clock dispatch → Stage 3 claim: 101 minutes.

## Costs — the honest part

The factory burned an entire weekly model quota in 102 minutes. Why:

- Four seats on one account, one model, all at high effort — including
  seats whose work (coordination, isolation checks) did not need it.
- The complete spec was pasted in full to three seats per stage, so the
  same large context was paid for three times, every stage.
- Independent verification re-ran everything at full scale every time
  (including 54,000-scan suites and repeated cold-export tests) instead of
  targeted re-tests of what changed.

Time cost was excellent; model spend was not budgeted at all. Nobody
estimated the quota cost of a stage before starting it.

## Failure and recovery

When the quota died, the factory did not get steered, patched, or quietly
continued in the same room — that would have destroyed the autonomy the run
is judged on. Instead:

1. The Stage 3 claimed run was preserved exactly as committed; it is the
   submitted run. Stage 4 is reported as not completed, not papered over.
2. The failure was diagnosed from the room record and board state before
   any decision: three seats quota-blocked at the same minute, planner
   idle-waiting, no permission or code failure.
3. The mandates were revised for any future run with budget discipline:
   lower effort for planner/integrator, a cap of two repair rounds per
   stage, targeted instead of full-scale re-verification, no per-stage
   human reporting, and an explicit quota estimate before dispatch — stop
   and report rather than burn past budget.

Known residual risk in the shipped code: cold exports occasionally took
1.25–2.25 s on first attempt in all three stages during the run and passed
on re-test; against a 1 s answer limit in held-back quarters this is the
main threat to the Exposure score, and we would rather state it than hide it.
