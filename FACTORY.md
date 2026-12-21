# Dark Factory — how this factory works

Three coding agents work in one BAND Desktop room with generic mandates.
No human steers the run once it starts.

## Seats

| Seat | Role | Mandate |
| --- | --- | --- |
| Planner | Turns the task into ordered, verifiable stages and keeps the plan honest | `mandates/planner.md` |
| Builder | Implements one stage at a time and reports evidence | `mandates/builder.md` |
| Checker | Re-runs every acceptance check independently, tests edges, guards done | `mandates/checker.md` |

## Loop

1. Planner reads the task, restates goal/inputs/outputs/success measure,
   breaks it into stages, and briefs the builder.
2. Builder implements the stage, runs its check, posts command + result.
3. Checker re-runs the check from a clean state and posts pass/fail with
   evidence. Failures go back to the builder with a reproduction; plan
   problems go back to the planner.
4. Repeat until every stage passes, then the checker verifies the service
   starts from a clean container with no outbound network.

## Rules the factory holds itself to

- Generic mandates only; nothing task-specific is baked into a seat.
- Evidence over claims: every "done" carries a command and its output.
- The service runs offline from a clean container; dependencies are pinned
  and vendored at build time, nothing is fetched at runtime.
- Small commits, plain messages, one stage per commit where practical.

## Submission contents (checklist)

- [x] Three agent seats in BAND Desktop with the mandates above
- [ ] This repo, public, with mandates + FACTORY.md + BAND room export
- [ ] Video ≤ 5 minutes including the room recording
- [ ] Service that runs from a clean container with no outbound network

## Runtime (as prepared 14 Dec 2026)

- Seats run on the goose ACP agent through a local OpenAI-compatible
  proxy, each seat on a different NVIDIA-hosted model with an automatic
  fallback chain (planner Mistral Large 4, builder Nemotron 3.5
  Lightning, checker Inkling 2 Small, all falling back to an OpenRouter
  free route on rate limits). Goose context was slimmed from 17 tools / ~20 KB requests
  to 4 tools / ~8 KB with per-seat config; mandates live in each seat
  workspace as .goosehints because the ACP transport does not inject
  owner instructions.
- The BAND account is connected on the host and all three seats are
  created and connected (sebastianbejok/planner, /builder, /checker).
  The full planner → builder → checker room chain was proven on a toy
  task on 14 Dec 2026: the builder created index.html + test.sh while
  rate limits were absorbed by the fallback chain, and the test passed.
  The chain was re-proven on the NVIDIA models the same morning with no
  rate limits hit. The secret task had not arrived at preparation time.

## Run report (final, locked 20 Dec 2026)

- Official Exposure run dispatched 15 Dec 2026 ~08:26 WIB, one room
  (`f147e44c-9967-4c40-b80c-512f370412b9`), generic mandates, no human
  steering after dispatch; only technical recovery notices when the
  host restarted. Room export in this repo: full session downloaded
  20 Dec 2026 23:44 WIB, 46,814 messages, 15 Dec 08:28 WIB to
  20 Dec 22:37 WIB. Credential values that seats printed into the room
  are replaced with `[REDACTED]` (480 replacements); nothing else was
  edited.
- Time and cost, locked: run window 15–20 Dec 2026 with repeated
  host-restart pauses. Model spend $0 — all seats on NVIDIA-hosted
  free models via goose (planner Mistral Large 4, builder Nemotron 3.5
  Lightning, checker Inkling 2 Small) with an automatic fallback chain
  on 401/403/410/429. Token counts are not measured (goose is not read
  by harness usage) and are not invented here; see `usage.json`.
- Failure handling, measured: the host restarted repeatedly (roughly
  every few hours), killing keeper/forwarder/proxies/daemon each time.
  A 3-hour monitor restored the factory with start-factory.sh; a keeper
  checks ports every 30 s. Earlier, the builder killed its own
  connection forwarder with a broad process-kill; forwarders were
  renamed and the keeper added.
- Bad work caught: on 16 Dec the checker re-verified from a fresh clone
  and failed all four stages (reset/auth/persistence); fixes came back
  through the room. No stage ever had a recorded checker PASS.
- Clean-container verification, done 20 Dec 2026 in an isolated
  Daytona sandbox with the official harness
  (`harness run --track exposure --repo <snapshot> --all --mode isolated`):
  the band code as-is scored stage 0 on all four stages (health
  response and reset-token handling did not match the spec). Three
  repair dispatches in the room plus one fresh run on 20 Dec produced
  one partial band commit (`85d597c`, health + reset keys); the
  checker never posted a PASS/FAIL verification, and the isolated
  re-test of `85d597c` still scored stage 0 on all four stages,
  suites under 50%. That band code, unchanged by any human, is what
  this repo contains. The failure is reported as-is.
- Known weaknesses: builder carried most of the work (teamwork risk);
  seats repeatedly claimed done without checker verification;
  clean-container verification ran on the last day instead of day one.
