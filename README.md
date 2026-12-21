# Dark Factory — Bejoke

Team: Bejoke. Track: Exposure.

A three-seat software factory (planner, builder, checker) built in Band Desktop
with generic mandates, and the service it produced, one folder per stage.

How to read this repository:

- `FACTORY.md` — the factory: seats, design choices, costs, failure handling.
- `mandates/` — one generic mandate per seat, named after the seat, each naming
  its harness and model.
- `room.json` — the full Band room download for the submitted run.
- `usage.json` — model usage for the run (goose seats are reported in FACTORY.md).
- `stage-1/` … `stage-4/` — each stage's complete service: Dockerfile, RUN.md
  and source. Each folder is the previous stage carried forward and extended.
