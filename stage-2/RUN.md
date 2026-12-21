# Stage 2 - Run Instructions (Direct Run, No Docker)

## Run the service directly

```sh
cd /home/hatch/workspace/dark-factory/seats/builder/stage-2
export PORT=5412
python3 app.py
```

The service will be available at `http://localhost:5412`.

## Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Returns `200` when service is ready |
| `POST` | `/tokens` | Create a token for a team |
| `POST` | `/releases` | Publish a release |
| `POST` | `/advisories` | Publish an advisory |
| `POST` | `/advisories/{id}/exploited` | Mark advisory as exploited |
| `POST` | `/deployments/{id}/scans` | Report a deployment scan |
| `GET` | `/deployments/{id}` | Read deployment info |
| `POST` | `/deployments/{id}/changes` | Change deployment criticality/windows |
| `GET` | `/exposures` | List exposures (own deployments only) |
| `POST` | `/plans` | Create a plan for a day |
| `GET` | `/summary` | Read fleet summary |
| `POST` | `/_test/reset` | Reset all state |
| `GET` | `/_test/export` | Export current state |
| `POST` | `/_test/import` | Import state |

## Notes

- All endpoints except `/health` and `/_test/` require `Authorization: Bearer <token>`
- Token auth: `POST /tokens` creates tokens for teams
- Idempotency-Key header is required for state-changing operations
- No outbound network access at runtime
- State persists across restarts via `state.json` atomic file writes
- Service reads `PORT` from environment variable (`PORT=int(os.environ.get("PORT","5000"))`)
- Docker is not installed on this machine — verification is by direct run only
- Stage 2 adds PORT environment variable support and updated HEALTHCHECK using python3 urllib
