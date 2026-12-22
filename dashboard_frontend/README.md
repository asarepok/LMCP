# LMCP Ground Station Dashboard

Flutter Web frontend for the local LMCP ground-station API. It runs in a browser on the computer connected to the LMCP node.

## Current features

- Find available USB serial ports and connect or disconnect from an LMCP node.
- Show USB connection and LMCP attachment status.
- Receive live mesh-health updates from the local node and its peers.
- Display node uptime, packet counters, routes, neighbours, RSSI/SNR summaries, and report freshness.

The current backend API does not provide GPS, battery, or altitude readings, or session saving and export. Those values and actions are not simulated in the dashboard. The map is planned for a later version.

## Run locally

Start the backend in one terminal:

```bash
cd /Users/azure/drone_tech/dashboard_backend
source .venv/bin/activate
uvicorn dashboard_backend.main:app --app-dir .. --reload --host 127.0.0.1 --port 8000
```

Check that the API is running at <http://127.0.0.1:8000/api/health>. It should return `{"status":"ok"}`.

Start the frontend in a second terminal:

```bash
cd /Users/azure/drone_tech/dashboard_frontend
flutter pub get
flutter run -d chrome --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

`API_BASE_URL` defaults to `http://127.0.0.1:8000`. Override it with `--dart-define` if the API is hosted elsewhere. The backend allows browser requests from local `localhost` and `127.0.0.1` HTTP origins.

To create a deployable web build:

```bash
flutter build web --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

The output is written to `build/web`.

## Project layout

```text
lib/
  app.dart                 Material app setup
  app_theme.dart           Shared colors and theme
  main.dart                Application entry point
  models/                  Typed representations of API responses
  screens/                 Page-level state and layout
  services/                HTTP and WebSocket API client
  widgets/                 Reusable dashboard sections and controls
```

`DashboardScreen` owns API state and connection actions. Widgets receive that state and callbacks so layout issues can be inspected in their own files.

## Backend endpoints used

- `GET /api/serial/ports`
- `GET /api/serial/status`
- `POST /api/serial/connect`
- `DELETE /api/serial/connect`
- `GET /api/network/state`
- WebSocket `/api/serial/events`

## Troubleshooting

- If the dashboard says it failed to fetch, first confirm the backend is running and `http://127.0.0.1:8000/api/health` responds.
- If the API works in its own docs page but the dashboard still fails, check the browser console for a CORS error and confirm the page is served from `localhost` or `127.0.0.1` over HTTP.
- If no serial port appears, connect the LMCP board and use **Scan ports** in the dashboard.
