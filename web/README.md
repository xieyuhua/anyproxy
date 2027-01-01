# anyproxy admin UI

Vue 3 + Vite single-page admin panel.

```bash
cd web
npm install
npm run dev      # dev server on :5173, proxies /api to http://127.0.0.1:2323
npm run build    # builds into ../internal/admin/static (embedded into the Go binary)
```

The build output is committed to `internal/admin/static/` so `go build` alone
ships the latest UI.
