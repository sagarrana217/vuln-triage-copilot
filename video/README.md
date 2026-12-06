# Demo video tooling

The demo video uses real screenshots taken from a live Jira Cloud site running the app (`frames/`).

1. `tts.ps1` makes one narration clip per scene from `scenes.json` using Windows text-to-speech, and writes `build/durations.json`.
2. `render.py` draws each scene at 1920x1080: title, architecture and end cards, plus each screenshot with a zoom, highlight boxes and captions. It pipes the frames to ffmpeg together with the narration track.

```powershell
powershell -ExecutionPolicy Bypass -File video\tts.ps1
python video\render.py
```

The output is `build/vuln_triage_copilot_demo.mp4`. `youtube.md` has the upload title and description.
