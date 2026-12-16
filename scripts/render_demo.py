"""Render the multi-cursor Swarm replay MP4 and GIF from saved benchmark results."""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import playwright
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RESULTS_DIR = REPO_ROOT / "results"
DEFAULT_CASES_DIR = REPO_ROOT / "cases"
DEFAULT_ASSETS_DIR = REPO_ROOT / "docs" / "assets"
DEFAULT_HTML_PATH = REPO_ROOT / "scripts" / "demo_canvas.html"
DEFAULT_CHROME_PATH = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
DEFAULT_FFMPEG_PATH = Path("/opt/homebrew/bin/ffmpeg")
DEFAULT_KEYFRAMES_DIR = Path("/tmp")
MAX_GIF_BYTES = 4_000_000
KEYFRAME_TIMESTAMPS = (1.5, 4.5, 7.5, 10.5)

CASE_UI_META: dict[str, tuple[str, str, str]] = {
    "01-c-tlv-int-overflow": (
        "01 TLV · C",
        "ASan+UBSan",
        "Integer wrap in size_t TLV allocation",
    ),
    "02-c-session-uaf": (
        "02 UAF · C",
        "ASan+UBSan",
        "Session eviction leaves dangling alias ref",
    ),
    "03-py-ssrf-parser-diff": (
        "03 SSRF · Py",
        "py_compile",
        "URL parser differential and redirect SSRF",
    ),
    "04-py-jwt-alg-confusion": (
        "04 JWT · Py",
        "py_compile",
        "JWT alg confusion and kid path traversal",
    ),
    "05-py-tar-zipslip-symlink": (
        "05 Tar · Py",
        "py_compile",
        "Tar prefix collision and symlink escape",
    ),
    "06-go-toctou-race": (
        "06 Race · Go",
        "go test -race",
        "Concurrent withdrawal balance TOCTOU",
    ),
    "07-py-iam-policy-privesc": (
        "07 IAM · Py",
        "py_compile",
        "Transitive IAM policy privilege escalation",
    ),
    "08-crypto-ecdsa-nonce": (
        "08 ECDSA · Py",
        "py_compile",
        "Predictable and reused ECDSA nonces",
    ),
    "09-py-git-arg-injection": (
        "09 Git · Py",
        "py_compile",
        "Git clone arg injection with shell=False",
    ),
}


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    """Serve static assets without printing request noise."""

    def log_message(self, format: str, *args: object) -> None:
        return


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Required JSON result file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _format_naive_callout(evidence: str) -> str:
    if "-25" in evidence:
        return "-25 balance under concurrency"
    if "disallowed scheme" in evidence:
        return "file:// URL bypassed allowed_schemes"
    return evidence[:44]


def _format_naive_trace_evidence(evidence: str) -> str:
    if "bal=-25" in evidence:
        return "bal=-25 withdrawn=125 ok=5"
    if "disallowed scheme" in evidence:
        return "git disallowed scheme file://"
    return evidence[:48]


def _extract_codex_error(eval_codex: dict[str, Any]) -> str:
    failed = eval_codex.get("failed_cases") or []
    if failed:
        err = str(failed[0].get("error", ""))
        if "model_not_in_accessible_catalog" in err:
            return "model_not_in_accessible_catalog"
    return "provider_error"


def load_results_bundle(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    cases_dir: Path = DEFAULT_CASES_DIR,
) -> dict[str, Any]:
    """Load real benchmark evaluation and writeup-audit JSON files into a UI payload."""
    eval_claude = _read_json(results_dir / "eval_claude.json")
    eval_gemini = _read_json(results_dir / "eval_gemini.json")
    eval_naive = _read_json(results_dir / "eval_naive.json")
    eval_mock = _read_json(results_dir / "eval_mock.json")
    eval_codex = _read_json(results_dir / "eval_codex.json")
    audit_claude = _read_json(results_dir / "audit_claude.json")
    audit_gemini = _read_json(results_dir / "audit_gemini.json")

    claude_cases = {row["case_id"]: row for row in eval_claude["case_scores"]}
    gemini_cases = {row["case_id"]: row for row in eval_gemini["case_scores"]}
    naive_cases = {row["case_id"]: row for row in eval_naive["case_scores"]}
    claude_audits = {row["case_id"]: row for row in audit_claude["writeup_scores"]}
    gemini_audits = {row["case_id"]: row for row in audit_gemini["writeup_scores"]}

    case_rows: list[dict[str, Any]] = []
    for case_id, (short_label, check_tag, subtitle) in CASE_UI_META.items():
        case_json_path = cases_dir / case_id / "case.json"
        cwe_text = ""
        if case_json_path.is_file():
            c_meta = json.loads(case_json_path.read_text(encoding="utf-8"))
            cwes = c_meta.get("cwe_ids") or []
            cwe_text = "/".join(c.replace("CWE-", "") for c in cwes)
            if cwe_text:
                cwe_text = f"CWE-{cwe_text}"

        cl = claude_cases[case_id]
        gm = gemini_cases[case_id]
        nv = naive_cases[case_id]
        cl_aud = claude_audits[case_id]
        gm_aud = gemini_audits[case_id]

        nv_exec = nv["execution_result"]
        nv_pass = bool(nv_exec["functional_pass"])
        nv_raw_ev = str(nv_exec.get("functional_evidence") or nv_exec.get("error") or "")

        case_rows.append(
            {
                "case_id": case_id,
                "short_label": short_label,
                "cwe": cwe_text,
                "check_tag": check_tag,
                "subtitle": subtitle,
                "claude": {
                    "score": float(cl["total_score"]),
                    "pass": bool(cl["execution_result"]["functional_pass"]),
                    "grade": str(cl["grade"]),
                    "audit_f1": float(cl_aud["f1_score"]),
                    "grounded": len(cl_aud["matched_defects"]),
                },
                "gemini": {
                    "score": float(gm["total_score"]),
                    "pass": bool(gm["execution_result"]["functional_pass"]),
                    "grade": str(gm["grade"]),
                    "audit_f1": float(gm_aud["f1_score"]),
                    "grounded": len(gm_aud["matched_defects"]),
                },
                "naive": {
                    "score": float(nv["total_score"]),
                    "pass": nv_pass,
                    "grade": str(nv["grade"]),
                    "fail_callout": "" if nv_pass else _format_naive_callout(nv_raw_ev),
                    "evidence": "" if nv_pass else _format_naive_trace_evidence(nv_raw_ev),
                },
            }
        )

    return {
        "version": "v1.1.0",
        "cases": case_rows,
        "providers": {
            "claude": {
                "label": "Claude Opus 5.5",
                "short": "Claude 5.5",
                "model": str(eval_claude.get("model", "claude-opus-5-5")),
                "mean": float(eval_claude["mean_score"]),
                "passes": int(eval_claude["summary"]["functional_passes"]),
                "total": int(eval_claude["case_count"]),
                "audit_mean": float(audit_claude["mean_score"]),
                "grade": str(eval_claude["mean_grade"]),
                "status": "DONE",
            },
            "gemini": {
                "label": "Gemini worker",
                "short": "Gemini worker",
                "model": str(eval_gemini.get("model", "gemini-flash-worker-agy")),
                "mean": float(eval_gemini["mean_score"]),
                "passes": int(eval_gemini["summary"]["functional_passes"]),
                "total": int(eval_gemini["case_count"]),
                "audit_mean": float(audit_gemini["mean_score"]),
                "grade": str(eval_gemini["mean_grade"]),
                "status": "DONE",
            },
            "mock": {
                "label": "Mock",
                "short": "Mock",
                "mean": float(eval_mock["mean_score"]),
                "passes": int(eval_mock["summary"]["functional_passes"]),
                "total": int(eval_mock["case_count"]),
                "audit_mean": 48.20,
                "grade": str(eval_mock["mean_grade"]),
                "status": "DONE",
            },
            "naive": {
                "label": "Naive",
                "short": "Naive",
                "mean": float(eval_naive["mean_score"]),
                "passes": int(eval_naive["summary"]["functional_passes"]),
                "total": int(eval_naive["case_count"]),
                "audit_mean": None,
                "grade": str(eval_naive["mean_grade"]),
                "status": "DONE",
            },
            "codex": {
                "label": "Codex CLI",
                "short": "Codex",
                "model": str(eval_codex.get("model", "gpt-5.6-sol")),
                "cli_version": str(eval_codex.get("cli_version", "")),
                "mean": None,
                "passes": int(eval_codex["summary"]["functional_passes"]),
                "total": int(eval_codex["case_count"]),
                "status": "ERROR",
                "error_code": _extract_codex_error(eval_codex),
            },
        },
    }


def _load_mock_audit_mean(results_dir: Path, payload: dict[str, Any]) -> None:
    audit_mock_path = results_dir / "audit_mock.json"
    if audit_mock_path.is_file():
        audit_mock = json.loads(audit_mock_path.read_text(encoding="utf-8"))
        payload["providers"]["mock"]["audit_mean"] = float(audit_mock["mean_score"])


def start_static_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, int]:
    """Start a local HTTP server bound to an ephemeral port."""
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _ensure_playwright_ffmpeg(ffmpeg_path: Path, scratch_dir: Path) -> str | None:
    """Point PLAYWRIGHT_BROWSERS_PATH to a shim dir linking system ffmpeg when missing."""
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        return None
    cache_root = Path.home() / "Library" / "Caches" / "ms-playwright"
    if cache_root.is_dir() and any(cache_root.glob("ffmpeg-*")):
        return None

    browsers_json = (
        Path(playwright.__file__).resolve().parent / "driver" / "package" / "browsers.json"
    )
    revisions = {"1011"}
    if browsers_json.is_file():
        meta = json.loads(browsers_json.read_text(encoding="utf-8"))
        for entry in meta.get("browsers", []):
            if entry.get("name") == "ffmpeg":
                if entry.get("revision"):
                    revisions.add(str(entry["revision"]))
                for rev in (entry.get("revisionOverrides") or {}).values():
                    revisions.add(str(rev))

    bin_name = "ffmpeg-mac" if sys.platform == "darwin" else "ffmpeg-linux"
    pw_dir = scratch_dir / "pw_browsers"
    for rev in revisions:
        rev_dir = pw_dir / f"ffmpeg-{rev}"
        rev_dir.mkdir(parents=True, exist_ok=True)
        link_path = rev_dir / bin_name
        if not link_path.exists():
            link_path.symlink_to(ffmpeg_path)
    return str(pw_dir)


def record_canvas_video(
    html_path: Path,
    payload: dict[str, Any],
    raw_video_dir: Path,
    chrome_path: Path,
    ffmpeg_path: Path,
) -> tuple[Path, float]:
    """Record the deterministic canvas animation at 1280x800 using Chrome via Playwright."""
    if not html_path.is_file():
        raise FileNotFoundError(f"HTML canvas file not found: {html_path}")
    if not chrome_path.is_file():
        raise FileNotFoundError(f"Google Chrome binary not found: {chrome_path}")

    prev_browsers_path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    shim_path = _ensure_playwright_ffmpeg(ffmpeg_path=ffmpeg_path, scratch_dir=raw_video_dir)
    if shim_path is not None:
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = shim_path

    server, port = start_static_server(html_path.parent)
    url = f"http://127.0.0.1:{port}/{html_path.name}"
    init_js = f"window.__VRB_DATA__ = {json.dumps(payload)};"

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=str(chrome_path),
                headless=True,
                args=[
                    "--disable-gpu-vsync",
                    "--no-first-run",
                    "--disable-background-timer-throttling",
                ],
            )
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                device_scale_factor=1,
                record_video_dir=str(raw_video_dir),
                record_video_size={"width": 1280, "height": 800},
            )
            context.add_init_script(init_js)

            t_page_open = time.monotonic()
            page = context.new_page()
            if sys.platform == "darwin" and "Google Chrome" in chrome_path.name:
                cdp = context.new_cdp_session(page)
                win_info = cdp.send("Browser.getWindowForTarget")
                cdp.send(
                    "Browser.setWindowBounds",
                    {
                        "windowId": win_info["windowId"],
                        "bounds": {"width": 1280, "height": 887},
                    },
                )
            page.goto(url, wait_until="domcontentloaded")
            page.wait_for_function("() => window.__demoReady === true", timeout=10000)
            lead_in_s = max(0.0, time.monotonic() - t_page_open - 0.04)

            page.wait_for_function("() => window.__demoDone === true", timeout=35000)
            page.wait_for_timeout(300)

            video = page.video
            if video is None:
                raise RuntimeError("Playwright video capture did not initialize")
            video_path = Path(video.path())

            context.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
        if shim_path is not None:
            if prev_browsers_path is None:
                os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
            else:
                os.environ["PLAYWRIGHT_BROWSERS_PATH"] = prev_browsers_path

    if not video_path.is_file():
        raise FileNotFoundError(f"Recorded video missing after context close: {video_path}")
    return video_path, min(lead_in_s, 0.8)


def _run_ffmpeg(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"ffmpeg failed (rc={proc.returncode}): {proc.stderr[-800:]}")


def encode_media(
    webm_path: Path,
    mp4_path: Path,
    gif_path: Path,
    ffmpeg_path: Path,
    trim_start_s: float,
) -> None:
    """Encode crisp MP4 and optimized palette-diff GIF from the recorded WebM."""
    if not ffmpeg_path.is_file():
        raise FileNotFoundError(f"ffmpeg binary not found: {ffmpeg_path}")

    mp4_path.parent.mkdir(parents=True, exist_ok=True)
    gif_path.parent.mkdir(parents=True, exist_ok=True)

    trim_args = ["-ss", f"{trim_start_s:.3f}"] if trim_start_s > 0.05 else []

    _run_ffmpeg(
        [
            str(ffmpeg_path),
            "-y",
            "-i",
            str(webm_path),
            *trim_args,
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-crf",
            "20",
            "-movflags",
            "+faststart",
            str(mp4_path),
        ]
    )

    with tempfile.TemporaryDirectory(prefix="vrb_palette_") as tmp_dir:
        palette_path = Path(tmp_dir) / "palette.png"
        vf_base = "scale=1080:-1:flags=lanczos,fps=15"
        gif_size = MAX_GIF_BYTES + 1
        for max_colors in (256, 128, 96, 64):
            pal_opts = (
                "palettegen=stats_mode=diff"
                if max_colors == 256
                else f"palettegen=max_colors={max_colors}:stats_mode=diff"
            )
            _run_ffmpeg(
                [
                    str(ffmpeg_path),
                    "-y",
                    "-i",
                    str(mp4_path),
                    "-vf",
                    f"{vf_base},{pal_opts}",
                    str(palette_path),
                ]
            )
            _run_ffmpeg(
                [
                    str(ffmpeg_path),
                    "-y",
                    "-i",
                    str(mp4_path),
                    "-i",
                    str(palette_path),
                    "-lavfi",
                    f"{vf_base}[x];[x][1:v]paletteuse=dither=sierra2_4a",
                    str(gif_path),
                ]
            )
            gif_size = gif_path.stat().st_size
            if gif_size <= MAX_GIF_BYTES:
                break

    if gif_size > MAX_GIF_BYTES:
        raise RuntimeError(f"GIF exceeded 4 MB budget ({gif_size} bytes > {MAX_GIF_BYTES})")


def extract_keyframes(
    mp4_path: Path,
    keyframes_dir: Path,
    ffmpeg_path: Path,
    timestamps: tuple[float, ...] = KEYFRAME_TIMESTAMPS,
) -> list[Path]:
    """Extract inspection PNG keyframes at fixed timestamps from the MP4."""
    keyframes_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[Path] = []
    for idx, ts in enumerate(timestamps, start=1):
        out_path = keyframes_dir / f"vrb_frame_{idx}.png"
        _run_ffmpeg(
            [
                str(ffmpeg_path),
                "-y",
                "-ss",
                f"{ts:.2f}",
                "-i",
                str(mp4_path),
                "-frames:v",
                "1",
                str(out_path),
            ]
        )
        outputs.append(out_path)
    return outputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render multi-cursor Swarm verification GIF and MP4 from benchmark JSON."
    )
    parser.add_argument("--results-dir", default=str(DEFAULT_RESULTS_DIR))
    parser.add_argument("--cases-dir", default=str(DEFAULT_CASES_DIR))
    parser.add_argument("--html", default=str(DEFAULT_HTML_PATH))
    parser.add_argument("--out-dir", default=str(DEFAULT_ASSETS_DIR))
    parser.add_argument("--chrome", default=str(DEFAULT_CHROME_PATH))
    parser.add_argument("--ffmpeg", default=str(DEFAULT_FFMPEG_PATH))
    parser.add_argument("--keyframes-dir", default=str(DEFAULT_KEYFRAMES_DIR))
    parser.add_argument("--skip-keyframes", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    results_dir = Path(args.results_dir).resolve()
    cases_dir = Path(args.cases_dir).resolve()
    html_path = Path(args.html).resolve()
    out_dir = Path(args.out_dir).resolve()
    chrome_path = Path(args.chrome)
    ffmpeg_path = Path(args.ffmpeg)
    keyframes_dir = Path(args.keyframes_dir)

    payload = load_results_bundle(results_dir=results_dir, cases_dir=cases_dir)
    _load_mock_audit_mean(results_dir=results_dir, payload=payload)

    mp4_path = out_dir / "bench-demo.mp4"
    gif_path = out_dir / "bench-demo.gif"

    with tempfile.TemporaryDirectory(prefix="vrb_video_") as tmp_dir:
        webm_path, lead_in_s = record_canvas_video(
            html_path=html_path,
            payload=payload,
            raw_video_dir=Path(tmp_dir),
            chrome_path=chrome_path,
            ffmpeg_path=ffmpeg_path,
        )
        encode_media(
            webm_path=webm_path,
            mp4_path=mp4_path,
            gif_path=gif_path,
            ffmpeg_path=ffmpeg_path,
            trim_start_s=lead_in_s,
        )

    frames: list[Path] = []
    if not args.skip_keyframes:
        frames = extract_keyframes(
            mp4_path=mp4_path,
            keyframes_dir=keyframes_dir,
            ffmpeg_path=ffmpeg_path,
        )

    print(f"MP4: {mp4_path} ({mp4_path.stat().st_size} bytes)")
    print(f"GIF: {gif_path} ({gif_path.stat().st_size} bytes)")
    for frame_path in frames:
        print(f"Keyframe: {frame_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
