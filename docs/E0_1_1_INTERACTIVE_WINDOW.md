# E0.1.1 — Interactive native Engine window correction

## Purpose

The original E0.1 executable was a bounded three-frame verification program. It was intentionally designed to create a D3D11 window, clear/present three frames, release its resources, and exit. Double-clicking it therefore displayed a short-lived window. That was not an interactive Engine application.

E0.1.1 separates those two runtime purposes:

- `Build/Runtime/SharnouEngine.Verify.exe` is the bounded CI probe. It renders three clear/present frames, emits the existing runtime markers, and exits.
- `Build/Runtime/SharnouEngine.exe` is the interactive application. It uses a zero frame limit, continues presenting frames, and exits after the window is closed.

## Compiler behavior change

The `sh_d3d11_render_demo(title, frames)` intrinsic now accepts:

- `1..240`: bounded verification run.
- `0`: interactive run until the Win32 window is closed.
- Negative values and values greater than 240: rejected through the runtime failure path.

The interactive mode uses the existing Win32 message pump and `IsWindow` check. It does not yet add keyboard controls, resize handling, device-loss recovery, a scene renderer, or geometry.

## Build and evidence

The Windows build job:

1. Recomputes all vendored compiler Git-blob pins.
2. Runs the 23-case Stage 7A compiler regression suite.
3. Compiles the bounded verification entry and runs it under the 90-second watchdog.
4. Requires the three-frame D3D11 runtime markers and exit code zero.
5. Compiles the interactive entry to the canonical `SharnouEngine.exe` path.
6. Launches the interactive executable, verifies that it remains alive for at least two seconds, observes a nonzero main-window handle, posts a graceful WM_CLOSE through the process API, and requires a clean exit within ten seconds.
7. Independently parses and PE-verifies both executable images.
8. Records both executable SHA-256 values and the interactive close-test log hash in the build evidence manifest.
9. Uploads both executables and the build evidence.

The automated close test qualifies a short interactive-window lifecycle on the Windows runner. It does not claim long-duration stability or user-input behavior.

## Scope and non-claims

E0.1.1 is a usability correction to the E0.1 bootstrap. It does not implement indexed triangle rendering or captured-frame pixel validation. The existing C++ Engine source tree remains uncompiled, and the Stage0 compiler remains PowerShell-hosted rather than self-hosted.

E0.2 remains the next implementation target: a genuine D3D11 indexed-triangle draw path, render-target readback, image capture, and independent pixel verification.
