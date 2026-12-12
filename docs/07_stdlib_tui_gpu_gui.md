# Habogay v3.0 — Standard Library (`std`), TUI (`ratatui`), and Direct-GPU GUI (`wgpu` + `winit`)

Habogay v3.0 equips the language with three high-productivity libraries — all strictly integrated into Habogay's **Object Capability (OCap)** and **Static Taint (`Trusted ⊑ Untrusted`)** type-and-effect system with `#![forbid(unsafe_code)]`.

---

## 1. Expanded Standard Library (`std/*` + 48 Native Pure Ops)

### Embedded Standard Modules (`(import "std/...")`)
Every `hbg` binary (and every standalone ELF executable produced by `hbg build`) embeds the standard library modules directly, so `(import "std/...")` works from any directory on Linux:

| Module | Exports |
|---|---|
| `std/math.hbg` | `math_abs`, `math_min`, `math_max`, `math_clamp`, `math_square`, `math_is_even` |
| `std/strings.hbg` | `str_is_blank`, `str_truncate`, `str_repeat`, `str_pad_right`, `str_lines` |
| `std/json.hbg` | `json_ok`, `json_err`, `json_empty_array`, `json_empty_map` |
| `std/http.hbg` | `http_json`, `http_ok`, `http_created`, `http_bad_request`, `http_not_found`, `http_text` |
| `std/tui.hbg` | `tui_text`, `tui_gauge`, `tui_list`, `tui_table`, `tui_screen` |
| `std/gui.hbg` | `gui_rect`, `gui_panel`, `gui_label`, `gui_button`, `gui_progress`, `gui_scene` |

### Native Pure Taint-Preserving Operations (`(std <op> ...)`)
Every native `std` call propagates taint monotonically (`out_taint = join(arg_1.taint, ..., arg_n.taint)`):
- **Math:** `math-abs`, `math-min`, `math-max`, `math-clamp`, `math-pow`
- **Strings & Conversion:** `str-len`, `str-contains`, `str-starts-with`, `str-ends-with`, `str-trim`, `str-lower`, `str-upper`, `str-split`, `str-replace`, `str-slice`, `int-to-str`, `str-to-int`
- **Regex (linear-time `regex` crate, zero ReDoS):** `regex-match`, `regex-replace`, `regex-find`
- **Encoding & Crypto:** `base64-encode`, `base64-decode`, `hex-encode`, `url-encode`, `blake3`
- **Time & Paths:** `time-iso` (UTC ISO-8601), `path-join`, `path-basename`, `path-dirname`, `path-ext`
- **Lists, Maps & JSON:** `list-len`, `list-get`, `list-push`, `list-join`, `list-contains`, `list-reverse`, `list-concat`, `json-get`, `json-obj`, `json-escape`, `json-array-len`, `json-array-get`, `json-array-push`, `map-get`, `map-set`, `map-has`, `map-keys`

---

## 2. Terminal User Interface Library (`Tui` Effect + `TuiCap`)

Powered by **`ratatui`** + **`crossterm`** with differential cell rendering and RAII raw-mode cleanup.

### Capability & Security Contract
```lisp
(TuiCap :max-fps 60 :allow-input true :title "Habogay Ops Monitor")
```
- `(perform Tui tui-render tui_cap scene_json)` → `Str@Trusted`
  - `scene_json` MUST be **`Trusted`** — statically prevents terminal ANSI/OSC escape injection attacks from untrusted LLM/network strings.
- `(perform Tui tui-poll-key tui_cap timeout_ms)` → `Str@Untrusted`
  - Requires `:allow-input true`; returns keyboard input tagged **`Untrusted`** (must be sanitized before sensitive operations).
- Because Habogay's CEK evaluator is tail-call optimized (TCO), interactive TUI loops written with `fix` run indefinitely in **O(1) stack space**.

### Running TUI Apps
```bash
# Interactive Linux terminal mode (raw mode + alternate screen)
hbg run --live --quiet-outcome examples/11_tui_dashboard.hbg

# Headless snapshot mode (TestBackend) with scripted keyboard input
HBG_TUI_KEYS="down,down,q" hbg run --headless examples/11_tui_dashboard.hbg

# Scaffold a new TUI app
hbg init ./my-monitor --template tui
```

---

## 3. Direct-GPU GUI Engine (`Gui` Effect + `GuiCap`)

Powered by **`wgpu`** (Vulkan / OpenGL / Metal / DX12) + **`winit`** (native Linux Wayland & X11) + a custom **single-draw-call instanced WGSL SDF & GPU Bitmap Font Atlas pipeline** (`crates/hbg/src/gpu_gui.rs`).

### Architecture for Sub-Millisecond Responsiveness
1. **Single Instanced GPU Draw Call (`draw(0..6, 0..num_quads)`):** Every panel, rounded rectangle, border, progress bar, button, and text character is packed into a compact `#[repr(C)] GpuQuad` instance buffer and rendered in a single GPU pass — zero DOM overhead, zero browser engine, instant 120–240+ FPS frame times.
2. **Analytical WGSL Signed Distance Field (SDF):** Crisp antialiased rounded corners and borders computed per pixel directly on the GPU.
3. **Zero-Dependency GPU Font Atlas:** Embedded ASCII `R8Unorm` texture atlas uploaded once to VRAM for instant text rendering.
4. **Native Wayland/X11 Windowing + Tear-Free Presentation:** Automatically prefers `wgpu::PresentMode::Mailbox` when available, with O(N) immediate-mode click/hover hit-testing.
5. **Capability-Scoped & Taint-Safe GUI Callbacks:**
   ```lisp
   (GuiCap :title "Habogay Direct-GPU Studio" :width 800 :height 500 :max-fps 144 :allow-input true)
   (perform Gui gui-run gui render_scene ...attenuated_caps)
   ```
   - Every incoming `GuiEvent` (`kind`, `target`, `x`, `y`, `key`) is automatically tagged **`Untrusted`**.
   - `render_scene` MUST return a **`Trusted`** scene graph (`Str@Trusted`).
   - Supports both `(perform Gui gui-run ...)` (full interactive GPU window) and `(perform Gui gui-render-frame gui_cap scene_json)` (single offscreen GPU frame returning JSON telemetry with `backend`, `adapter`, `quads`, `render_us`, and `framebuffer_blake3`).

### Running Direct-GPU GUI Apps
```bash
# Launch native GPU window on Linux desktop (X11/Wayland)
hbg run --live examples/12_gpu_gui_app.hbg

# Compile to standalone Linux ELF binary
hbg build examples/12_gpu_gui_app.hbg -o ./habogay-studio
./habogay-studio

# Headless GPU offscreen render + scripted click test (CI/servers)
HBG_GUI_EVENTS="click:btn_boost" hbg run --headless examples/12_gpu_gui_app.hbg

# Scaffold a new Direct-GPU GUI app
hbg init ./my-gui --template gui
```
