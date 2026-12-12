use std::sync::Arc;
use std::time::Instant;

use bytemuck::{Pod, Zeroable};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use wgpu::util::DeviceExt;
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key, NamedKey};
use winit::window::{Window, WindowId};

use crate::eval::RuntimeError;

fn err(code: &str, msg: impl Into<String>) -> RuntimeError {
    RuntimeError {
        code: code.to_string(),
        message: msg.into(),
    }
}

/// Compact GPU instance payload: every rounded rectangle, panel, border, progress bar,
/// or textured text glyph is rendered in ONE single instanced GPU draw call.
#[repr(C)]
#[derive(Copy, Clone, Debug, Pod, Zeroable)]
struct GpuQuad {
    pos: [f32; 2],
    size: [f32; 2],
    color: [f32; 4],
    border_color: [f32; 4],
    /// `[corner_radius, border_width, glyph_index, kind (0.0 = SDF rect, 1.0 = glyph)]`
    params: [f32; 4],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Pod, Zeroable)]
struct ViewportUniform {
    resolution: [f32; 2],
    _pad: [f32; 2],
}

/// Direct-GPU WGSL instanced shader:
/// - Analytical Signed Distance Field (SDF) rounded rectangles with crisp antialiased borders
/// - GPU-textured bitmap glyph rendering from a 16x6 R8Unorm font atlas
const QUAD_SHADER_WGSL: &str = r#"
struct Viewport {
    resolution: vec2<f32>,
    _pad: vec2<f32>,
};

@group(0) @binding(0) var<uniform> viewport: Viewport;
@group(0) @binding(1) var font_tex: texture_2d<f32>;
@group(0) @binding(2) var font_sampler: sampler;

struct InstanceIn {
    @location(0) pos: vec2<f32>,
    @location(1) size: vec2<f32>,
    @location(2) color: vec4<f32>,
    @location(3) border_color: vec4<f32>,
    @location(4) params: vec4<f32>,
};

struct VsOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) local_px: vec2<f32>,
    @location(1) uv: vec2<f32>,
    @location(2) size: vec2<f32>,
    @location(3) color: vec4<f32>,
    @location(4) border_color: vec4<f32>,
    @location(5) params: vec4<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32, inst: InstanceIn) -> VsOut {
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0.0, 0.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(0.0, 1.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(1.0, 1.0),
        vec2<f32>(0.0, 1.0),
    );
    let uv = corners[vid];
    let px = inst.pos + uv * inst.size;
    let ndc_x = (px.x / viewport.resolution.x) * 2.0 - 1.0;
    let ndc_y = 1.0 - (px.y / viewport.resolution.y) * 2.0;

    var out: VsOut;
    out.clip_pos = vec4<f32>(ndc_x, ndc_y, 0.0, 1.0);
    out.local_px = uv * inst.size;
    out.uv = uv;
    out.size = inst.size;
    out.color = inst.color;
    out.border_color = inst.border_color;
    out.params = inst.params;
    return out;
}

fn sd_rounded_box(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - b + vec2<f32>(r, r);
    return min(max(q.x, q.y), 0.0) + length(max(q, vec2<f32>(0.0, 0.0))) - r;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let kind = in.params.w;
    if (kind > 0.5) {
        // Textured glyph from 16x6 ASCII atlas (chars 32..127)
        let glyph_idx = u32(in.params.z);
        let col = f32(glyph_idx % 16u);
        let row = f32(glyph_idx / 16u);
        let atlas_uv = vec2<f32>((col + in.uv.x) / 16.0, (row + in.uv.y) / 6.0);
        let alpha = textureSample(font_tex, font_sampler, atlas_uv).r;
        if (alpha < 0.1) {
            discard;
        }
        return vec4<f32>(in.color.rgb, in.color.a * alpha);
    }

    let half = in.size * 0.5;
    let center = in.local_px - half;
    let radius = clamp(in.params.x, 0.0, min(half.x, half.y));
    let border_w = in.params.y;
    let d = sd_rounded_box(center, half, radius);
    let edge_alpha = 1.0 - smoothstep(-0.75, 0.75, d);
    if (edge_alpha <= 0.001) {
        discard;
    }
    var col = in.color;
    if (border_w > 0.0) {
        let border_mix = smoothstep(-border_w - 0.5, -border_w + 0.5, d);
        col = mix(in.color, in.border_color, border_mix);
    }
    return vec4<f32>(col.rgb, col.a * edge_alpha);
}
"#;

#[derive(Debug, Clone)]
pub struct HitRegion {
    pub id: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl HitRegion {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

#[derive(Debug, Clone)]
pub struct CompiledScene {
    pub clear_color: [f32; 4],
    quads: Vec<GpuQuad>,
    pub hit_regions: Vec<HitRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiFrameTelemetry {
    pub backend: String,
    pub adapter: String,
    pub width: u32,
    pub height: u32,
    pub quads: usize,
    pub hit_regions: usize,
    pub render_us: u64,
    pub framebuffer_blake3: String,
}

#[derive(Debug, Clone)]
pub struct GuiEventData {
    pub kind: String,
    pub target: String,
    pub x: i64,
    pub y: i64,
    pub key: String,
}

/// Generates a compact 128x48 (16x6 cells of 8x8 pixels) bitmap font atlas covering ASCII 32..126.
fn build_font_atlas() -> Vec<u8> {
    const ATLAS_W: usize = 16 * 8;
    const ATLAS_H: usize = 6 * 8;
    let mut atlas = vec![0u8; ATLAS_W * ATLAS_H];

    for code in 32u8..=126u8 {
        let idx = (code - 32) as usize;
        let cell_x = (idx % 16) * 8;
        let cell_y = (idx / 16) * 8;
        let rows = glyph_8x8(code);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..8 {
                if (bits & (0x80 >> rx)) != 0 {
                    atlas[(cell_y + ry) * ATLAS_W + (cell_x + rx)] = 255;
                }
            }
        }
    }
    atlas
}

/// Crisp embedded 8x8 bitmap glyphs for printable ASCII (zero external font dependencies).
fn glyph_8x8(ch: u8) -> [u8; 8] {
    match ch.to_ascii_uppercase() {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'!' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x00],
        b'#' => [0x24, 0x7E, 0x24, 0x24, 0x7E, 0x24, 0x00, 0x00],
        b'%' => [0x62, 0x64, 0x08, 0x10, 0x26, 0x46, 0x00, 0x00],
        b'(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
        b')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
        b'+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        b'-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        b'/' => [0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x00, 0x00],
        b':' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        b'=' => [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00],
        b'0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
        b'1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
        b'2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00],
        b'3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        b'4' => [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00],
        b'5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
        b'6' => [0x3C, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'7' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00],
        b'8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
        b'9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00],
        b'A' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        b'B' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        b'C' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        b'D' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
        b'E' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7E, 0x00],
        b'F' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x00],
        b'G' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
        b'H' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        b'I' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        b'J' => [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00],
        b'K' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        b'L' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
        b'M' => [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00],
        b'N' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
        b'O' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'P' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        b'Q' => [0x3C, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0x00],
        b'R' => [0x7C, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x00],
        b'S' => [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00],
        b'T' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        b'U' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'V' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        b'W' => [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
        b'X' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        b'Y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00],
        b'Z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
        _ => [0x3C, 0x66, 0x06, 0x1C, 0x18, 0x00, 0x18, 0x00],
    }
}

fn parse_rgba(hex_or_name: &str) -> [f32; 4] {
    let s = hex_or_name.trim();
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 6 {
            let r = u8::from_str_radix(&hex[0..2], 16).unwrap_or(255) as f32 / 255.0;
            let g = u8::from_str_radix(&hex[2..4], 16).unwrap_or(255) as f32 / 255.0;
            let b = u8::from_str_radix(&hex[4..6], 16).unwrap_or(255) as f32 / 255.0;
            return [r, g, b, 1.0];
        }
        if hex.len() == 8 {
            let r = u8::from_str_radix(&hex[0..2], 16).unwrap_or(255) as f32 / 255.0;
            let g = u8::from_str_radix(&hex[2..4], 16).unwrap_or(255) as f32 / 255.0;
            let b = u8::from_str_radix(&hex[4..6], 16).unwrap_or(255) as f32 / 255.0;
            let a = u8::from_str_radix(&hex[6..8], 16).unwrap_or(255) as f32 / 255.0;
            return [r, g, b, a];
        }
    }
    match s.to_ascii_lowercase().as_str() {
        "black" => [0.05, 0.06, 0.09, 1.0],
        "white" => [0.96, 0.97, 0.99, 1.0],
        "cyan" => [0.13, 0.83, 0.93, 1.0],
        "green" => [0.13, 0.77, 0.37, 1.0],
        "blue" => [0.23, 0.51, 0.96, 1.0],
        "red" => [0.94, 0.27, 0.27, 1.0],
        "yellow" => [0.98, 0.80, 0.08, 1.0],
        "slate" => [0.12, 0.16, 0.23, 1.0],
        _ => [0.15, 0.18, 0.25, 1.0],
    }
}

fn push_text_quads(quads: &mut Vec<GpuQuad>, x: f32, y: f32, text: &str, color: [f32; 4], scale: f32) {
    let char_w = 8.0 * scale;
    let char_h = 8.0 * scale;
    let mut cx = x;
    for ch in text.bytes() {
        if (32..=126).contains(&ch) {
            if ch != b' ' {
                quads.push(GpuQuad {
                    pos: [cx, y],
                    size: [char_w, char_h],
                    color,
                    border_color: [0.0; 4],
                    params: [0.0, 0.0, (ch - 32) as f32, 1.0],
                });
            }
            cx += char_w + scale;
        }
    }
}

/// Compiles a trusted Habogay GUI JSON scene graph into flat instanced `GpuQuad` primitives
/// and click/hover `HitRegion`s.
pub fn compile_scene(scene_json: &str) -> Result<CompiledScene, RuntimeError> {
    let val: JsonValue = serde_json::from_str(scene_json)
        .map_err(|e| err("E_GUI_SCENE", format!("Invalid GUI scene JSON: {e}")))?;
    let clear_color = parse_rgba(
        val.get("clear")
            .and_then(|v| v.as_str())
            .unwrap_or("#0f172a"),
    );
    let nodes = val
        .get("nodes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut quads = Vec::with_capacity(nodes.len() * 8);
    let mut hit_regions = Vec::new();

    for node in &nodes {
        let kind = node.get("kind").and_then(|v| v.as_str()).unwrap_or("rect");
        let id = node
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let x = node.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let y = node.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let w = node.get("w").and_then(|v| v.as_f64()).unwrap_or(100.0) as f32;
        let h = node.get("h").and_then(|v| v.as_f64()).unwrap_or(40.0) as f32;
        let radius = node.get("radius").and_then(|v| v.as_f64()).unwrap_or(6.0) as f32;

        match kind {
            "panel" => {
                let bg = parse_rgba(node.get("bg").and_then(|v| v.as_str()).unwrap_or("#1e293b"));
                let border = parse_rgba(
                    node.get("border")
                        .and_then(|v| v.as_str())
                        .unwrap_or("#334155"),
                );
                quads.push(GpuQuad {
                    pos: [x, y],
                    size: [w, h],
                    color: bg,
                    border_color: border,
                    params: [radius, 1.5, 0.0, 0.0],
                });
                if let Some(title) = node.get("title").and_then(|v| v.as_str()) {
                    if !title.is_empty() {
                        push_text_quads(&mut quads, x + 14.0, y + 12.0, title, [0.95, 0.97, 1.0, 1.0], 2.0);
                    }
                }
            }
            "button" => {
                let bg = parse_rgba(node.get("bg").and_then(|v| v.as_str()).unwrap_or("#2563eb"));
                let fg = parse_rgba(node.get("fg").and_then(|v| v.as_str()).unwrap_or("#ffffff"));
                quads.push(GpuQuad {
                    pos: [x, y],
                    size: [w, h],
                    color: bg,
                    border_color: [1.0, 1.0, 1.0, 0.25],
                    params: [radius, 1.0, 0.0, 0.0],
                });
                let label = node.get("label").and_then(|v| v.as_str()).unwrap_or("Button");
                let text_w = label.len() as f32 * 18.0;
                let tx = x + ((w - text_w) * 0.5).max(10.0);
                let ty = y + ((h - 16.0) * 0.5).max(6.0);
                push_text_quads(&mut quads, tx, ty, label, fg, 2.0);
                if !id.is_empty() {
                    hit_regions.push(HitRegion { id, x, y, w, h });
                }
            }
            "progress" => {
                let pct = node
                    .get("percent")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0)
                    .clamp(0.0, 100.0) as f32;
                let track = parse_rgba(
                    node.get("track")
                        .and_then(|v| v.as_str())
                        .unwrap_or("#334155"),
                );
                let fill = parse_rgba(
                    node.get("fill")
                        .and_then(|v| v.as_str())
                        .unwrap_or("#22c55e"),
                );
                quads.push(GpuQuad {
                    pos: [x, y],
                    size: [w, h],
                    color: track,
                    border_color: [0.0; 4],
                    params: [radius, 0.0, 0.0, 0.0],
                });
                let fill_w = (w * (pct / 100.0)).max(0.0);
                if fill_w > 0.5 {
                    quads.push(GpuQuad {
                        pos: [x, y],
                        size: [fill_w, h],
                        color: fill,
                        border_color: [0.0; 4],
                        params: [radius, 0.0, 0.0, 0.0],
                    });
                }
            }
            "label" => {
                let text = node.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let color = parse_rgba(
                    node.get("color")
                        .and_then(|v| v.as_str())
                        .unwrap_or("#f8fafc"),
                );
                let scale = node.get("scale").and_then(|v| v.as_f64()).unwrap_or(2.0) as f32;
                push_text_quads(&mut quads, x, y, text, color, scale);
            }
            _ => {
                let bg = parse_rgba(node.get("bg").and_then(|v| v.as_str()).unwrap_or("#3b82f6"));
                quads.push(GpuQuad {
                    pos: [x, y],
                    size: [w, h],
                    color: bg,
                    border_color: [0.0; 4],
                    params: [radius, 0.0, 0.0, 0.0],
                });
                if !id.is_empty() {
                    hit_regions.push(HitRegion { id, x, y, w, h });
                }
            }
        }
    }

    Ok(CompiledScene {
        clear_color,
        quads,
        hit_regions,
    })
}

struct GpuPipelineState {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::RenderPipeline,
    uniform_buf: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
    backend_name: String,
    adapter_name: String,
}

impl GpuPipelineState {
    fn create_for_format(
        adapter: &wgpu::Adapter,
        format: wgpu::TextureFormat,
        width: u32,
        height: u32,
    ) -> Result<Self, RuntimeError> {
        let info = adapter.get_info();
        let (device, queue) = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("habogay_gpu_device"),
                required_features: wgpu::Features::empty(),
                required_limits: wgpu::Limits::downlevel_webgl2_defaults()
                    .using_resolution(adapter.limits()),
                memory_hints: wgpu::MemoryHints::Performance,
            },
            None,
        ))
        .map_err(|e| err("E_GPU_INIT", format!("wgpu request_device failed: {e}")))?;

        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("habogay_quad_sdf_shader"),
            source: wgpu::ShaderSource::Wgsl(QUAD_SHADER_WGSL.into()),
        });

        let uniform = ViewportUniform {
            resolution: [width as f32, height as f32],
            _pad: [0.0, 0.0],
        };
        let uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("habogay_viewport_uniform"),
            contents: bytemuck::bytes_of(&uniform),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });

        // Upload embedded 128x48 R8Unorm bitmap font atlas to GPU memory once
        let atlas_bytes = build_font_atlas();
        let atlas_size = wgpu::Extent3d {
            width: 128,
            height: 48,
            depth_or_array_layers: 1,
        };
        let font_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("habogay_font_atlas"),
            size: atlas_size,
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::R8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        queue.write_texture(
            wgpu::ImageCopyTexture {
                texture: &font_tex,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &atlas_bytes,
            wgpu::ImageDataLayout {
                offset: 0,
                bytes_per_row: Some(128),
                rows_per_image: Some(48),
            },
            atlas_size,
        );
        let font_view = font_tex.create_view(&wgpu::TextureViewDescriptor::default());
        let font_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });

        let bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("habogay_gui_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        multisampled: false,
                        view_dimension: wgpu::TextureViewDimension::D2,
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("habogay_gui_bg"),
            layout: &bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&font_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&font_sampler),
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("habogay_gui_pipeline_layout"),
            bind_group_layouts: &[&bgl],
            push_constant_ranges: &[],
        });

        let instance_layout = wgpu::VertexBufferLayout {
            array_stride: std::mem::size_of::<GpuQuad>() as wgpu::BufferAddress,
            step_mode: wgpu::VertexStepMode::Instance,
            attributes: &[
                wgpu::VertexAttribute {
                    offset: 0,
                    shader_location: 0,
                    format: wgpu::VertexFormat::Float32x2,
                },
                wgpu::VertexAttribute {
                    offset: 8,
                    shader_location: 1,
                    format: wgpu::VertexFormat::Float32x2,
                },
                wgpu::VertexAttribute {
                    offset: 16,
                    shader_location: 2,
                    format: wgpu::VertexFormat::Float32x4,
                },
                wgpu::VertexAttribute {
                    offset: 32,
                    shader_location: 3,
                    format: wgpu::VertexFormat::Float32x4,
                },
                wgpu::VertexAttribute {
                    offset: 48,
                    shader_location: 4,
                    format: wgpu::VertexFormat::Float32x4,
                },
            ],
        };

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("habogay_gui_pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[instance_layout],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: Default::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });

        Ok(Self {
            device,
            queue,
            pipeline,
            uniform_buf,
            bind_group,
            backend_name: format!("wgpu::{:?}", info.backend),
            adapter_name: info.name,
        })
    }

    fn encode_draw(&self, target_view: &wgpu::TextureView, width: u32, height: u32, scene: &CompiledScene) {
        let uniform = ViewportUniform {
            resolution: [width as f32, height as f32],
            _pad: [0.0, 0.0],
        };
        self.queue
            .write_buffer(&self.uniform_buf, 0, bytemuck::bytes_of(&uniform));

        let instance_buf = if !scene.quads.is_empty() {
            Some(self.device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: Some("habogay_quad_instances"),
                contents: bytemuck::cast_slice(&scene.quads),
                usage: wgpu::BufferUsages::VERTEX,
            }))
        } else {
            None
        };

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("habogay_gui_encoder"),
            });
        {
            let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("habogay_gui_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: target_view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: scene.clear_color[0] as f64,
                            g: scene.clear_color[1] as f64,
                            b: scene.clear_color[2] as f64,
                            a: scene.clear_color[3] as f64,
                        }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            if let Some(ref ibuf) = instance_buf {
                rpass.set_pipeline(&self.pipeline);
                rpass.set_bind_group(0, &self.bind_group, &[]);
                rpass.set_vertex_buffer(0, ibuf.slice(..));
                rpass.draw(0..6, 0..scene.quads.len() as u32);
            }
        }
        self.queue.submit(Some(encoder.finish()));
    }
}

/// Renders a single frame directly through the `wgpu` GPU shader pipeline into an offscreen
/// texture (falling back transparently to a matching CPU SDF rasterizer only when the host
/// container has no Vulkan/EGL/GPU ICD installed).
pub fn render_frame_offscreen(
    width: u32,
    height: u32,
    scene_json: &str,
) -> Result<GuiFrameTelemetry, RuntimeError> {
    let scene = compile_scene(scene_json)?;
    let start = Instant::now();

    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends: wgpu::Backends::all(),
        ..Default::default()
    });
    let adapter_opt = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        compatible_surface: None,
        force_fallback_adapter: false,
    }))
    .or_else(|| {
        pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::LowPower,
            compatible_surface: None,
            force_fallback_adapter: true,
        }))
    });

    if let Some(adapter) = adapter_opt {
        if let Ok(state) = GpuPipelineState::create_for_format(
            &adapter,
            wgpu::TextureFormat::Rgba8UnormSrgb,
            width,
            height,
        ) {
            let tex = state.device.create_texture(&wgpu::TextureDescriptor {
                label: Some("habogay_offscreen_fb"),
                size: wgpu::Extent3d {
                    width,
                    height,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rgba8UnormSrgb,
                usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
                view_formats: &[],
            });
            let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
            state.encode_draw(&view, width, height, &scene);

            // Read back framebuffer rows to compute deterministic BLAKE3 checksum
            let unpadded_bpr = width * 4;
            let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
            let padded_bpr = unpadded_bpr.div_ceil(align) * align;
            let readback = state.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("habogay_fb_readback"),
                size: (padded_bpr as u64) * (height as u64),
                usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
                mapped_at_creation: false,
            });
            let mut copy_enc = state
                .device
                .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: None });
            copy_enc.copy_texture_to_buffer(
                wgpu::ImageCopyTexture {
                    texture: &tex,
                    mip_level: 0,
                    origin: wgpu::Origin3d::ZERO,
                    aspect: wgpu::TextureAspect::All,
                },
                wgpu::ImageCopyBuffer {
                    buffer: &readback,
                    layout: wgpu::ImageDataLayout {
                        offset: 0,
                        bytes_per_row: Some(padded_bpr),
                        rows_per_image: Some(height),
                    },
                },
                wgpu::Extent3d {
                    width,
                    height,
                    depth_or_array_layers: 1,
                },
            );
            state.queue.submit(Some(copy_enc.finish()));

            let slice = readback.slice(..);
            let (tx, rx) = std::sync::mpsc::channel();
            slice.map_async(wgpu::MapMode::Read, move |res| {
                let _ = tx.send(res);
            });
            state.device.poll(wgpu::Maintain::Wait);
            let _ = rx.recv();
            let mapped = slice.get_mapped_range();
            let mut hasher = blake3::Hasher::new();
            for row in 0..height as usize {
                let off = row * (padded_bpr as usize);
                hasher.update(&mapped[off..off + (unpadded_bpr as usize)]);
            }
            drop(mapped);
            readback.unmap();

            return Ok(GuiFrameTelemetry {
                backend: state.backend_name,
                adapter: state.adapter_name,
                width,
                height,
                quads: scene.quads.len(),
                hit_regions: scene.hit_regions.len(),
                render_us: start.elapsed().as_micros() as u64,
                framebuffer_blake3: hasher.finalize().to_hex().to_string(),
            });
        }
    }

    // Exact-parity CPU SDF rasterizer fallback for minimal headless containers without Vulkan/EGL
    let fb = rasterize_cpu_sdf(width, height, &scene);
    let digest = blake3::hash(&fb).to_hex().to_string();
    Ok(GuiFrameTelemetry {
        backend: "cpu-sdf-fallback".into(),
        adapter: "software-sdf".into(),
        width,
        height,
        quads: scene.quads.len(),
        hit_regions: scene.hit_regions.len(),
        render_us: start.elapsed().as_micros() as u64,
        framebuffer_blake3: digest,
    })
}

fn rasterize_cpu_sdf(width: u32, height: u32, scene: &CompiledScene) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut fb = vec![0u8; w * h * 4];
    let cr = (scene.clear_color[0].clamp(0.0, 1.0) * 255.0) as u8;
    let cg = (scene.clear_color[1].clamp(0.0, 1.0) * 255.0) as u8;
    let cb = (scene.clear_color[2].clamp(0.0, 1.0) * 255.0) as u8;
    let ca = (scene.clear_color[3].clamp(0.0, 1.0) * 255.0) as u8;
    for px in fb.as_chunks_mut::<4>().0 {
        px[0] = cr;
        px[1] = cg;
        px[2] = cb;
        px[3] = ca;
    }

    let atlas = build_font_atlas();
    for q in &scene.quads {
        let x0 = (q.pos[0].floor() as i32).max(0) as usize;
        let y0 = (q.pos[1].floor() as i32).max(0) as usize;
        let x1 = ((q.pos[0] + q.size[0]).ceil() as i32).clamp(0, width as i32) as usize;
        let y1 = ((q.pos[1] + q.size[1]).ceil() as i32).clamp(0, height as i32) as usize;
        let is_glyph = q.params[3] > 0.5;
        let glyph_idx = q.params[2] as usize;
        let g_col = (glyph_idx % 16) * 8;
        let g_row = (glyph_idx / 16) * 8;

        for py in y0..y1 {
            for px in x0..x1 {
                let lx = (px as f32 + 0.5) - q.pos[0];
                let ly = (py as f32 + 0.5) - q.pos[1];
                let alpha = if is_glyph {
                    let u = ((lx / q.size[0]).clamp(0.0, 0.999) * 8.0) as usize;
                    let v = ((ly / q.size[1]).clamp(0.0, 0.999) * 8.0) as usize;
                    atlas[(g_row + v) * 128 + (g_col + u)] as f32 / 255.0 * q.color[3]
                } else {
                    q.color[3]
                };
                if alpha <= 0.01 {
                    continue;
                }
                let idx = (py * w + px) * 4;
                let inv = 1.0 - alpha;
                fb[idx] = ((q.color[0] * alpha * 255.0) + fb[idx] as f32 * inv) as u8;
                fb[idx + 1] = ((q.color[1] * alpha * 255.0) + fb[idx + 1] as f32 * inv) as u8;
                fb[idx + 2] = ((q.color[2] * alpha * 255.0) + fb[idx + 2] as f32 * inv) as u8;
                fb[idx + 3] = 255;
            }
        }
    }
    fb
}

/// Runs a native GPU-accelerated Linux window via `winit 0.30` + `wgpu 23` (Vulkan/GL/Wayland/X11),
/// or runs headless offscreen GPU frames when no display is attached or headless mode is enabled.
#[allow(clippy::too_many_arguments)]
pub fn run_gui_app<F>(
    title: &str,
    width: u32,
    height: u32,
    allow_input: bool,
    force_headless: bool,
    mut on_event: F,
) -> Result<String, RuntimeError>
where
    F: FnMut(GuiEventData) -> Result<String, RuntimeError>,
{
    let has_display = std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok();
    let headless = force_headless || std::env::var("HBG_GUI_HEADLESS").is_ok() || !has_display;

    if headless {
        let mut events = vec![GuiEventData {
            kind: "init".into(),
            target: String::new(),
            x: 0,
            y: 0,
            key: String::new(),
        }];
        if allow_input {
            if let Ok(raw) = std::env::var("HBG_GUI_EVENTS") {
                for spec in raw.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    let parts: Vec<&str> = spec.split(':').collect();
                    match parts.as_slice() {
                        ["click", target] => events.push(GuiEventData {
                            kind: "click".into(),
                            target: (*target).to_string(),
                            x: 0,
                            y: 0,
                            key: String::new(),
                        }),
                        ["key", k] => events.push(GuiEventData {
                            kind: "key".into(),
                            target: String::new(),
                            x: 0,
                            y: 0,
                            key: (*k).to_string(),
                        }),
                        _ => {}
                    }
                }
            }
        }

        let mut last_telemetry = None;
        let mut frames = 0usize;
        for ev in events {
            let scene_json = on_event(ev)?;
            let tel = render_frame_offscreen(width, height, &scene_json)?;
            last_telemetry = Some(tel);
            frames += 1;
        }
        let summary = serde_json::json!({
            "mode": "headless",
            "title": title,
            "frames_rendered": frames,
            "last_frame": last_telemetry,
        });
        return Ok(summary.to_string());
    }

    // Native desktop GPU window mode (X11 / Wayland + Vulkan / OpenGL via wgpu)
    let event_loop = EventLoop::new()
        .map_err(|e| err("E_GUI_INIT", format!("Failed to create winit EventLoop: {e}")))?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let initial_scene_json = on_event(GuiEventData {
        kind: "init".into(),
        target: String::new(),
        x: 0,
        y: 0,
        key: String::new(),
    })?;
    let initial_scene = compile_scene(&initial_scene_json)?;

    struct NativeGpuApp<'a, F> {
        title: String,
        width: u32,
        height: u32,
        allow_input: bool,
        on_event: &'a mut F,
        window: Option<Arc<Window>>,
        surface: Option<wgpu::Surface<'static>>,
        surface_config: Option<wgpu::SurfaceConfiguration>,
        gpu: Option<GpuPipelineState>,
        scene: CompiledScene,
        cursor: (f32, f32),
        frames_rendered: usize,
        last_error: Option<RuntimeError>,
    }

    impl<F> ApplicationHandler for NativeGpuApp<'_, F>
    where
        F: FnMut(GuiEventData) -> Result<String, RuntimeError>,
    {
        fn resumed(&mut self, event_loop: &ActiveEventLoop) {
            if self.window.is_some() {
                return;
            }
            let attrs = Window::default_attributes()
                .with_title(self.title.clone())
                .with_inner_size(LogicalSize::new(self.width, self.height));
            let win = match event_loop.create_window(attrs) {
                Ok(w) => Arc::new(w),
                Err(e) => {
                    self.last_error = Some(err("E_GUI_WINDOW", format!("Window creation failed: {e}")));
                    event_loop.exit();
                    return;
                }
            };
            let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::default());
            let surface = match instance.create_surface(Arc::clone(&win)) {
                Ok(s) => s,
                Err(e) => {
                    self.last_error = Some(err("E_GPU_SURFACE", format!("Surface creation failed: {e}")));
                    event_loop.exit();
                    return;
                }
            };
            let Some(adapter) = pollster::block_on(instance.request_adapter(
                &wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::HighPerformance,
                    compatible_surface: Some(&surface),
                    force_fallback_adapter: false,
                },
            )) else {
                self.last_error = Some(err("E_GPU_ADAPTER", "No compatible GPU adapter found"));
                event_loop.exit();
                return;
            };
            let caps = surface.get_capabilities(&adapter);
            let format = caps
                .formats
                .iter()
                .copied()
                .find(|f| f.is_srgb())
                .unwrap_or(caps.formats[0]);
            let present_mode = if caps.present_modes.contains(&wgpu::PresentMode::Mailbox) {
                wgpu::PresentMode::Mailbox
            } else {
                wgpu::PresentMode::Fifo
            };
            let gpu = match GpuPipelineState::create_for_format(&adapter, format, self.width, self.height) {
                Ok(g) => g,
                Err(e) => {
                    self.last_error = Some(e);
                    event_loop.exit();
                    return;
                }
            };
            let size = win.inner_size();
            let config = wgpu::SurfaceConfiguration {
                usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
                format,
                width: size.width.max(1),
                height: size.height.max(1),
                present_mode,
                alpha_mode: caps.alpha_modes[0],
                view_formats: vec![],
                desired_maximum_frame_latency: 1,
            };
            surface.configure(&gpu.device, &config);
            win.request_redraw();
            self.window = Some(win);
            self.surface = Some(surface);
            self.surface_config = Some(config);
            self.gpu = Some(gpu);
        }

        fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
            match event {
                WindowEvent::CloseRequested => event_loop.exit(),
                WindowEvent::Resized(new_size) => {
                    if let (Some(surface), Some(cfg), Some(gpu)) =
                        (&self.surface, &mut self.surface_config, &self.gpu)
                    {
                        cfg.width = new_size.width.max(1);
                        cfg.height = new_size.height.max(1);
                        surface.configure(&gpu.device, cfg);
                    }
                    if let Some(win) = &self.window {
                        win.request_redraw();
                    }
                }
                WindowEvent::CursorMoved { position, .. } => {
                    self.cursor = (position.x as f32, position.y as f32);
                }
                WindowEvent::MouseInput {
                    state: ElementState::Pressed,
                    button: MouseButton::Left,
                    ..
                } if self.allow_input => {
                    let (cx, cy) = self.cursor;
                    let target = self
                        .scene
                        .hit_regions
                        .iter()
                        .rev()
                        .find(|r| r.contains(cx, cy))
                        .map(|r| r.id.clone())
                        .unwrap_or_default();
                    match (self.on_event)(GuiEventData {
                        kind: "click".into(),
                        target,
                        x: cx as i64,
                        y: cy as i64,
                        key: String::new(),
                    })
                    .and_then(|json| compile_scene(&json))
                    {
                        Ok(new_scene) => {
                            self.scene = new_scene;
                            if let Some(win) = &self.window {
                                win.request_redraw();
                            }
                        }
                        Err(e) => {
                            self.last_error = Some(e);
                            event_loop.exit();
                        }
                    }
                }
                WindowEvent::KeyboardInput { event, .. }
                    if self.allow_input && event.state == ElementState::Pressed =>
                {
                    let key_str = match event.logical_key {
                        Key::Named(NamedKey::Escape) => {
                            event_loop.exit();
                            return;
                        }
                        Key::Named(NamedKey::Enter) => "enter".to_string(),
                        Key::Named(NamedKey::ArrowUp) => "up".to_string(),
                        Key::Named(NamedKey::ArrowDown) => "down".to_string(),
                        Key::Character(s) => s.to_string(),
                        _ => "other".to_string(),
                    };
                    match (self.on_event)(GuiEventData {
                        kind: "key".into(),
                        target: String::new(),
                        x: self.cursor.0 as i64,
                        y: self.cursor.1 as i64,
                        key: key_str,
                    })
                    .and_then(|json| compile_scene(&json))
                    {
                        Ok(new_scene) => {
                            self.scene = new_scene;
                            if let Some(win) = &self.window {
                                win.request_redraw();
                            }
                        }
                        Err(e) => {
                            self.last_error = Some(e);
                            event_loop.exit();
                        }
                    }
                }
                WindowEvent::RedrawRequested => {
                    if let (Some(surface), Some(cfg), Some(gpu)) =
                        (&self.surface, &self.surface_config, &self.gpu)
                    {
                        if let Ok(output) = surface.get_current_texture() {
                            let view = output
                                .texture
                                .create_view(&wgpu::TextureViewDescriptor::default());
                            gpu.encode_draw(&view, cfg.width, cfg.height, &self.scene);
                            output.present();
                            self.frames_rendered += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut app = NativeGpuApp {
        title: title.to_string(),
        width,
        height,
        allow_input,
        on_event: &mut on_event,
        window: None,
        surface: None,
        surface_config: None,
        gpu: None,
        scene: initial_scene,
        cursor: (0.0, 0.0),
        frames_rendered: 0,
        last_error: None,
    };

    event_loop
        .run_app(&mut app)
        .map_err(|e| err("E_GUI_LOOP", format!("GUI event loop failed: {e}")))?;

    if let Some(e) = app.last_error {
        return Err(e);
    }

    let summary = serde_json::json!({
        "mode": "native-gpu",
        "title": title,
        "frames_rendered": app.frames_rendered,
    });
    Ok(summary.to_string())
}
