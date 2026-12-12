use std::collections::VecDeque;
use std::io::{self, IsTerminal};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use serde_json::Value as JsonValue;

use crate::eval::RuntimeError;

fn err(code: &str, msg: impl Into<String>) -> RuntimeError {
    RuntimeError {
        code: code.to_string(),
        message: msg.into(),
    }
}

fn parse_color(name: &str) -> Color {
    match name.to_ascii_lowercase().as_str() {
        "cyan" => Color::Cyan,
        "green" => Color::Green,
        "yellow" => Color::Yellow,
        "red" => Color::Red,
        "blue" => Color::Blue,
        "magenta" => Color::Magenta,
        "gray" | "grey" => Color::Gray,
        "darkgray" | "darkgrey" => Color::DarkGray,
        "black" => Color::Black,
        _ => Color::White,
    }
}

/// Manages a live Linux TTY ratatui session with RAII cleanup so raw mode is always restored.
pub struct TuiRuntime {
    terminal: Option<Terminal<CrosstermBackend<io::Stdout>>>,
    scripted_keys: VecDeque<String>,
    headless: bool,
    pub frames_rendered: usize,
}

impl TuiRuntime {
    pub fn new(headless: bool, scripted_keys: Vec<String>) -> Self {
        let mut queue: VecDeque<String> = scripted_keys.into_iter().collect();
        if queue.is_empty() {
            if let Ok(env_keys) = std::env::var("HBG_TUI_KEYS") {
                for k in env_keys.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    queue.push_back(k.to_string());
                }
            }
        }
        let force_headless = headless
            || std::env::var("HBG_TUI_HEADLESS").is_ok()
            || !io::stdout().is_terminal();

        Self {
            terminal: None,
            scripted_keys: queue,
            headless: force_headless,
            frames_rendered: 0,
        }
    }

    fn ensure_tty(&mut self) -> Result<(), RuntimeError> {
        if self.headless || self.terminal.is_some() {
            return Ok(());
        }
        enable_raw_mode()
            .map_err(|e| err("E_TUI_ERROR", format!("Failed to enable terminal raw mode: {e}")))?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen).map_err(|e| {
            let _ = disable_raw_mode();
            err("E_TUI_ERROR", format!("Failed to enter alternate screen: {e}"))
        })?;
        let backend = CrosstermBackend::new(stdout);
        let term = Terminal::new(backend).map_err(|e| {
            let _ = disable_raw_mode();
            err("E_TUI_ERROR", format!("Failed to initialize ratatui terminal: {e}"))
        })?;
        self.terminal = Some(term);
        Ok(())
    }

    /// Renders a trusted declarative JSON widget scene via `ratatui`.
    /// On a real Linux TTY, draws live with differential cell updates;
    /// in headless/CI mode, renders via `TestBackend` and returns the exact UTF-8 frame buffer.
    pub fn render_scene(
        &mut self,
        cap_title: &str,
        scene_json: &str,
    ) -> Result<String, RuntimeError> {
        let scene: JsonValue = serde_json::from_str(scene_json)
            .map_err(|e| err("E_TUI_SCENE", format!("Invalid TUI scene JSON: {e}")))?;
        let title = scene
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(cap_title)
            .to_string();
        let footer = scene
            .get("footer")
            .and_then(|v| v.as_str())
            .unwrap_or("q: quit | up/down: navigate")
            .to_string();
        let width = scene
            .get("width")
            .and_then(|v| v.as_u64())
            .unwrap_or(80)
            .clamp(24, 240) as u16;
        let height = scene
            .get("height")
            .and_then(|v| v.as_u64())
            .unwrap_or(24)
            .clamp(8, 100) as u16;
        let widgets = scene
            .get("widgets")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        self.frames_rendered += 1;

        if !self.headless {
            self.ensure_tty()?;
            if let Some(term) = self.terminal.as_mut() {
                term.draw(|f| draw_scene(f, &title, &footer, &widgets))
                    .map_err(|e| err("E_TUI_ERROR", format!("ratatui draw failed: {e}")))?;
            }
        }

        // Always produce a deterministic TestBackend snapshot string as return value
        let backend = TestBackend::new(width, height);
        let mut test_term = Terminal::new(backend)
            .map_err(|e| err("E_TUI_ERROR", format!("TestBackend init failed: {e}")))?;
        test_term
            .draw(|f| draw_scene(f, &title, &footer, &widgets))
            .map_err(|e| err("E_TUI_ERROR", format!("TestBackend draw failed: {e}")))?;

        let buf = test_term.backend().buffer();
        let mut lines = Vec::with_capacity(height as usize);
        for y in 0..height {
            let mut row = String::with_capacity(width as usize);
            for x in 0..width {
                row.push_str(buf[(x, y)].symbol());
            }
            lines.push(row.trim_end().to_string());
        }
        Ok(lines.join("\n"))
    }

    /// Polls a keyboard event (from real crossterm TTY or scripted queue in headless mode).
    pub fn poll_key(&mut self, timeout_ms: u64) -> Result<String, RuntimeError> {
        if let Some(k) = self.scripted_keys.pop_front() {
            return Ok(k);
        }
        if self.headless {
            return Ok("q".to_string());
        }
        self.ensure_tty()?;
        let wait = Duration::from_millis(timeout_ms.min(5000));
        if event::poll(wait).map_err(|e| err("E_TUI_ERROR", format!("Key poll failed: {e}")))? {
            if let Event::Key(key) =
                event::read().map_err(|e| err("E_TUI_ERROR", format!("Key read failed: {e}")))?
            {
                if key.kind == KeyEventKind::Press {
                    return Ok(match key.code {
                        KeyCode::Up => "up".into(),
                        KeyCode::Down => "down".into(),
                        KeyCode::Left => "left".into(),
                        KeyCode::Right => "right".into(),
                        KeyCode::Enter => "enter".into(),
                        KeyCode::Esc => "esc".into(),
                        KeyCode::Tab => "tab".into(),
                        KeyCode::Backspace => "backspace".into(),
                        KeyCode::Char(c) => c.to_string(),
                        _ => "other".into(),
                    });
                }
            }
        }
        Ok("none".to_string())
    }
}

impl Drop for TuiRuntime {
    fn drop(&mut self) {
        if let Some(mut term) = self.terminal.take() {
            let _ = disable_raw_mode();
            let _ = execute!(term.backend_mut(), LeaveAlternateScreen);
            let _ = term.show_cursor();
        }
    }
}

fn draw_scene(f: &mut Frame<'_>, title: &str, footer: &str, widgets: &[JsonValue]) {
    let area = f.area();
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(area);

    let header = Paragraph::new(Line::from(title.to_string()))
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .block(Block::default().borders(Borders::ALL).title("Habogay TUI"));
    f.render_widget(header, outer[0]);

    render_widgets(f, outer[1], widgets);

    let foot = Paragraph::new(Line::from(footer.to_string()))
        .style(Style::default().fg(Color::DarkGray))
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(foot, outer[2]);
}

fn render_widgets(f: &mut Frame<'_>, area: Rect, widgets: &[JsonValue]) {
    if widgets.is_empty() {
        return;
    }
    let constraints: Vec<Constraint> = widgets
        .iter()
        .map(|w| match w.get("type").and_then(|v| v.as_str()).unwrap_or("text") {
            "gauge" => Constraint::Length(3),
            _ => Constraint::Min(4),
        })
        .collect();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    for (w, rect) in widgets.iter().zip(chunks.iter()) {
        let wtype = w.get("type").and_then(|v| v.as_str()).unwrap_or("text");
        let wtitle = w.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let block = Block::default().borders(Borders::ALL).title(wtitle);

        match wtype {
            "gauge" => {
                let pct = w
                    .get("percent")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(100) as u16;
                let label = w
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let color = parse_color(w.get("color").and_then(|v| v.as_str()).unwrap_or("green"));
                let gauge = Gauge::default()
                    .block(block)
                    .gauge_style(Style::default().fg(color).add_modifier(Modifier::BOLD))
                    .percent(pct)
                    .label(label);
                f.render_widget(gauge, *rect);
            }
            "list" => {
                let csv = w.get("items_csv").and_then(|v| v.as_str()).unwrap_or("");
                let selected = w.get("selected").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let items: Vec<ListItem<'_>> = csv
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(ListItem::new)
                    .collect();
                let mut state = ListState::default();
                if !items.is_empty() {
                    state.select(Some(selected.min(items.len() - 1)));
                }
                let list = List::new(items)
                    .block(block)
                    .highlight_style(
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    )
                    .highlight_symbol(">> ");
                f.render_stateful_widget(list, *rect, &mut state);
            }
            "table" => {
                let headers_csv = w.get("headers_csv").and_then(|v| v.as_str()).unwrap_or("");
                let rows_tsv = w.get("rows_tsv").and_then(|v| v.as_str()).unwrap_or("");
                let headers: Vec<Cell<'_>> = headers_csv
                    .split(',')
                    .map(|h| {
                        Cell::from(h.trim().to_string()).style(
                            Style::default()
                                .fg(Color::Cyan)
                                .add_modifier(Modifier::BOLD),
                        )
                    })
                    .collect();
                let ncols = headers.len().max(1);
                let rows: Vec<Row<'_>> = rows_tsv
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|line| {
                        let cells: Vec<Cell<'_>> = line
                            .split('\t')
                            .map(|c| Cell::from(c.trim().to_string()))
                            .collect();
                        Row::new(cells)
                    })
                    .collect();
                let widths: Vec<Constraint> = (0..ncols)
                    .map(|_| Constraint::Percentage((100 / ncols as u16).max(10)))
                    .collect();
                let table = Table::new(rows, widths)
                    .header(Row::new(headers))
                    .block(block);
                f.render_widget(table, *rect);
            }
            _ => {
                let content = w.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let color = parse_color(w.get("color").and_then(|v| v.as_str()).unwrap_or("white"));
                let p = Paragraph::new(content.to_string())
                    .style(Style::default().fg(color))
                    .block(block);
                f.render_widget(p, *rect);
            }
        }
    }
}
