mod fw;

use crossterm::{
    event::{
        self, Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
        DisableMouseCapture, EnableMouseCapture,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use fw::{Active, Firewall, Port};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
    },
    Frame, Terminal,
};

// ---------- App state ----------

struct FwEntry {
    fw: Box<dyn Firewall>,
    installed: bool,
    active: Active,
}

struct App {
    entries: Vec<FwEntry>,
    fw_state: ListState,
    ports: Vec<Port>,     // visible view (sorted + filtered)
    all_ports: Vec<Port>, // unfiltered
    filter: String,
    sort_col: usize, // 0 port, 1 proto, 2 state, 3 source
    sort_asc: bool,
    fw_area: Rect,     // captured each frame for mouse hit-testing
    ports_area: Rect,
    table_state: TableState,
    message: String,
    input: Option<InputPopup>,
    should_quit: bool,
}

struct InputPopup {
    text: String,
    proto_idx: usize, // 0 = tcp, 1 = udp (port popup only)
    search: bool,
}

impl InputPopup {
    fn proto(&self) -> &'static str {
        if self.proto_idx == 0 {
            "tcp"
        } else {
            "udp"
        }
    }
}

impl App {
    fn new() -> App {
        let mut app = App {
            entries: Vec::new(),
            fw_state: ListState::default(),
            ports: Vec::new(),
            all_ports: Vec::new(),
            filter: String::new(),
            sort_col: 0,
            sort_asc: true,
            fw_area: Rect::default(),
            ports_area: Rect::default(),
            table_state: TableState::default(),
            message: "Scanning...".into(),
            input: None,
            should_quit: false,
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        let mut new_entries = Vec::new();
        for fw in fw::all_firewalls() {
            let installed = fw.installed();
            let active = if installed {
                fw.is_active()
            } else {
                Active::Off
            };
            new_entries.push(FwEntry {
                fw,
                installed,
                active,
            });
        }
        self.entries = new_entries;
        if self.fw_state.selected().is_none() && !self.entries.is_empty() {
            self.fw_state.select(Some(0));
        }
        self.load_ports();
    }

    fn selected(&self) -> Option<&FwEntry> {
        self.fw_state.selected().and_then(|i| self.entries.get(i))
    }

    fn load_ports(&mut self) {
        self.all_ports = self
            .selected()
            .and_then(|e| {
                if e.installed && e.active == Active::On {
                    e.fw.list_ports()
                } else {
                    None
                }
            })
            .unwrap_or_default();
        self.apply_view();
    }

    /// Rebuild the visible port list: sort by column, then apply the filter.
    fn apply_view(&mut self) {
        let col = self.sort_col;
        let asc = self.sort_asc;
        let mut v = self.all_ports.clone();
        v.sort_by(|a, b| {
            let ord = match col {
                1 => a.proto.cmp(&b.proto),
                2 => a.state.cmp(&b.state),
                3 => a.source.cmp(&b.source),
                _ => port_key(a).cmp(&port_key(b)),
            }
            .then_with(|| port_key(a).cmp(&port_key(b)));
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
        if !self.filter.is_empty() {
            let f = self.filter.to_lowercase();
            v.retain(|p| {
                p.port.to_lowercase().contains(&f)
                    || p.proto.contains(&f)
                    || p.state.to_lowercase().contains(&f)
                    || p.source.to_lowercase().contains(&f)
            });
        }
        self.ports = v;
        self.table_state
            .select(if self.ports.is_empty() { None } else { Some(0) });
    }

    fn move_fw(&mut self, delta: i32) {
        if self.entries.is_empty() {
            return;
        }
        let cur = self.fw_state.selected().unwrap_or(0) as i32;
        let n = self.entries.len() as i32;
        let next = ((cur + delta).rem_euclid(n)) as usize;
        self.fw_state.select(Some(next));
        self.table_state.select(None);
        self.load_ports();
    }

    fn move_port(&mut self, delta: i32) {
        if self.ports.is_empty() {
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0) as i32;
        let n = self.ports.len() as i32;
        let next = ((cur + delta).rem_euclid(n)) as usize;
        self.table_state.select(Some(next));
    }

    fn toggle_selected(&mut self, open: bool) {
        let Some(sel) = self.table_state.selected() else {
            return;
        };
        let Some(entry) = self.selected() else {
            return;
        };
        let Some(port) = self.ports.get(sel).cloned() else {
            return;
        };
        if port.port.is_empty() {
            return;
        }
        let proto = if port.proto.is_empty() {
            "tcp"
        } else {
            &port.proto
        };
        self.message = if open {
            entry.fw.open(&port.port, proto)
        } else {
            entry.fw.close(&port.port, proto)
        };
        self.load_ports();
    }

    fn set_enabled(&mut self, enable: bool) {
        let Some(entry) = self.selected() else {
            return;
        };
        self.message = if enable {
            entry.fw.enable()
        } else {
            entry.fw.disable()
        };
        self.refresh();
    }

    fn on_mouse(&mut self, m: MouseEvent) {
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                // firewall list rows (skip top border)
                if in_area(self.fw_area, m.row, m.column) && m.row > self.fw_area.y {
                    let idx = (m.row - self.fw_area.y - 1) as usize;
                    if idx < self.entries.len() {
                        self.fw_state.select(Some(idx));
                        self.table_state.select(None);
                        self.load_ports();
                    }
                    return;
                }
                // table rows (skip border + header)
                if in_area(self.ports_area, m.row, m.column) && m.row >= self.ports_area.y + 2 {
                    let idx = (m.row - self.ports_area.y - 2) as usize;
                    if idx < self.ports.len() {
                        self.table_state.select(Some(idx));
                    }
                }
            }
            MouseEventKind::ScrollUp => {
                if in_area(self.fw_area, m.row, m.column) {
                    self.move_fw(-1);
                } else {
                    self.move_port(-1);
                }
            }
            MouseEventKind::ScrollDown => {
                if in_area(self.fw_area, m.row, m.column) {
                    self.move_fw(1);
                } else {
                    self.move_port(1);
                }
            }
            _ => {}
        }
    }

    fn submit_input(&mut self) {
        let Some(input) = self.input.take() else {
            return;
        };
        if input.search {
            // Filter was applied live while typing; Enter just closes. Empty query clears.
            if input.text.trim().is_empty() {
                self.filter.clear();
                self.apply_view();
            }
            return;
        }
        let port = input.text.trim().to_string();
        // Validate port: number 1-65535 or range a-b
        let valid = port
            .split('-')
            .all(|p| p.parse::<u16>().map(|v| v >= 1).unwrap_or(false));
        if !valid || port.is_empty() {
            self.message = format!("Invalid port: {port}");
            return;
        }
        let Some(entry) = self.selected() else {
            return;
        };
        self.message = entry.fw.open(&port, input.proto());
        self.load_ports();
    }
}

/// Sort key for the port column: numeric when possible, string fallback.
fn port_key(p: &Port) -> (u64, String) {
    let first = p.port.split('-').next().unwrap_or("");
    (
        first.parse::<u64>().unwrap_or(u64::MAX),
        p.port.to_lowercase(),
    )
}

/// True if the (row, col) point is inside the area.
fn in_area(a: Rect, row: u16, col: u16) -> bool {
    col >= a.x && col < a.x + a.width && row >= a.y && row < a.y + a.height
}

// ---------- TUI ----------

fn ui(f: &mut Frame, app: &mut App) {
    let [fw_area, ports_area, help_area] = Layout::vertical([
        Constraint::Length(app.entries.len() as u16 + 2),
        Constraint::Min(6),
        Constraint::Length(3),
    ])
    .areas(f.area());
    app.fw_area = fw_area;
    app.ports_area = ports_area;

    // Detected firewalls
    let items: Vec<ListItem> = app
        .entries
        .iter()
        .map(|e| {
            let status = if !e.installed {
                Span::styled("  not installed", Style::default().fg(Color::DarkGray))
            } else {
                let color = if e.active == Active::On {
                    Color::Green
                } else {
                    Color::Red
                };
                Span::styled(
                    format!("  {}", e.active.label()),
                    Style::default().fg(color),
                )
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<12}", e.fw.name()),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                status,
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Detected firewalls"),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));
    f.render_stateful_widget(list, fw_area, &mut app.fw_state);

    // Ports of the selected firewall
    let arrow = |col: usize| {
        if app.sort_col == col {
            if app.sort_asc {
                " ▲"
            } else {
                " ▼"
            }
        } else {
            ""
        }
    };
    let header = Row::new([
        format!("Port{}", arrow(0)),
        format!("Proto{}", arrow(1)),
        format!("State{}", arrow(2)),
        format!("Source{}", arrow(3)),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .ports
        .iter()
        .map(|p| {
            let state_style = if p.state == "OPEN" || p.state == "ALLOW" {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Yellow)
            };
            Row::new([
                Cell::from(p.port.clone()),
                Cell::from(p.proto.clone()),
                Cell::from(p.state.clone()).style(state_style),
                Cell::from(p.source.clone()),
            ])
        })
        .collect();
    let title = app
        .selected()
        .map(|e| e.fw.name().to_string())
        .unwrap_or_default();
    let filter_tag = if app.filter.is_empty() {
        String::new()
    } else {
        format!("   filter: {}", app.filter)
    };
    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("Ports — {title}{filter_tag}")),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray));
    f.render_stateful_widget(table, ports_area, &mut app.table_state);

    // Help + message
    let help1 = Line::from(vec![
        Span::styled("↑/↓ firewall", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("Tab ports", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("1-4 sort col", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("s order", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("/ search", Style::default().fg(Color::Cyan)),
    ]);
    let help2 = Line::from(vec![
        Span::styled("o open port", Style::default().fg(Color::Green)),
        Span::raw("  "),
        Span::styled("x close port", Style::default().fg(Color::Red)),
        Span::raw("  "),
        Span::styled("e enable fw", Style::default().fg(Color::Green)),
        Span::raw("  "),
        Span::styled("d disable fw", Style::default().fg(Color::Red)),
        Span::raw("  "),
        Span::styled("r rescan", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("q quit", Style::default().fg(Color::Cyan)),
    ]);
    let note = app
        .selected()
        .filter(|e| e.installed)
        .map(|e| e.fw.note())
        .unwrap_or("");
    let note_span = if note.is_empty() {
        Span::raw("")
    } else {
        Span::styled(format!(" {note} ·"), Style::default().fg(Color::DarkGray))
    };
    let msg = Line::from(vec![Span::raw(app.message.clone()), note_span]);
    f.render_widget(Paragraph::new(vec![msg, help1, help2]), help_area);

    // Port input / search popup
    if let Some(input) = &app.input {
        let area = centered_rect(40, 7, f.area());
        let (title, prompt) = if input.search {
            ("Search ports (live)", "Type to filter the port list:")
        } else {
            (
                "Open port",
                "Enter port to OPEN (e.g. 8080 or 5000-5010):",
            )
        };
        let mut text = vec![
            Line::from(prompt),
            Line::from(Span::styled(
                format!("> {}_", input.text),
                Style::default().add_modifier(Modifier::BOLD),
            )),
        ];
        if input.search {
            text.push(Line::from("Enter apply & close · Esc clear filter"));
        } else {
            text.push(Line::from(vec![
                Span::raw("Protocol: "),
                Span::styled(
                    "[tcp]",
                    Style::default().fg(if input.proto_idx == 0 {
                        Color::Green
                    } else {
                        Color::DarkGray
                    }),
                ),
                Span::raw(" "),
                Span::styled(
                    "[udp]",
                    Style::default().fg(if input.proto_idx == 1 {
                        Color::Green
                    } else {
                        Color::DarkGray
                    }),
                ),
                Span::raw("  (Tab to switch)"),
            ]));
            text.push(Line::from("Enter to confirm · Esc to cancel"));
        }
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(title)),
            area,
        );
    }
}

fn centered_rect(w: u16, h: u16, area: Rect) -> Rect {
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w.min(area.width), h.min(area.height))
}

fn main() -> std::io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();
    let res = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    res
}

fn run_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> std::io::Result<()> {
    loop {
        terminal.draw(|f| ui(f, app))?;
        match event::read()? {
            Event::Key(key) => {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if let Some(input) = app.input.as_mut() {
                    if input.search {
                        match key.code {
                            KeyCode::Esc => {
                                app.input = None;
                                app.filter.clear();
                                app.apply_view();
                            }
                            KeyCode::Enter => app.submit_input(),
                            KeyCode::Backspace => {
                                input.text.pop();
                                app.filter = input.text.clone();
                                app.apply_view();
                            }
                            KeyCode::Char(c) => {
                                if key.modifiers.contains(KeyModifiers::CONTROL) && c == 'c' {
                                    app.should_quit = true;
                                } else {
                                    input.text.push(c);
                                    app.filter = input.text.clone();
                                    app.apply_view();
                                }
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Esc => app.input = None,
                            KeyCode::Tab => input.proto_idx = 1 - input.proto_idx,
                            KeyCode::Enter => app.submit_input(),
                            KeyCode::Backspace => {
                                input.text.pop();
                            }
                            KeyCode::Char(c) => {
                                if key.modifiers.contains(KeyModifiers::CONTROL) && c == 'c' {
                                    app.should_quit = true;
                                } else {
                                    input.text.push(c);
                                }
                            }
                            _ => {}
                        }
                    }
                } else {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') => app.should_quit = true,
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            app.should_quit = true
                        }
                        KeyCode::Down | KeyCode::Char('j') => app.move_fw(1),
                        KeyCode::Up | KeyCode::Char('k') => app.move_fw(-1),
                        KeyCode::Tab | KeyCode::Char('J') => app.move_port(1),
                        KeyCode::BackTab | KeyCode::Char('K') => app.move_port(-1),
                        KeyCode::Char('1') => {
                            app.sort_col = 0;
                            app.apply_view();
                        }
                        KeyCode::Char('2') => {
                            app.sort_col = 1;
                            app.apply_view();
                        }
                        KeyCode::Char('3') => {
                            app.sort_col = 2;
                            app.apply_view();
                        }
                        KeyCode::Char('4') => {
                            app.sort_col = 3;
                            app.apply_view();
                        }
                        KeyCode::Char('s') | KeyCode::Char('S') => {
                            app.sort_asc = !app.sort_asc;
                            app.apply_view();
                        }
                        KeyCode::Char('/') => {
                            app.input = Some(InputPopup {
                                text: app.filter.clone(),
                                proto_idx: 0,
                                search: true,
                            });
                        }
                        KeyCode::Char('r') | KeyCode::Char('R') => {
                            app.message = "Rescanned.".into();
                            app.refresh();
                        }
                        KeyCode::Char('o') | KeyCode::Char('O') => {
                            if app
                                .selected()
                                .map(|e| e.installed && e.active == Active::On)
                                == Some(true)
                            {
                                app.input = Some(InputPopup {
                                    text: String::new(),
                                    proto_idx: 0,
                                    search: false,
                                });
                            } else {
                                app.message =
                                    "This firewall is not running — cannot open ports.".into();
                            }
                        }
                        KeyCode::Char('x') | KeyCode::Char('X') => app.toggle_selected(false),
                        KeyCode::Char('e') | KeyCode::Char('E') => app.set_enabled(true),
                        KeyCode::Char('d') | KeyCode::Char('D') => app.set_enabled(false),
                        _ => {}
                    }
                }
                if app.should_quit {
                    return Ok(());
                }
            }
            Event::Mouse(m) => app.on_mouse(m),
            _ => {}
        }
    }
}
