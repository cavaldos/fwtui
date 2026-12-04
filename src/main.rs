mod fw;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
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
    ports: Vec<Port>,
    table_state: TableState,
    message: String,
    input: Option<InputPopup>,
    should_quit: bool,
}

struct InputPopup {
    port: String,
    proto_idx: usize, // 0 = tcp, 1 = udp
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
        self.ports = self
            .selected()
            .and_then(|e| {
                if e.installed && e.active == Active::On {
                    e.fw.list_ports()
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if !self.ports.is_empty() && self.table_state.selected().is_none() {
            self.table_state.select(Some(0));
        }
        if self.ports.is_empty() {
            self.table_state.select(None);
        }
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

    fn submit_input(&mut self) {
        let Some(input) = self.input.take() else {
            return;
        };
        let port = input.port.trim().to_string();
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

// ---------- TUI ----------

fn ui(f: &mut Frame, app: &mut App) {
    let [fw_area, ports_area, help_area] = Layout::vertical([
        Constraint::Length(app.entries.len() as u16 + 2),
        Constraint::Min(6),
        Constraint::Length(1),
    ])
    .areas(f.area());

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
    let header = Row::new(["Port", "Proto", "State", "Source"])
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
            .title(format!("Ports — {title}")),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray));
    f.render_stateful_widget(table, ports_area, &mut app.table_state);

    // Help + message
    let help = Line::from(vec![
        Span::styled("↑/↓ select", Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled("o open port", Style::default().fg(Color::Green)),
        Span::raw("  "),
        Span::styled("x close port", Style::default().fg(Color::Red)),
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
    f.render_widget(Paragraph::new(vec![msg, help]), help_area);

    // Port input popup
    if let Some(input) = &app.input {
        let area = centered_rect(40, 7, f.area());
        let text = vec![
            Line::from("Enter port to OPEN (e.g. 8080 or 5000-5010):"),
            Line::from(Span::styled(
                format!("> {}_", input.port),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::raw("Protocol: "),
                Span::styled(
                    format!("[tcp]"),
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
            ]),
            Line::from("Enter to confirm · Esc to cancel"),
        ];
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(text).block(Block::default().borders(Borders::ALL).title("Open port")),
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
    execute!(stdout, EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();
    let res = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    res
}

fn run_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> std::io::Result<()> {
    loop {
        terminal.draw(|f| ui(f, app))?;
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if let Some(input) = app.input.as_mut() {
                match key.code {
                    KeyCode::Esc => app.input = None,
                    KeyCode::Tab => input.proto_idx = 1 - input.proto_idx,
                    KeyCode::Enter => app.submit_input(),
                    KeyCode::Backspace => {
                        input.port.pop();
                    }
                    KeyCode::Char(c) => {
                        if key.modifiers.contains(KeyModifiers::CONTROL) && c == 'c' {
                            app.should_quit = true;
                        } else {
                            input.port.push(c);
                        }
                    }
                    _ => {}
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
                                port: String::new(),
                                proto_idx: 0,
                            });
                        } else {
                            app.message = "This firewall is not running — cannot open ports.".into();
                        }
                    }
                    KeyCode::Char('x') | KeyCode::Char('X') => app.toggle_selected(false),
                    _ => {}
                }
            }
            if app.should_quit {
                return Ok(());
            }
        }
    }
}
