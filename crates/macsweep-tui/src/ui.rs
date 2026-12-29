use crate::app::{ActiveTab, App, ModalState};
use macsweep_core::format::{fmt_iec, fmt_si};
use macsweep_core::model::{ActionKind, SafetyTier};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, Paragraph, Tabs, Wrap};
use ratatui::Frame;

pub fn render(f: &mut Frame, app: &mut App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header + tabs
            Constraint::Min(8),    // body
            Constraint::Length(3), // footer / progress
        ])
        .split(f.area());

    render_header(f, app, root[0]);

    match app.tab {
        ActiveTab::Audit => render_audit_tab(f, app, root[1]),
        ActiveTab::Tree => render_tree_tab(f, app, root[1]),
    }

    render_footer(f, app, root[2]);

    if !matches!(app.modal, ModalState::None) {
        render_modal(f, app);
    }
}

fn render_header(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(20)])
        .split(area);

    let titles = vec!["1 Audit & Clean", "2 Storage Tree"];
    let tab_idx = match app.tab {
        ActiveTab::Audit => 0,
        ActiveTab::Tree => 1,
    };
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(" macsweep "))
        .select(tab_idx)
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    let apfs_text = if let Some(a) = &app.apfs {
        let pct = if a.size_bytes > 0 {
            (a.in_use_bytes as f64 / a.size_bytes as f64) * 100.0
        } else {
            0.0
        };
        format!(
            "{}: {} / {} used ({:.1}%)  |  {} free ({})",
            a.container_ref,
            fmt_si(a.in_use_bytes),
            fmt_si(a.size_bytes),
            pct,
            fmt_si(a.free_bytes),
            fmt_iec(a.free_bytes)
        )
    } else {
        "Scanning APFS...".to_string()
    };

    let mode_span = if app.use_trash {
        Span::styled(
            " TRASH ",
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " PERMANENT ",
            Style::default().bg(Color::DarkGray).fg(Color::White),
        )
    };

    let sel_bytes = app.selected_bytes();
    let sel_count = app.selected_ids.len();
    let sel_span = if sel_count > 0 {
        Span::styled(
            format!("  Selected: {sel_count} ({})", fmt_si(sel_bytes)),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let info = Paragraph::new(Line::from(vec![
        Span::raw(format!(" {apfs_text}  ")),
        mode_span,
        sel_span,
    ]))
    .block(Block::default().borders(Borders::ALL).title(" Disk "));
    f.render_widget(info, chunks[1]);
}

fn render_audit_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let items: Vec<ListItem> = app
        .visible_findings()
        .into_iter()
        .map(|item| {
            let is_manual = matches!(item.action, ActionKind::ManualGuidance { .. });
            let checked = app.selected_ids.contains(&item.id);
            let box_str = if is_manual {
                "[ ]"
            } else if checked {
                "[x]"
            } else {
                "[ ]"
            };
            let tier_color = tier_color(item.tier);
            let blocked = item.warnings.iter().any(|w| w.blocks_auto);
            let warn_badge = if blocked {
                Span::styled(
                    " !BLK",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            } else if !item.warnings.is_empty() {
                Span::styled(" !WRN", Style::default().fg(Color::Yellow))
            } else {
                Span::raw("")
            };

            let size_str = if item.allocated_bytes > 0 {
                format!("{:>8}", fmt_si(item.allocated_bytes))
            } else {
                "  native".to_string()
            };

            let line = Line::from(vec![
                Span::styled(
                    format!("{box_str} "),
                    if is_manual {
                        Style::default().fg(Color::DarkGray)
                    } else if checked {
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                ),
                Span::styled(
                    size_str,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" {:<11} ", item.tier.as_str()),
                    Style::default().fg(tier_color),
                ),
                Span::raw(item.title.clone()),
                warn_badge,
            ]);
            ListItem::new(line)
        })
        .collect();

    let title = format!(
        " Findings [filter: {}] {} ",
        app.tier_filter.label(),
        if app.busy_audit { "(scanning...)" } else { "" }
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(35, 50, 70))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    f.render_stateful_widget(list, panes[0], &mut app.audit_list_state);

    // Details pane
    let mut lines = Vec::new();
    if let Some(fnd) = app.current_finding() {
        lines.push(Line::from(vec![
            Span::styled("Title: ", Style::default().fg(Color::DarkGray)),
            Span::styled(&fnd.title, Style::default().add_modifier(Modifier::BOLD)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Tier:  ", Style::default().fg(Color::DarkGray)),
            Span::styled(fnd.tier.label(), Style::default().fg(tier_color(fnd.tier))),
            Span::raw(format!("   Rule: {}", fnd.rule_id)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Size:  ", Style::default().fg(Color::DarkGray)),
            Span::raw(format!(
                "{}  ({} files)",
                fmt_si(fnd.allocated_bytes),
                fnd.file_count
            )),
        ]));
        if let Some(p) = &fnd.path {
            lines.push(Line::from(vec![
                Span::styled("Path:  ", Style::default().fg(Color::DarkGray)),
                Span::raw(p.display().to_string()),
            ]));
        }
        let act = if app.use_trash
            && matches!(
                fnd.action,
                ActionKind::RemoveDir | ActionKind::RemoveChildren
            ) {
            "move to Trash".to_string()
        } else {
            fnd.action.describe()
        };
        lines.push(Line::from(vec![
            Span::styled("Action:", Style::default().fg(Color::DarkGray)),
            Span::raw(format!(" {act}")),
        ]));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Why:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(fnd.reason.clone()));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "After removal:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(fnd.regeneration_note.clone()));

        if !fnd.warnings.is_empty() {
            lines.push(Line::from(""));
            for w in &fnd.warnings {
                let (tag, col) = if w.blocks_auto {
                    ("[BLOCKED]", Color::Red)
                } else {
                    ("[WARN]", Color::Yellow)
                };
                lines.push(Line::from(vec![
                    Span::styled(tag, Style::default().fg(col).add_modifier(Modifier::BOLD)),
                    Span::raw(format!(" {}", w.message)),
                ]));
            }
        }
    } else {
        lines.push(Line::from(if app.busy_audit {
            "Evaluating macOS & developer rules..."
        } else {
            "No findings match the current filter."
        }));
    }

    let detail = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Details "))
        .wrap(Wrap { trim: true });
    f.render_widget(detail, panes[1]);
}

fn render_tree_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let max_bytes = app
        .tree_entries
        .first()
        .map(|e| e.allocated_bytes.max(1))
        .unwrap_or(1);

    let items: Vec<ListItem> = app
        .tree_entries
        .iter()
        .map(|e| {
            let ratio = e.allocated_bytes as f64 / max_bytes as f64;
            let bar_len = (ratio * 18.0).round() as usize;
            let bar = format!("{}{}", "█".repeat(bar_len), "░".repeat(18 - bar_len));
            let name = e
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| e.path.display().to_string());
            let suffix = if e.path.is_dir() { "/" } else { "" };
            let perm = if e.permission_errors > 0 {
                format!(" ({} denied)", e.permission_errors)
            } else {
                String::new()
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:>9} ", fmt_si(e.allocated_bytes)),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(bar, Style::default().fg(Color::Cyan)),
                Span::raw(format!(
                    "  {:>8} files  {}{}{}",
                    e.file_count, name, suffix, perm
                )),
            ]))
        })
        .collect();

    let title = format!(
        " {} {} {}",
        app.tree_path.display(),
        if app.busy_tree { "(scanning...)" } else { "" },
        if app.tree_perm_errors > 0 {
            format!("[{} denied]", app.tree_perm_errors)
        } else {
            String::new()
        }
    );

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(35, 50, 70))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    f.render_stateful_widget(list, area, &mut app.tree_list_state);
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    if app.busy_clean {
        let (done, total) = app.clean_progress;
        let ratio = if total > 0 {
            (done as f64 / total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gauge = Gauge::default()
            .block(Block::default().borders(Borders::ALL).title(" Cleaning "))
            .gauge_style(Style::default().fg(Color::Green).bg(Color::Black))
            .ratio(ratio)
            .label(app.status.clone());
        f.render_widget(gauge, area);
        return;
    }

    let keys = match app.tab {
        ActiveTab::Audit => {
            "j/k Move  Space Toggle  a Safe  w QuickWin  c Clear  f Filter  t Trash  x Clean  o Finder  r Rescan  Tab Tree  q Quit"
        }
        ActiveTab::Tree => {
            "j/k Move  Enter/l Open  h/Bksp Back  d Data  ~ Home  o Finder  r Rescan  Tab Audit  q Quit"
        }
    };

    let footer = Paragraph::new(vec![Line::from(Span::styled(
        format!(" {}", app.status),
        Style::default().fg(Color::Yellow),
    ))])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" {keys} ")),
    );
    f.render_widget(footer, area);
}

fn render_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(68, 55, f.area());
    f.render_widget(Clear, area);

    match &app.modal {
        ModalState::ConfirmClean => {
            let selected = app.selected_findings();
            let blocked = selected
                .iter()
                .filter(|x| x.warnings.iter().any(|w| w.blocks_auto))
                .count();
            let est = fmt_si(app.selected_bytes());
            let mode = if app.use_trash {
                "move to macOS Trash"
            } else {
                "permanently delete (native cmds run directly)"
            };
            let mut text = vec![
                Line::from(Span::styled(
                    format!("Execute cleanup on {} selected item(s)?", selected.len()),
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(format!("Estimated reclaimable: {est}")),
                Line::from(format!("Mode: {mode}")),
            ];
            if blocked > 0 {
                text.push(Line::from(Span::styled(
                    format!(
                        "{blocked} item(s) have [BLOCKED] warnings and will be skipped safely."
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
            text.push(Line::from(""));
            text.push(Line::from(
                "Press [Enter / y] to proceed or [Esc / n] to cancel.",
            ));

            let modal = Paragraph::new(text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Confirm Cleanup ")
                        .border_style(Style::default().fg(Color::Cyan)),
                )
                .alignment(Alignment::Left)
                .wrap(Wrap { trim: true });
            f.render_widget(modal, area);
        }
        ModalState::CleanSummary {
            ok,
            skipped,
            manual,
            errors,
            est_bytes,
            lines,
        } => {
            let mut body = vec![
                Line::from(Span::styled(
                    format!(
                        "Cleaned: {ok} (~{})  |  Blocked: {skipped}  |  Manual: {manual}  |  Errors: {errors}",
                        fmt_si(*est_bytes)
                    ),
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
            ];
            for l in lines.iter().take(12) {
                body.push(Line::from(l.clone()));
            }
            if lines.len() > 12 {
                body.push(Line::from(format!(
                    "... and {} more (see ~/.local/state/macsweep/history.jsonl)",
                    lines.len() - 12
                )));
            }
            body.push(Line::from(""));
            body.push(Line::from("Press [Enter / Esc] to close."));

            let modal = Paragraph::new(body)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Cleanup Summary ")
                        .border_style(Style::default().fg(Color::Green)),
                )
                .wrap(Wrap { trim: true });
            f.render_widget(modal, area);
        }
        ModalState::None => {}
    }
}

fn tier_color(tier: SafetyTier) -> Color {
    match tier {
        SafetyTier::QuickWin => Color::Green,
        SafetyTier::Regenerable => Color::Cyan,
        SafetyTier::Review => Color::Yellow,
        SafetyTier::System => Color::DarkGray,
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
