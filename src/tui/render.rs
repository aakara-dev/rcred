use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::app::{App, Form, LEADER, Popup, Row, RowKind, Scope, filled, is_pointer, one_line};
use super::edit::TextEdit;
use super::theme::pal;
use crate::health::{self, Issue};
use crate::kinds;
use crate::search;
use crate::vault::{Field, Item};

const DOTS: &str = "••••••••••••";

/// Pads or truncates to exactly `w` characters.
fn fit(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n <= w {
        format!("{s}{}", " ".repeat(w - n))
    } else if w == 0 {
        String::new()
    } else {
        s.chars().take(w - 1).chain(['…']).collect()
    }
}

fn fg(c: Color) -> Style {
    Style::new().fg(c)
}
fn muted(s: impl Into<String>) -> Span<'static> {
    Span::styled(s.into(), fg(pal().muted))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 3,
        width: w,
        height: h,
    }
}

fn boxed(f: &mut Frame, area: Rect, title: &str, bottom: &str, lines: Vec<Line>) {
    f.render_widget(Clear, area);
    let mut b = Block::bordered()
        .border_style(fg(pal().accent))
        .title(format!(" {title} "));
    if !bottom.is_empty() {
        b = b.title_bottom(format!(" {bottom} "));
    }
    f.render_widget(Paragraph::new(lines).style(fg(pal().text)).block(b), area);
}

/// An input with its cursor; `mask` hides the text but not its length.
fn input(e: &TextEdit, mask: bool, active: bool) -> Vec<Span<'static>> {
    let (a, b) = e.split();
    let show = |s: &str| {
        if mask {
            "•".repeat(s.chars().count())
        } else {
            one_line(s)
        }
    };
    let mut v = vec![Span::raw(show(a))];
    if active {
        v.push(Span::styled("█", fg(pal().accent)));
    }
    v.push(Span::raw(show(b)));
    v
}

impl App {
    pub fn render(&mut self, f: &mut Frame) {
        if self.locked {
            return self.render_lock(f);
        }
        let [body, bar] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(f.area());
        self.page_rows = body.height.saturating_sub(1) as usize;
        self.preview_shown = false;
        if self.detail.is_some() {
            self.render_detail(f, body);
        } else {
            let side = if body.width >= 80 { 22 } else { 0 };
            let [left, rest] =
                Layout::horizontal([Constraint::Length(side), Constraint::Min(1)]).areas(body);
            if side > 0 {
                self.render_sidebar(f, left);
            }
            if self.preview && body.width >= 110 {
                self.preview_shown = true;
                let [list, pane] =
                    Layout::horizontal([Constraint::Percentage(54), Constraint::Min(10)])
                        .areas(rest);
                self.render_list(f, list);
                self.render_preview(f, pane);
            } else {
                self.render_list(f, rest);
            }
        }
        self.render_bar(f, bar);
        self.render_popup(f, body);
    }

    fn render_lock(&self, f: &mut Frame) {
        let mut lines = vec![Line::raw("")];
        match &self.password {
            Some(p) => {
                let mut l = vec![Span::styled("  master password  ", fg(pal().accent))];
                l.extend(input(p, true, true));
                lines.push(Line::from(l));
            }
            None => lines.push(Line::raw("  press any key to unlock")),
        }
        lines.push(match &self.lock_error {
            Some(e) => Line::styled(format!("  {}", one_line(e)), fg(pal().error)),
            None => Line::raw(""),
        });
        boxed(
            f,
            centered(f.area(), 60, 5),
            "rcred · locked",
            "ctrl+c quit",
            lines,
        );
    }

    fn render_sidebar(&self, f: &mut Frame, area: Rect) {
        let mut lines = vec![Line::raw("")];
        for (s, n) in self.scopes() {
            if s == Scope::Expiring {
                lines.push(Line::raw(""));
            }
            let on = s == self.scope;
            let style = if on {
                fg(pal().accent)
                    .bg(pal().sel_bg)
                    .add_modifier(Modifier::BOLD)
            } else if s == Scope::Health && n > 0 {
                fg(pal().error)
            } else if s == Scope::Expiring && n > 0 {
                fg(pal().warn)
            } else {
                fg(pal().text)
            };
            lines.push(Line::from(vec![
                Span::styled(format!(" {}{n:>4} ", fit(s.label(), 15)), style),
                muted("│"),
            ]));
        }
        while lines.len() < area.height as usize {
            lines.push(Line::raw(""));
        }
        for l in &mut lines {
            if l.width() == 0 {
                *l = Line::from(vec![Span::raw(" ".repeat(21)), muted("│")]);
            }
        }
        f.render_widget(Paragraph::new(lines), area);
    }

    fn expiry(&self, i: &Item) -> Span<'static> {
        match health::days_left(i, self.today) {
            Some(d) if d < 0 => Span::styled("expired", fg(pal().error)),
            Some(d) if d <= self.cfg.expiry_days => {
                Span::styled(format!("{d:>6}d"), fg(pal().warn))
            }
            Some(d) => muted(format!("{d:>6}d")),
            None => Span::raw("       "),
        }
    }

    fn render_list(&mut self, f: &mut Frame, area: Rect) {
        let [head, rows] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
        let vis = self.visible();
        let h = rows.height as usize;
        let mut offset = self.offset.min(vis.len().saturating_sub(h));
        if self.cursor < offset {
            offset = self.cursor;
        } else if h > 0 && self.cursor >= offset + h {
            offset = self.cursor + 1 - h;
        }
        let mut title = vec![
            Span::styled(
                format!(" {} ", self.scope.label()),
                fg(pal().accent).add_modifier(Modifier::BOLD),
            ),
            muted(format!("({})", vis.len())),
        ];
        if self.filtering || !self.filter.is_empty() {
            title.push(Span::styled("  /", fg(pal().accent)));
            title.extend(input(&self.filter, false, self.filtering));
        }
        f.render_widget(Paragraph::new(Line::from(title)), head);

        let mut lines = Vec::new();
        let w = rows.width as usize;
        let user_w = if w >= 70 { 20 } else { 0 };
        for (n, i) in vis.iter().enumerate().skip(offset).take(h) {
            let sel = n == self.cursor;
            let serious = self
                .health
                .get(&i.id)
                .is_some_and(|v| v.iter().any(Issue::is_serious));
            let path_w = w.saturating_sub(14 + user_w);
            let user = i
                .username()
                .map(|u| one_line(u.value.expose()))
                .unwrap_or_default();
            let mut l = Line::from(vec![
                Span::styled(if sel { "▌" } else { " " }, fg(pal().accent)),
                Span::styled(format!("{} ", kinds::get(&i.kind).icon), fg(pal().accent2)),
                Span::styled(
                    fit(&i.path, path_w),
                    if sel {
                        fg(pal().text).add_modifier(Modifier::BOLD)
                    } else {
                        fg(pal().text)
                    },
                ),
                muted(format!(" {}", fit(&user, user_w))),
                Span::styled(if serious { "! " } else { "  " }, fg(pal().error)),
                self.expiry(i),
            ]);
            if sel {
                l = l.style(Style::new().bg(pal().sel_bg));
            }
            lines.push(l);
        }
        if lines.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::from(muted(if self.items.is_empty() {
                "  nothing here yet · press n to add your first credential"
            } else {
                "  no matches · esc clears"
            })));
        }
        f.render_widget(Paragraph::new(lines), rows);
        self.offset = offset;
    }

    fn value_lines(&self, i: &Item, fl: &Field) -> Vec<Line<'static>> {
        if !fl.secret {
            return vec![Line::styled(one_line(fl.value.expose()), fg(pal().text))];
        }
        if !self.is_revealed(i, &fl.name) {
            let mut l = vec![muted(DOTS)];
            if is_pointer(&fl.value) {
                l.push(muted("  (Key Vault pointer)"));
            }
            return vec![Line::from(l)];
        }
        if i.value("encoding") == Some("base64") && fl.name == "content" {
            return vec![Line::from(muted("binary file · x writes it to disk"))];
        }
        fl.value
            .expose()
            .lines()
            .map(|l| Line::styled(one_line(l), fg(pal().warn)))
            .collect()
    }

    /// Everything about an item. `cursor` marks the chosen field.
    fn item_lines(&self, i: &Item, cursor: Option<usize>) -> Vec<Line<'static>> {
        let k = kinds::get(&i.kind);
        let mut out = vec![
            Line::from(vec![
                Span::styled(format!(" {} ", k.icon), fg(pal().accent2)),
                Span::styled(i.path.clone(), fg(pal().text).add_modifier(Modifier::BOLD)),
            ]),
            Line::raw(""),
        ];
        let label = |s: &str| muted(fit(s, 16));
        out.push(Line::from(vec![
            Span::raw("  "),
            label("kind"),
            Span::raw(k.label),
        ]));
        for (n, fl) in filled(i).into_iter().enumerate() {
            let on = cursor == Some(n);
            for (row, mut l) in self.value_lines(i, fl).into_iter().enumerate() {
                let head = if row == 0 {
                    one_line(&fl.name)
                } else {
                    String::new()
                };
                let mark = Span::styled(if on { "▌ " } else { "  " }, fg(pal().accent));
                let name = if on {
                    Span::styled(
                        fit(&head, 16),
                        fg(pal().accent).add_modifier(Modifier::BOLD),
                    )
                } else {
                    label(&head)
                };
                l.spans.insert(0, name);
                l.spans.insert(0, mark);
                if cursor.is_some()
                    && row == 0
                    && let Some(e) = kinds::env_name(i, fl)
                {
                    l.push_span(muted(format!("   ${}", one_line(&e))));
                }
                out.push(l);
            }
        }
        if let Some(e) = &i.expires {
            out.push(Line::from(vec![
                Span::raw("  "),
                label("expires"),
                Span::raw(format!("{e}  ")),
                Span::styled(
                    self.expiry(i).content.trim().to_owned(),
                    self.expiry(i).style,
                ),
            ]));
        }
        for (name, v) in [("tags", &i.tags), ("aliases", &i.aliases)] {
            if !v.is_empty() {
                out.push(Line::from(vec![
                    Span::raw("  "),
                    label(name),
                    Span::raw(one_line(&v.join(", "))),
                ]));
            }
        }
        out.push(Line::from(vec![
            Span::raw("  "),
            label("updated"),
            muted(crate::date::format_days(i.updated.div_euclid(86400))),
        ]));
        if !i.history.is_empty() {
            out.push(Line::from(vec![
                Span::raw("  "),
                label("old values"),
                muted(format!("{} · f copies one", i.history.len())),
            ]));
        }
        if let Some(v) = self.health.get(&i.id) {
            out.push(Line::raw(""));
            for issue in v {
                let c = if issue.is_serious() {
                    pal().error
                } else {
                    pal().warn
                };
                out.push(Line::styled(format!("  ! {issue}"), fg(c)));
            }
        }
        if !i.notes.is_empty() {
            out.push(Line::raw(""));
            out.extend(
                i.notes
                    .expose()
                    .lines()
                    .map(|l| Line::raw(format!("  {}", one_line(l)))),
            );
        }
        out
    }

    fn render_preview(&self, f: &mut Frame, area: Rect) {
        let [sep, pane] =
            Layout::horizontal([Constraint::Length(1), Constraint::Min(1)]).areas(area);
        let bar: Vec<Line> = (0..sep.height).map(|_| Line::from(muted("│"))).collect();
        f.render_widget(Paragraph::new(bar), sep);
        if let Some(i) = self.selected() {
            f.render_widget(
                Paragraph::new(self.item_lines(i, None)).wrap(Wrap { trim: false }),
                pane,
            );
        }
    }

    fn render_detail(&mut self, f: &mut Frame, area: Rect) {
        let Some(i) = self.selected() else { return };
        let cursor = self.detail.as_ref().map_or(0, |d| d.cursor);
        let lines = self.item_lines(i, Some(cursor));
        // Keeps the chosen field on screen when a long secret is shown.
        let at = lines
            .iter()
            .position(|l| l.spans.first().is_some_and(|s| s.content == "▌ "))
            .unwrap_or(0);
        let scroll = (at + 2).saturating_sub(area.height as usize) as u16;
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((scroll, 0)),
            area,
        );
        if let Some(d) = &mut self.detail {
            d.scroll = scroll;
        }
    }

    fn render_bar(&self, f: &mut Frame, area: Rect) {
        let mut left = vec![Span::styled(
            " rcred ",
            fg(pal().bar_bg)
                .bg(pal().accent)
                .add_modifier(Modifier::BOLD),
        )];
        if !self.cfg.project.is_empty() {
            left.push(Span::styled(
                format!(" {} ", self.cfg.project),
                fg(pal().accent2).add_modifier(Modifier::BOLD),
            ));
        }
        left.push(muted(format!(" {}", self.scope.label())));
        if let (Some(_), Some(i)) = (&self.detail, self.selected()) {
            left.push(muted(format!(" › {}", i.path)));
        }
        if self.problems > 0 {
            left.push(Span::styled(
                format!("  {} unreadable, see rcred doctor", self.problems),
                fg(pal().error),
            ));
        }
        let secs =
            |t: &std::time::Instant| t.saturating_duration_since(self.now).as_secs_f32().ceil();
        let right = if let Some(t) = &self.toast {
            Span::styled(
                format!("{} ", one_line(&t.text)),
                fg(if t.err { pal().error } else { pal().success }),
            )
        } else if let Some(r) = &self.reveal {
            let copied = match &self.clip {
                Some((what, _)) => format!("copied {} · ", one_line(what)),
                None => String::new(),
            };
            Span::styled(
                format!("{copied}hides in {}s · s hide ", secs(&r.until)),
                fg(pal().warn),
            )
        } else if let Some(b) = self.busy {
            Span::styled(format!("{b}… "), fg(pal().info))
        } else if let Some((what, t)) = &self.clip {
            let what = one_line(what);
            Span::styled(
                if self.cfg.clipboard_seconds == 0 {
                    format!("copied {what} ")
                } else {
                    format!("copied {what} · clears in {}s ", secs(t))
                },
                fg(pal().success),
            )
        } else if self.selected().is_some() {
            muted("y copy · Y user · f field · s show · e edit · ? keys ")
        } else {
            muted("n new · space menu · ? keys ")
        };
        let used = left.iter().map(Span::width).sum::<usize>();
        let room = (area.width as usize).saturating_sub(used + 1);
        let text = right.content.to_string();
        let text = if text.chars().count() > room {
            fit(&text, room)
        } else {
            text
        };
        left.push(Span::raw(" ".repeat(
            (area.width as usize).saturating_sub(used + text.chars().count()),
        )));
        left.push(Span::styled(text, right.style));
        f.render_widget(
            Paragraph::new(Line::from(left)).style(Style::new().bg(pal().bar_bg)),
            area,
        );
    }

    fn render_popup(&self, f: &mut Frame, body: Rect) {
        let Some(p) = &self.popup else { return };
        let row = |sel: bool, label: String, detail: String| {
            let st = if sel {
                fg(pal().text).bg(pal().sel_bg).add_modifier(Modifier::BOLD)
            } else {
                fg(pal().text)
            };
            Line::from(vec![
                Span::styled(format!(" {label} "), st),
                muted(format!(" {detail}")),
            ])
        };
        match p {
            Popup::Help => {
                let lines: Vec<Line> = HELP
                    .iter()
                    .map(|(k, d)| {
                        Line::from(vec![
                            Span::styled(format!(" {}", fit(k, 24)), fg(pal().accent)),
                            Span::raw(*d),
                        ])
                    })
                    .collect();
                boxed(
                    f,
                    centered(body, 84, HELP.len() as u16 + 2),
                    "keys",
                    "any key closes",
                    lines,
                );
            }
            Popup::Leader => {
                let lines: Vec<Line> = LEADER
                    .iter()
                    .map(|(k, d, _)| {
                        Line::from(vec![
                            Span::styled(format!(" {k}  "), fg(pal().accent)),
                            Span::raw(*d),
                        ])
                    })
                    .collect();
                boxed(
                    f,
                    centered(body, 40, LEADER.len() as u16 + 2),
                    "space",
                    "",
                    lines,
                );
            }
            Popup::Command(e) => {
                let area = Rect {
                    x: body.x,
                    y: body.bottom().saturating_sub(3),
                    width: body.width.min(90),
                    height: 3.min(body.height),
                };
                let mut l = vec![Span::styled(":", fg(pal().accent))];
                l.extend(input(e, false, true));
                boxed(
                    f,
                    area,
                    "command",
                    "web api databricks database … · project expiring health new sync undo theme lock q",
                    vec![Line::from(l)],
                );
            }
            Popup::Search { edit, cursor } => {
                let area = centered(body, 90, 20);
                let room = (area.height as usize).saturating_sub(4).max(1);
                let hits = search::rank(&self.items, edit.text());
                let from = (cursor + 1).saturating_sub(room);
                let mut l = vec![Span::styled(" › ", fg(pal().accent))];
                l.extend(input(edit, false, true));
                let mut lines = vec![Line::from(l), Line::raw("")];
                for (n, i) in hits.iter().enumerate().skip(from).take(room) {
                    let k = kinds::get(&i.kind);
                    let user = i
                        .username()
                        .map(|u| one_line(u.value.expose()))
                        .unwrap_or_default();
                    lines.push(row(n == *cursor, format!("{} {}", k.icon, i.path), user));
                }
                if hits.is_empty() {
                    lines.push(Line::from(muted(" no matches")));
                }
                boxed(
                    f,
                    area,
                    "search",
                    "name, alias, tag, user … · enter select · esc",
                    lines,
                );
            }
            Popup::Pick {
                title,
                rows,
                cursor,
            } => {
                let area = centered(body, 70, rows.len() as u16 + 2);
                let room = (area.height as usize).saturating_sub(2).max(1);
                let from = (cursor + 1).saturating_sub(room);
                let lines = rows
                    .iter()
                    .enumerate()
                    .skip(from)
                    .take(room)
                    .map(|(n, r)| row(n == *cursor, one_line(&r.label), r.detail.clone()))
                    .collect();
                boxed(f, area, title, "j/k move · enter choose · esc", lines);
            }
            Popup::Confirm { text, .. } => {
                let area = centered(body, 70, 5);
                f.render_widget(Clear, area);
                f.render_widget(
                    Paragraph::new(text.clone())
                        .style(fg(pal().text))
                        .wrap(Wrap { trim: true })
                        .block(
                            Block::bordered()
                                .border_style(fg(pal().error))
                                .title(" confirm ")
                                .title_bottom(" y yes · n no "),
                        ),
                    area,
                );
            }
            Popup::Input {
                title,
                hint,
                edit,
                masked,
                ..
            } => {
                let mut l = vec![Span::styled(" › ", fg(pal().accent))];
                l.extend(input(edit, *masked, true));
                if edit.is_empty() {
                    l.push(muted(format!(" {hint}")));
                }
                boxed(
                    f,
                    centered(body, 80, 3),
                    title,
                    "enter save · esc cancel",
                    vec![Line::from(l)],
                );
            }
            Popup::Form(form) => render_form(f, body, form),
        }
    }
}

fn form_row(r: &Row, on: bool) -> Vec<Line<'static>> {
    let secret = matches!(r.kind, RowKind::Field { secret: true, .. });
    let name = if on {
        Span::styled(
            format!(" {}", fit(&r.label(), 17)),
            fg(pal().accent).add_modifier(Modifier::BOLD),
        )
    } else {
        muted(format!(" {}", fit(&r.label(), 17)))
    };
    let mut lines = vec![];
    if r.edit.multiline && (!secret || r.shown) && !r.edit.is_empty() {
        let (a, b) = r.edit.split();
        let mut rows: Vec<Vec<Span>> = a
            .split('\n')
            .map(|s| vec![Span::raw(one_line(s))])
            .collect();
        let mut after = b.split('\n');
        if let Some(last) = rows.last_mut() {
            if on {
                last.push(Span::styled("█", fg(pal().accent)));
            }
            last.push(Span::raw(one_line(after.next().unwrap_or(""))));
        }
        rows.extend(after.map(|s| vec![Span::raw(one_line(s))]));
        for (n, mut v) in rows.into_iter().enumerate() {
            v.insert(
                0,
                if n == 0 {
                    name.clone()
                } else {
                    Span::raw(" ".repeat(18))
                },
            );
            lines.push(Line::from(v));
        }
        return lines;
    }
    let mut v = vec![name];
    v.extend(input(&r.edit, secret && !r.shown, on));
    if r.edit.is_empty() {
        v.push(muted(format!(" {}", r.hint())));
    }
    lines.push(Line::from(v));
    lines
}

fn render_form(f: &mut Frame, body: Rect, form: &Form) {
    let mut lines = Vec::new();
    let mut at = 0;
    for (n, r) in form.rows.iter().enumerate() {
        let l = form_row(r, n == form.cur && form.adding.is_none());
        if n == form.cur {
            // Follow the cursor inside long notes too.
            let (before, _) = r.edit.split();
            at = lines.len() + before.matches('\n').count().min(l.len().saturating_sub(1));
        }
        lines.extend(l);
    }
    let area = centered(body, 96, lines.len() as u16 + 4);
    let room = (area.height as usize).saturating_sub(4);
    let from = (at + 1).saturating_sub(room);
    let mut shown: Vec<Line> = lines.into_iter().skip(from).take(room).collect();
    shown.push(Line::raw(""));
    shown.push(match (&form.adding, &form.error) {
        (Some(e), _) => {
            let mut v = vec![Span::styled(" new field: ", fg(pal().accent))];
            v.extend(input(e, false, true));
            v.push(muted("  end with * to keep it secret"));
            Line::from(v)
        }
        (None, Some(e)) => Line::styled(format!(" {}", one_line(e)), fg(pal().error)),
        (None, None) if form.saving => Line::from(muted(" saving…")),
        _ => Line::raw(""),
    });
    boxed(
        f,
        area,
        &form.title,
        "tab next · ctrl+g generate · ctrl+r show · ctrl+n add field · ctrl+s save · esc",
        shown,
    );
}

const HELP: &[(&str, &str)] = &[
    ("y / Y", "copy the secret / the username"),
    ("f", "copy any field, or an old value"),
    ("s", "show or hide the secret"),
    ("enter / l", "details; j/k pick a field, then y or s"),
    ("esc / h / q", "back (q quits at the top)"),
    ("n  e  R", "new · edit · rotate the secret"),
    ("D / u", "delete (asks first) / undo the last change"),
    ("o", "open the URL"),
    ("x / L", "write a stored file to disk / load an SSH key"),
    ("/", "filter this list"),
    ("ctrl+k", "search everything"),
    ("tab / shift+tab", "next / previous category"),
    ("j k  gg G  ctrl+d/u", "move"),
    ("P", "switch project (k9s-style; remembered)"),
    ("p", "preview pane (110+ columns)"),
    ("S / ctrl+r", "sync / reload"),
    ("space  :", "menu · command line"),
    ("ctrl+l", "lock now"),
    ("ctrl+c", "quit"),
];
