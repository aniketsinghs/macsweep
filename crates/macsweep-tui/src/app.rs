use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use macsweep_core::format::fmt_si;
use macsweep_core::model::{
    ActionKind, ActionResult, ApfsSummary, DirEntrySummary, Finding, SafetyTier,
};
use macsweep_core::{apfs, executor, history, scanner};
use macsweep_rules::RuleContext;
use ratatui::widgets::ListState;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Audit,
    Tree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierFilter {
    All,
    QuickWin,
    Regenerable,
    Review,
    System,
}

impl TierFilter {
    pub fn next(self) -> Self {
        match self {
            TierFilter::All => TierFilter::QuickWin,
            TierFilter::QuickWin => TierFilter::Regenerable,
            TierFilter::Regenerable => TierFilter::Review,
            TierFilter::Review => TierFilter::System,
            TierFilter::System => TierFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TierFilter::All => "All",
            TierFilter::QuickWin => "Quick Win",
            TierFilter::Regenerable => "Regenerable",
            TierFilter::Review => "Review",
            TierFilter::System => "System",
        }
    }

    pub fn matches(self, tier: SafetyTier) -> bool {
        match self {
            TierFilter::All => true,
            TierFilter::QuickWin => tier == SafetyTier::QuickWin,
            TierFilter::Regenerable => tier == SafetyTier::Regenerable,
            TierFilter::Review => tier == SafetyTier::Review,
            TierFilter::System => tier == SafetyTier::System,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalState {
    None,
    ConfirmClean,
    CleanSummary {
        ok: usize,
        skipped: usize,
        manual: usize,
        errors: usize,
        est_bytes: u64,
        lines: Vec<String>,
    },
}

pub enum WorkerMsg {
    AuditLoaded {
        apfs: Option<ApfsSummary>,
        findings: Vec<Finding>,
    },
    TreeLoaded {
        path: PathBuf,
        entries: Vec<DirEntrySummary>,
        perm_errors: usize,
        push_history: bool,
    },
    CleanProgress {
        done: usize,
        total: usize,
        title: String,
    },
    CleanFinished {
        results: Vec<ActionResult>,
        apfs: Option<ApfsSummary>,
        findings: Vec<Finding>,
    },
}

pub struct App {
    pub home: PathBuf,
    pub tab: ActiveTab,
    pub should_quit: bool,

    // Shared status
    pub apfs: Option<ApfsSummary>,
    pub status: String,
    pub busy_audit: bool,
    pub busy_tree: bool,
    pub busy_clean: bool,
    pub clean_progress: (usize, usize),
    pub use_trash: bool,
    pub modal: ModalState,

    // Audit tab state
    pub findings: Vec<Finding>,
    pub tier_filter: TierFilter,
    pub selected_ids: HashSet<String>,
    pub audit_list_state: ListState,

    // Tree tab state
    pub tree_path: PathBuf,
    pub tree_entries: Vec<DirEntrySummary>,
    pub tree_perm_errors: usize,
    pub tree_history: Vec<PathBuf>,
    pub tree_cache: HashMap<PathBuf, (Vec<DirEntrySummary>, usize)>,
    pub tree_list_state: ListState,

    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
}

impl App {
    pub fn new(home: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel();
        let mut audit_list_state = ListState::default();
        audit_list_state.select(Some(0));
        let mut tree_list_state = ListState::default();
        tree_list_state.select(Some(0));

        Self {
            tree_path: home.clone(),
            home,
            tab: ActiveTab::Audit,
            should_quit: false,
            apfs: None,
            status: "Starting initial scan...".to_string(),
            busy_audit: false,
            busy_tree: false,
            busy_clean: false,
            clean_progress: (0, 0),
            use_trash: false,
            modal: ModalState::None,
            findings: Vec::new(),
            tier_filter: TierFilter::All,
            selected_ids: HashSet::new(),
            audit_list_state,
            tree_entries: Vec::new(),
            tree_perm_errors: 0,
            tree_history: Vec::new(),
            tree_cache: HashMap::new(),
            tree_list_state,
            tx,
            rx,
        }
    }

    pub fn visible_findings(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| self.tier_filter.matches(f.tier))
            .collect()
    }

    pub fn current_finding(&self) -> Option<&Finding> {
        let vis = self.visible_findings();
        let idx = self.audit_list_state.selected()?;
        vis.get(idx).copied()
    }

    pub fn selected_findings(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| self.selected_ids.contains(&f.id))
            .collect()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.selected_findings()
            .iter()
            .map(|f| f.allocated_bytes)
            .sum()
    }

    pub fn start_audit_refresh(&mut self) {
        if self.busy_audit {
            return;
        }
        self.busy_audit = true;
        self.status = "Scanning APFS & evaluating rules...".to_string();
        let tx = self.tx.clone();
        let home = self.home.clone();
        thread::spawn(move || {
            let apfs_info = apfs::read_apfs_summary().ok();
            let ctx = RuleContext::default_for_home(home);
            let findings = macsweep_rules::run_all_rules(&ctx);
            let _ = tx.send(WorkerMsg::AuditLoaded {
                apfs: apfs_info,
                findings,
            });
        });
    }

    pub fn start_tree_scan(&mut self, path: PathBuf, push_history: bool) {
        if self.busy_tree {
            return;
        }
        if let Some((cached, errs)) = self.tree_cache.get(&path).cloned() {
            if push_history && self.tree_path != path {
                self.tree_history.push(self.tree_path.clone());
            }
            self.tree_path = path;
            self.tree_entries = cached;
            self.tree_perm_errors = errs;
            self.tree_list_state
                .select(if self.tree_entries.is_empty() {
                    None
                } else {
                    Some(0)
                });
            self.status = format!("Loaded {} (cached)", self.tree_path.display());
            return;
        }

        self.busy_tree = true;
        self.status = format!("Scanning {}...", path.display());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let (entries, errs) = scanner::scan_children(&path);
            let _ = tx.send(WorkerMsg::TreeLoaded {
                path,
                entries,
                perm_errors: errs.len(),
                push_history,
            });
        });
    }

    fn start_clean_execution(&mut self) {
        let targets: Vec<Finding> = self.selected_findings().into_iter().cloned().collect();
        if targets.is_empty() {
            self.modal = ModalState::None;
            self.status = "No items selected.".to_string();
            return;
        }
        self.modal = ModalState::None;
        self.busy_clean = true;
        self.clean_progress = (0, targets.len());
        self.status = format!("Cleaning 0/{} item(s)...", targets.len());

        let tx = self.tx.clone();
        let home = self.home.clone();
        let use_trash = self.use_trash;
        thread::spawn(move || {
            let total = targets.len();
            let mut results = Vec::with_capacity(total);
            for (idx, f) in targets.iter().enumerate() {
                let _ = tx.send(WorkerMsg::CleanProgress {
                    done: idx,
                    total,
                    title: f.title.clone(),
                });
                let res = executor::execute_finding(f, &home, use_trash, false);
                results.push(res);
            }
            let _ = history::append_action_results(&results);
            let apfs_info = apfs::read_apfs_summary().ok();
            let ctx = RuleContext::default_for_home(home);
            let findings = macsweep_rules::run_all_rules(&ctx);
            let _ = tx.send(WorkerMsg::CleanFinished {
                results,
                apfs: apfs_info,
                findings,
            });
        });
    }

    pub fn poll_worker_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::AuditLoaded { apfs, findings } => {
                    self.busy_audit = false;
                    if apfs.is_some() {
                        self.apfs = apfs;
                    }
                    let valid_ids: HashSet<String> =
                        findings.iter().map(|f| f.id.clone()).collect();
                    self.selected_ids.retain(|id| valid_ids.contains(id));
                    self.findings = findings;
                    self.clamp_audit_selection();
                    self.status = format!("Audit ready — {} finding(s).", self.findings.len());
                }
                WorkerMsg::TreeLoaded {
                    path,
                    entries,
                    perm_errors,
                    push_history,
                } => {
                    self.busy_tree = false;
                    if push_history && self.tree_path != path {
                        self.tree_history.push(self.tree_path.clone());
                    }
                    self.tree_cache
                        .insert(path.clone(), (entries.clone(), perm_errors));
                    self.tree_path = path;
                    self.tree_entries = entries;
                    self.tree_perm_errors = perm_errors;
                    self.tree_list_state
                        .select(if self.tree_entries.is_empty() {
                            None
                        } else {
                            Some(0)
                        });
                    self.status = format!(
                        "Scanned {} ({} entries).",
                        self.tree_path.display(),
                        self.tree_entries.len()
                    );
                }
                WorkerMsg::CleanProgress { done, total, title } => {
                    self.clean_progress = (done, total);
                    self.status = format!("Cleaning {}/{}: {}", done + 1, total, title);
                }
                WorkerMsg::CleanFinished {
                    results,
                    apfs,
                    findings,
                } => {
                    self.busy_clean = false;
                    self.clean_progress = (0, 0);
                    if apfs.is_some() {
                        self.apfs = apfs;
                    }
                    self.findings = findings;
                    self.selected_ids.clear();
                    self.tree_cache.clear();
                    self.clamp_audit_selection();

                    let mut ok = 0;
                    let mut skipped = 0;
                    let mut manual = 0;
                    let mut errors = 0;
                    let mut est_bytes = 0;
                    let mut lines = Vec::new();
                    for r in &results {
                        match r.status.as_str() {
                            "ok" => {
                                ok += 1;
                                est_bytes += r.estimated_bytes;
                                lines.push(format!(
                                    "[OK] {} ({})",
                                    r.title,
                                    fmt_si(r.estimated_bytes)
                                ));
                            }
                            "skipped_blocked" => {
                                skipped += 1;
                                lines.push(format!("[BLOCKED] {} — {}", r.title, r.detail));
                            }
                            "manual_required" => {
                                manual += 1;
                                lines.push(format!("[MANUAL] {} — {}", r.title, r.detail));
                            }
                            _ => {
                                errors += 1;
                                lines.push(format!("[ERR] {} — {}", r.title, r.detail));
                            }
                        }
                    }
                    self.status = format!(
                        "Done: {ok} cleaned (~{}), {skipped} blocked, {manual} manual, {errors} errors.",
                        fmt_si(est_bytes)
                    );
                    self.modal = ModalState::CleanSummary {
                        ok,
                        skipped,
                        manual,
                        errors,
                        est_bytes,
                        lines,
                    };
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        // Modal captures input first.
        match self.modal {
            ModalState::ConfirmClean => {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                        self.start_clean_execution();
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                        self.modal = ModalState::None;
                        self.status = "Cleanup cancelled.".to_string();
                    }
                    _ => {}
                }
                return;
            }
            ModalState::CleanSummary { .. } => {
                if matches!(
                    key.code,
                    KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char(' ')
                ) {
                    self.modal = ModalState::None;
                }
                return;
            }
            ModalState::None => {}
        }

        // Global shortcuts
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Tab => {
                self.tab = match self.tab {
                    ActiveTab::Audit => ActiveTab::Tree,
                    ActiveTab::Tree => ActiveTab::Audit,
                };
                return;
            }
            KeyCode::Char('1') => {
                self.tab = ActiveTab::Audit;
                return;
            }
            KeyCode::Char('2') => {
                self.tab = ActiveTab::Tree;
                return;
            }
            KeyCode::Char('t') => {
                self.use_trash = !self.use_trash;
                self.status = if self.use_trash {
                    "Delete mode: move to macOS Trash".to_string()
                } else {
                    "Delete mode: permanent delete (fast for caches/builds)".to_string()
                };
                return;
            }
            _ => {}
        }

        match self.tab {
            ActiveTab::Audit => self.handle_audit_key(key),
            ActiveTab::Tree => self.handle_tree_key(key),
        }
    }

    fn handle_audit_key(&mut self, key: KeyEvent) {
        if self.busy_clean {
            return;
        }
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                let len = self.visible_findings().len();
                if len > 0 {
                    let next = self
                        .audit_list_state
                        .selected()
                        .map(|i| (i + 1).min(len - 1))
                        .unwrap_or(0);
                    self.audit_list_state.select(Some(next));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let len = self.visible_findings().len();
                if len > 0 {
                    let prev = self
                        .audit_list_state
                        .selected()
                        .map(|i| i.saturating_sub(1))
                        .unwrap_or(0);
                    self.audit_list_state.select(Some(prev));
                }
            }
            KeyCode::Char(' ') => {
                if let Some(f) = self.current_finding() {
                    if matches!(f.action, ActionKind::ManualGuidance { .. }) {
                        self.status =
                            "Report-only item — press 'o' to reveal in Finder.".to_string();
                        return;
                    }
                    let id = f.id.clone();
                    if !self.selected_ids.remove(&id) {
                        self.selected_ids.insert(id);
                    }
                }
            }
            KeyCode::Char('a') => {
                for f in &self.findings {
                    let selectable =
                        matches!(f.tier, SafetyTier::QuickWin | SafetyTier::Regenerable)
                            && !matches!(f.action, ActionKind::ManualGuidance { .. })
                            && !f.warnings.iter().any(|w| w.blocks_auto);
                    if selectable {
                        self.selected_ids.insert(f.id.clone());
                    }
                }
                self.status = format!(
                    "Selected {} safe non-blocked item(s) ({}).",
                    self.selected_ids.len(),
                    fmt_si(self.selected_bytes())
                );
            }
            KeyCode::Char('w') => {
                self.selected_ids.clear();
                for f in &self.findings {
                    let selectable = f.tier == SafetyTier::QuickWin
                        && !matches!(f.action, ActionKind::ManualGuidance { .. })
                        && !f.warnings.iter().any(|w| w.blocks_auto);
                    if selectable {
                        self.selected_ids.insert(f.id.clone());
                    }
                }
                self.status = format!(
                    "Selected {} Quick Win item(s) ({}).",
                    self.selected_ids.len(),
                    fmt_si(self.selected_bytes())
                );
            }
            KeyCode::Char('c') => {
                self.selected_ids.clear();
                self.status = "Cleared selection.".to_string();
            }
            KeyCode::Char('f') => {
                self.tier_filter = self.tier_filter.next();
                self.clamp_audit_selection();
                self.status = format!("Filter: {}", self.tier_filter.label());
            }
            KeyCode::Char('r') => self.start_audit_refresh(),
            KeyCode::Char('x') | KeyCode::Enter => {
                if self.selected_ids.is_empty() {
                    self.status = "Select items with Space, 'a' (safe), or 'w' (quick wins) first."
                        .to_string();
                } else {
                    self.modal = ModalState::ConfirmClean;
                }
            }
            KeyCode::Char('o') => {
                if let Some(p) = self.current_finding().and_then(|f| f.path.clone()) {
                    reveal_in_finder(&p);
                    self.status = format!("Opened {} in Finder.", p.display());
                }
            }
            _ => {}
        }
    }

    fn handle_tree_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                let len = self.tree_entries.len();
                if len > 0 {
                    let next = self
                        .tree_list_state
                        .selected()
                        .map(|i| (i + 1).min(len - 1))
                        .unwrap_or(0);
                    self.tree_list_state.select(Some(next));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let len = self.tree_entries.len();
                if len > 0 {
                    let prev = self
                        .tree_list_state
                        .selected()
                        .map(|i| i.saturating_sub(1))
                        .unwrap_or(0);
                    self.tree_list_state.select(Some(prev));
                }
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(idx) = self.tree_list_state.selected() {
                    if let Some(entry) = self.tree_entries.get(idx) {
                        if entry.path.is_dir() {
                            let target = entry.path.clone();
                            self.start_tree_scan(target, true);
                        }
                    }
                }
            }
            KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                if let Some(prev) = self.tree_history.pop() {
                    self.start_tree_scan(prev, false);
                } else if let Some(parent) = self.tree_path.parent() {
                    let p = parent.to_path_buf();
                    self.start_tree_scan(p, false);
                }
            }
            KeyCode::Char('d') | KeyCode::Char('/') => {
                self.start_tree_scan(PathBuf::from("/System/Volumes/Data"), true);
            }
            KeyCode::Char('~') => {
                let home = self.home.clone();
                self.start_tree_scan(home, true);
            }
            KeyCode::Char('r') => {
                let p = self.tree_path.clone();
                self.tree_cache.remove(&p);
                self.start_tree_scan(p, false);
            }
            KeyCode::Char('o') => {
                if let Some(idx) = self.tree_list_state.selected() {
                    if let Some(entry) = self.tree_entries.get(idx) {
                        reveal_in_finder(&entry.path);
                        self.status = format!("Opened {} in Finder.", entry.path.display());
                    }
                }
            }
            _ => {}
        }
    }

    fn clamp_audit_selection(&mut self) {
        let len = self.visible_findings().len();
        if len == 0 {
            self.audit_list_state.select(None);
        } else {
            let sel = self.audit_list_state.selected().unwrap_or(0).min(len - 1);
            self.audit_list_state.select(Some(sel));
        }
    }
}

fn reveal_in_finder(path: &PathBuf) {
    let _ = Command::new("open").arg("-R").arg(path).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cycles_tier_filters() {
        assert_eq!(TierFilter::All.next(), TierFilter::QuickWin);
        assert_eq!(TierFilter::System.next(), TierFilter::All);
        assert!(TierFilter::QuickWin.matches(SafetyTier::QuickWin));
        assert!(!TierFilter::QuickWin.matches(SafetyTier::Review));
    }
}
