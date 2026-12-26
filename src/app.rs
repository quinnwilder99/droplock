//! The window. Every page is one variant of [`Page`]; slow work runs in a
//! thread that hands back the next page.

use droplock::crypto::{Kdf, RecoveryKey};
use droplock::error::{Error, files, human};
use droplock::platform;
use droplock::settings::{self, Settings};
use droplock::strength::{self, Level, Strength};
use droplock::vault::{self, Header, Progress, Report, State, Vault};
use droplock::vfs::{self, Mounted};
use eframe::egui::{self, Align, Color32, CornerRadius, FontId, Layout, RichText, Stroke, Ui, vec2};
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const ACCENT: Color32 = Color32::from_rgb(22, 116, 130);
const LICENSES: &str = include_str!("../assets/licenses.txt");
const WINFSP_URL: &str = "https://winfsp.dev/rel/";

type Secret = Zeroizing<String>;
type NextPage = Box<dyn FnOnce() -> Page + Send>;

enum Page {
    Login {
        password: Secret,
        failed: bool,
    },
    Home,
    Protect(ProtectForm),
    /// Shows the recovery key before anything is encrypted.
    SaveKey {
        form: ProtectForm,
        key: Arc<RecoveryKey>,
        text: Secret,
        saved: bool,
        error: Option<String>,
    },
    Unlock(UnlockForm),
    NewPassword(NewPasswordForm),
    /// The new recovery key after a password change.
    ShowKey {
        folder: PathBuf,
        text: Secret,
        error: Option<String>,
    },
    Busy(Job),
    Drive(OpenDrive),
    Unlocked {
        vault: Box<Vault>,
        report: Report,
    },
    /// Some files are protected and some are not.
    Partial {
        vault: Box<Vault>,
        message: String,
        problems: Vec<(PathBuf, String)>,
    },
    Message(Message),
    Settings(SettingsForm),
    Licenses,
}

struct ProtectForm {
    folder: PathBuf,
    password: Secret,
    repeat: Secret,
    hint: String,
    show: bool,
    recovery: bool,
    judged: Judged,
    scan: Pending<Result<ScanInfo, String>>,
}

/// The virtual drive. It is shared with a thread that closes it when the user
/// walks away and then sends the page to show. This does not rely on the window
/// because nothing is called while the window is minimized.
struct OpenDrive {
    /// Empty once somebody has started closing it.
    drive: Arc<Mutex<Option<Mounted>>>,
    next: Receiver<NextPage>,
    folder: PathBuf,
    open_files: Vec<String>,
    checked: Instant,
    confirm: bool,
    error: Option<String>,
    notes: Vec<String>,
}

/// The last password that was judged. Judging on every frame would be slow.
#[derive(Default)]
struct Judged(Option<(Secret, Strength)>);

impl Judged {
    fn get(&mut self, password: &Secret, folder: &Path) -> &Strength {
        if self.0.as_ref().is_none_or(|(p, _)| p != password) {
            let name = folder.file_name().unwrap_or_default().to_string_lossy();
            self.0 = Some((password.clone(), strength::judge(password, &[&*name, "droplock"])));
        }
        &self.0.as_ref().expect("just set").1
    }
}

struct ScanInfo {
    files: u64,
    bytes: u64,
    links: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Drive,
    Temporary,
    Complete,
    AddNew,
}

struct UnlockForm {
    folder: PathBuf,
    header: Header,
    secret: Secret,
    show: bool,
    use_recovery: bool,
    show_hint: bool,
    mode: Mode,
    new_files: Pending<Result<ScanInfo, String>>,
    /// The Droplock.exe in the folder is not the one that is running.
    other_program: bool,
    error: Option<String>,
}

struct NewPasswordForm {
    vault: Box<Vault>,
    password: Secret,
    repeat: Secret,
    hint: String,
    show: bool,
    new_key: bool,
    judged: Judged,
}

#[derive(Default)]
struct Message {
    title: String,
    good: bool,
    text: String,
    details: Vec<String>,
    folder: Option<PathBuf>,
}

struct SettingsForm {
    menu: bool,
    login: Secret,
    note: Option<String>,
}

struct Job {
    title: &'static str,
    progress: Arc<Progress>,
    next: Receiver<NextPage>,
    started: Instant,
    stoppable: bool,
}

fn window_handle(cc: &eframe::CreationContext<'_>) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match cc.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

/// A value computed in the background.
enum Pending<T> {
    Waiting(Receiver<T>),
    Ready(T),
}

impl<T> Pending<T> {
    fn get(&mut self) -> Option<&T> {
        if let Pending::Waiting(rx) = self
            && let Ok(v) = rx.try_recv()
        {
            *self = Pending::Ready(v);
        }
        if let Pending::Ready(v) = self { Some(v) } else { None }
    }
}

pub struct App {
    page: Page,
    settings: Settings,
    recent: Vec<(PathBuf, &'static str)>,
    /// The folder to open first.
    start: Option<PathBuf>,
    /// Close the window once the current job has ended well.
    exit_when_done: bool,
    may_close: bool,
    /// The window handle, for hiding it from screenshots.
    window: isize,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, folder: Option<PathBuf>, scale: f32) -> Self {
        style(&cc.egui_ctx);
        cc.egui_ctx.set_zoom_factor(scale);
        let settings = Settings::load();
        // Droplock works like a padlock: it locks or unlocks the folder it is in.
        // Folders that Windows needs are left out; there the start page explains.
        let own = own_folder().filter(|f| platform::real_path(f).is_ok_and(|p| platform::refuse_reason(&p).is_none()));
        let mut app = App {
            page: Page::Home,
            settings,
            recent: Vec::new(),
            start: folder.or(own),
            exit_when_done: false,
            may_close: false,
            window: window_handle(cc),
        };
        platform::hide_from_capture(app.window, app.settings.hide_window);
        platform::guard_shutdown(app.window);
        if app.settings.has_login() {
            app.page = Page::Login { password: Secret::default(), failed: false };
        } else {
            app.open_start(&cc.egui_ctx);
        }
        app
    }

    fn open_start(&mut self, ctx: &egui::Context) {
        let page = self.start.take().map_or(Page::Home, |f| open_folder(ctx, &f));
        self.go(page);
    }

    fn refresh_recent(&mut self) {
        let status = |p: &Path| match vault::inspect(p) {
            _ if !p.is_dir() => "Not found",
            Ok(Some(h)) => match h.state {
                State::Locked => "Locked",
                State::Open => "Unlocked",
                State::Busy => "Not finished",
            },
            Ok(None) => "Not locked",
            Err(_) => "Damaged",
        };
        self.recent = self.settings.recent.iter().map(|p| (p.clone(), status(p))).collect();
    }

    fn go(&mut self, page: Page) {
        if matches!(page, Page::Home) {
            self.refresh_recent();
        }
        self.page = page;
    }

    fn remember(&mut self, folder: &Path) {
        self.settings.remember(folder);
        let _ = self.settings.save();
    }

    /// Decides what closing the window means for the current page.
    fn handle_close(&mut self, ctx: &egui::Context) {
        if self.may_close || !ctx.input(|i| i.viewport().close_requested()) {
            return;
        }
        match &mut self.page {
            Page::Busy(_) => {}
            Page::Drive(_) => {
                self.exit_when_done = true;
                self.close_drive(ctx, false);
            }
            _ => return,
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        if ctx.input(|i| i.viewport().minimized == Some(true)) {
            // Show the progress or the question; this also lets `ui` run.
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        }
    }

    fn close_drive(&mut self, ctx: &egui::Context, force: bool) {
        let Page::Drive(page) = &mut self.page else { return };
        let mut slot = page.drive.lock();
        let Some(drive) = slot.as_ref() else { return };
        page.open_files = drive.open_files();
        if !page.open_files.is_empty() && !force {
            page.confirm = true;
            return;
        }
        let Some(drive) = slot.take() else { return };
        drop(slot);
        let (folder, notes, then) = (page.folder.clone(), std::mem::take(&mut page.notes), ctx.clone());
        self.page = run(ctx, "Closing the drive", false, move |_| closed_page(drive, folder, notes, &then));
    }
}

// --- Work ------------------------------------------------------------------

fn run(
    ctx: &egui::Context,
    title: &'static str,
    stoppable: bool,
    work: impl FnOnce(&Progress) -> Page + Send + 'static,
) -> Page {
    let progress = Arc::new(Progress::default());
    let (tx, next) = channel::<NextPage>();
    let (ctx, shared) = (ctx.clone(), progress.clone());
    std::thread::spawn(move || {
        let _awake = platform::Working::new();
        let page = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&shared))).unwrap_or_else(|_| {
            failed(
                "Something went wrong",
                &format!("{} Your files are safe: open the folder again to finish or undo.", crate::internal_error()),
                None,
            )
        });
        let _ = tx.send(Box::new(move || page));
        ctx.request_repaint();
    });
    Page::Busy(Job { title, progress, next, started: Instant::now(), stoppable })
}

fn background<T: Send + 'static>(ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Pending<T> {
    let (tx, rx) = channel();
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let _ = tx.send(work());
        ctx.request_repaint();
    });
    Pending::Waiting(rx)
}

fn count_files(ctx: &egui::Context, folder: &Path) -> Pending<Result<ScanInfo, String>> {
    let folder = folder.to_owned();
    background(ctx, move || {
        vault::scan(&folder)
            .map(|s| ScanInfo { files: s.count() as u64, bytes: s.bytes(), links: s.links() })
            .map_err(|e| e.to_string())
    })
}

/// Whether this copy of Droplock lies directly in `folder`.
fn is_own(folder: &Path) -> bool {
    let real = |p: &Path| platform::real_path(p).ok();
    own_folder().and_then(|f| real(&f)).is_some_and(|f| real(folder) == Some(f))
}

/// `Lock "Photos"` tells people at a glance which folder they are about to lock.
fn titled(verb: &str, folder: &Path) -> String {
    let name = folder.file_name().map_or(folder.as_os_str(), |n| n).to_string_lossy();
    format!("{verb} \u{201C}{name}\u{201D}")
}

/// A program cannot delete itself while it runs.
fn leftover(folder: &Path) -> &'static str {
    if is_own(folder) { " You can delete Droplock.exe from it now." } else { "" }
}

fn own_folder() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_owned)
}

fn open_folder(ctx: &egui::Context, folder: &Path) -> Page {
    let failed = |text: &str| failed("This folder cannot be used", text, None);
    let real = match platform::real_path(folder) {
        Ok(p) if p.is_dir() => p,
        Ok(_) => return failed("Choose a folder, not a file."),
        Err(e) => return failed(&format!("{}: {e}", folder.display())),
    };
    let folder = platform::display_path(&real);
    match vault::inspect(&folder) {
        Err(e) => failed(&e.to_string()),
        Ok(None) => match platform::refuse_reason(&real) {
            Some(why) => failed(why),
            None => Page::Protect(ProtectForm {
                scan: count_files(ctx, &folder),
                judged: Judged::default(),
                folder,
                password: Secret::default(),
                repeat: Secret::default(),
                hint: String::new(),
                show: false,
                recovery: false,
            }),
        },
        Ok(Some(header)) => Page::Unlock(UnlockForm {
            new_files: count_files(ctx, &folder),
            other_program: other_program(&folder),
            folder,
            header,
            secret: Secret::default(),
            show: false,
            use_recovery: false,
            show_hint: false,
            mode: Mode::Temporary,
            error: None,
        }),
    }
}

/// Whether the program in the folder differs from this one. It may just be
/// another version, or somebody may have planted a fake that steals passwords.
fn other_program(folder: &Path) -> bool {
    let read = |p: &Path| platform::read_limited(p, 256 * 1024 * 1024).ok();
    !is_own(folder)
        && read(&folder.join(vault::PROGRAM)).is_some_and(|theirs| {
            std::env::current_exe().ok().and_then(|p| read(&p)).is_some_and(|ours| ours != theirs)
        })
}

fn done(title: &str, text: &str, folder: Option<PathBuf>) -> Page {
    Page::Message(Message { title: title.into(), good: true, text: text.into(), folder, ..Default::default() })
}

fn failed(title: &str, text: &str, folder: Option<PathBuf>) -> Page {
    Page::Message(Message { title: title.into(), good: false, text: text.into(), folder, ..Default::default() })
}

/// Encrypts what is readable in the folder and turns the result into a page.
/// `fresh` means the vault was just created, so it can be dropped on failure.
/// Otherwise it holds the user's password and recovery key and must stay.
fn lock_page(mut vault: Box<Vault>, fresh: bool, progress: &Progress) -> Page {
    let folder = vault.folder();
    let warnings = std::mem::take(&mut vault.warnings);
    let result = vault.lock(progress).map(|mut report| {
        report.notes.splice(0..0, warnings);
        report
    });
    settings::is_older_than_seen(vault.id(), vault.generation());
    match result {
        Ok(report) if report.problems.is_empty() => Page::Message(Message {
            title: "Locked".into(),
            good: true,
            text: format!("Encrypted {} ({}).", files(report.files), human(report.bytes)),
            details: report.notes,
            folder: Some(folder),
        }),
        Ok(report) => Page::Partial {
            vault,
            message: format!("Encrypted {}, but these are still readable:", files(report.files)),
            problems: report.problems,
        },
        Err(e) if fresh && vault.totals().0 == 0 => {
            // Nothing was encrypted, so there is nothing to keep.
            let details = match &e {
                Error::InUse(files) => files.iter().map(|f| f.display().to_string()).collect(),
                _ => Vec::new(),
            };
            let _ = vault.remove();
            let title = if matches!(e, Error::Cancelled) { "Stopped" } else { "The folder was not locked" };
            Page::Message(Message {
                title: title.into(),
                good: false,
                text: format!("{e} Your files are as they were."),
                details,
                folder: Some(folder),
            })
        }
        // Nothing has changed since the folder was unlocked.
        Err(e) if vault.header.state == State::Open => {
            let report = Report { notes: vec![e.to_string()], problems: in_use(&e), ..Report::default() };
            Page::Unlocked { vault, report }
        }
        Err(e) => partial(vault, &e),
    }
}

fn in_use(e: &Error) -> Vec<(PathBuf, String)> {
    match e {
        Error::InUse(files) => files.iter().map(|f| (f.clone(), "open in another program".into())).collect(),
        _ => Vec::new(),
    }
}

fn partial(vault: Box<Vault>, e: &Error) -> Page {
    let problems = in_use(e);
    let message = format!("{e} Encrypted so far: {}. The others in this folder are readable.", files(vault.totals().0));
    Page::Partial { vault, message, problems }
}

fn unlock_page(mut vault: Box<Vault>, complete: bool, progress: &Progress) -> Page {
    let folder = vault.folder();
    let warnings = std::mem::take(&mut vault.warnings);
    let result = vault.unlock(progress).map(|mut report| {
        report.notes.splice(0..0, warnings);
        report
    });
    settings::is_older_than_seen(vault.id(), vault.generation());
    match result {
        Ok(report) if !report.problems.is_empty() => Page::Partial {
            vault,
            message: format!("Restored {}. These could not be, and are still kept encrypted:", files(report.files)),
            problems: report.problems,
        },
        Ok(report) if complete => match vault.remove() {
            Ok(()) => Page::Message(Message {
                title: "Unlocked, password removed".into(),
                good: true,
                text: format!("Restored {}. The folder is no longer locked.{}", files(report.files), leftover(&folder)),
                details: report.notes,
                folder: Some(folder),
            }),
            Err(e) => failed("Your files are back, but the cleanup did not finish", &e.to_string(), Some(folder)),
        },
        Ok(report) => Page::Unlocked { vault, report },
        Err(e) => partial(vault, &e),
    }
}

/// Saves and closes the drive.
fn closed_page(drive: Mounted, folder: PathBuf, notes: Vec<String>, ctx: &egui::Context) -> Page {
    match drive.close() {
        Ok((vault, None)) => {
            settings::is_older_than_seen(vault.id(), vault.generation());
            done("Locked", "The drive is closed. All changes are saved and encrypted.", Some(folder))
        }
        Ok((_, Some(e))) => {
            failed("The drive is closed, but the last changes were not saved", &e.to_string(), Some(folder))
        }
        Err((drive, e)) => {
            let error = format!("The drive was kept open because saving failed. {e}");
            drive_page(drive, folder, notes, Some(error), ctx)
        }
    }
}

fn drive_page(drive: Mounted, folder: PathBuf, notes: Vec<String>, error: Option<String>, ctx: &egui::Context) -> Page {
    let (tx, next) = channel::<NextPage>();
    // After a failed attempt, give whatever went wrong some time.
    let start = Duration::from_secs(if error.is_some() { 60 } else { 1 });
    let drive = Arc::new(Mutex::new(Some(drive)));
    let page = OpenDrive {
        drive: drive.clone(),
        next,
        folder: folder.clone(),
        open_files: Vec::new(),
        checked: Instant::now(),
        confirm: false,
        error,
        notes: notes.clone(),
    };
    let (ctx, settings) = (ctx.clone(), Settings::load());
    std::thread::spawn(move || {
        std::thread::sleep(start);
        let drive = loop {
            let mut slot = drive.lock();
            match slot.as_ref() {
                None => return,
                // Closing under a program that has a file open would lose work.
                Some(d) if is_away(&settings) && d.open_files().is_empty() => break slot.take(),
                Some(_) => {}
            }
            drop(slot);
            std::thread::sleep(Duration::from_secs(1));
        };
        if let Some(drive) = drive {
            let page = closed_page(drive, folder, notes, &ctx);
            let _ = tx.send(Box::new(move || page));
            ctx.request_repaint();
        }
    });
    Page::Drive(page)
}

fn is_away(settings: &Settings) -> bool {
    let limit = Duration::from_secs(u64::from(settings.idle_minutes) * 60);
    settings.lock_with_screen && platform::screen_locked() || !limit.is_zero() && platform::idle_time() >= limit
}

fn check_page(vault: &Vault, progress: &Progress) -> Page {
    let folder = Some(vault.folder());
    let result = match vault.check(progress) {
        Ok(r) => r,
        Err(Error::Cancelled) => {
            return failed("Stopped", "Not all files were checked. The folder is still locked.", folder);
        }
        Err(e) => return failed("The folder could not be checked", &e.to_string(), folder),
    };
    let good = result.problems.is_empty() && vault.warnings.is_empty();
    let bad = result.problems.iter().map(|(p, why)| format!("{}: {why}", p.display()));
    Page::Message(Message {
        title: if good { "No damage found" } else { "Damage found" }.into(),
        good,
        text: if result.problems.is_empty() {
            format!(
                "No damage: {} ({}) can be restored. The folder is still locked.",
                files(result.files),
                human(result.bytes)
            )
        } else {
            format!(
                "{} can be restored, {} cannot. Get what is damaged from a backup. The folder is still locked.",
                files(result.files),
                result.problems.len()
            )
        },
        details: vault.warnings.iter().cloned().chain(bad).collect(),
        folder,
    })
}

fn mount_page(mut vault: Box<Vault>, ctx: &egui::Context) -> Page {
    let folder = vault.folder();
    let notes = std::mem::take(&mut vault.warnings);
    let Some(letter) = platform::free_letters().first().copied() else {
        return failed("The virtual drive could not be opened", "Every drive letter is in use.", Some(folder));
    };
    match Mounted::new(*vault, letter) {
        Ok(drive) => {
            platform::show_folder(drive.root());
            drive_page(drive, folder, notes, None, ctx)
        }
        Err(e) => failed("The folder is still locked", &e.to_string(), Some(folder)),
    }
}

// --- Pages -----------------------------------------------------------------

impl eframe::App for App {
    /// Unlike `ui`, this is also called when a minimized window is closed.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        let next = match &self.page {
            Page::Busy(job) => job.next.try_recv().ok(),
            Page::Drive(drive) => drive.next.try_recv().ok(),
            _ => None,
        };
        if let Some(next) = next {
            let page = next();
            let folder = match &page {
                Page::Message(m) => m.folder.clone(),
                Page::Drive(d) => Some(d.folder.clone()),
                Page::Unlocked { vault, .. } | Page::Partial { vault, .. } => Some(vault.folder()),
                _ => None,
            };
            if let Some(folder) = folder {
                self.remember(&folder);
            }
            if self.exit_when_done && matches!(&page, Page::Message(m) if m.good) {
                self.may_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            self.exit_when_done = false;
            self.go(page);
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_owned()));
        if let Some(path) = dropped
            && matches!(self.page, Page::Home | Page::Protect(_) | Page::Unlock(_) | Page::Message(_))
        {
            self.page = open_folder(&ctx, &path);
        }

        egui::CentralPanel::default().frame(egui::Frame::new().fill(ui.visuals().panel_fill).inner_margin(24.0)).show(
            ui,
            |ui| {
                self.top_bar(ui);
                ui.add_space(16.0);
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.page_ui(ui, &ctx));
            },
        );
    }
}

impl App {
    fn top_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let back = matches!(
                self.page,
                Page::Protect(_)
                    | Page::SaveKey { .. }
                    | Page::Unlock(_)
                    | Page::NewPassword(_)
                    | Page::Message(_)
                    | Page::Settings(_)
                    | Page::Licenses
            );
            let own = match &self.page {
                Page::Protect(f) => is_own(&f.folder),
                Page::Unlock(f) => is_own(&f.folder),
                Page::Message(m) => m.folder.as_deref().is_some_and(is_own),
                _ => false,
            };
            let label = if own { "Other folders" } else { "← Back" };
            if back && ui.button(label).clicked() {
                self.go(Page::Home);
            }
            ui.label(RichText::new("Droplock").size(20.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if matches!(self.page, Page::Home) && ui.button("Settings").clicked() {
                    self.page = Page::Settings(SettingsForm {
                        menu: platform::context_menu().is_some(),
                        login: Secret::default(),
                        note: None,
                    });
                }
            });
        });
    }

    fn page_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        // Pages that move forward consume their state, so take it out first.
        match std::mem::replace(&mut self.page, Page::Home) {
            Page::Login { password, failed } => self.login(ui, password, failed),
            Page::Home => self.home(ui, ctx),
            Page::Protect(form) => self.page = protect(ui, ctx, form, &self.settings),
            Page::SaveKey { form, key, text, saved, error } => {
                self.page = save_key(ui, ctx, form, key, text, saved, error, &self.settings)
            }
            Page::Unlock(form) => self.page = unlock(ui, ctx, form),
            Page::NewPassword(form) => self.page = new_password(ui, ctx, form),
            Page::ShowKey { folder, text, mut error } => {
                heading(ui, "Your new recovery key");
                ui.label("The old recovery key no longer works. Store this one somewhere safe.");
                key_box(ui, &text, &folder, &mut error);
                if primary(ui, true, "Done").clicked() {
                    self.page = done("Password changed", "The folder is still locked.", Some(folder));
                } else {
                    self.page = Page::ShowKey { folder, text, error };
                }
            }
            Page::Busy(job) => {
                busy(ui, ctx, &job);
                self.page = Page::Busy(job);
            }
            page @ Page::Drive(_) => {
                self.page = page;
                self.drive(ui, ctx);
            }
            Page::Unlocked { vault, report } => self.unlocked(ui, ctx, vault, report),
            Page::Partial { vault, message, problems } => {
                heading(ui, "This folder is only partly locked");
                ui.label(&message);
                problem_list(ui, problems.iter().map(|(p, why)| format!("{}: {why}", p.display())));
                ui.add_space(12.0);
                ui.label("You can finish locking it, or take everything out again. Nothing has been lost.");
                ui.add_space(8.0);
                let finish = primary(ui, true, "Finish locking").clicked();
                let undo = secondary(ui, "Unlock everything").clicked();
                let leave = secondary(ui, "Leave it for now").clicked();
                self.page = if finish {
                    run(ctx, "Locking", true, move |p| lock_page(vault, false, p))
                } else if undo {
                    run(ctx, "Unlocking", true, move |p| unlock_page(vault, true, p))
                } else if leave {
                    drop(vault);
                    self.refresh_recent();
                    Page::Home
                } else {
                    Page::Partial { vault, message, problems }
                };
            }
            Page::Message(m) => {
                let color = if m.good { good(ui) } else { bad(ui) };
                ui.label(RichText::new(&m.title).size(24.0).strong().color(color));
                ui.add_space(8.0);
                if let Some(f) = &m.folder {
                    folder_label(ui, f);
                }
                ui.label(&m.text);
                problem_list(ui, m.details.iter().cloned());
                ui.add_space(16.0);
                if m.folder.as_deref().is_some_and(is_own) {
                    if primary(ui, true, "Close").clicked() {
                        self.quit(ctx);
                    }
                    self.page = Page::Message(m);
                } else if primary(ui, true, "Done").clicked() {
                    self.go(Page::Home);
                } else {
                    self.page = Page::Message(m);
                }
            }
            Page::Settings(form) => self.settings_page(ui, form),
            Page::Licenses => {
                heading(ui, "Licenses");
                ui.label("Droplock contains the following software of others.");
                ui.add_space(8.0);
                // Laying out all of it on every frame would be slow.
                let paragraphs: Vec<&str> = LICENSES.split("\n\n").collect();
                for p in paragraphs {
                    ui.label(RichText::new(p).small());
                    ui.add_space(6.0);
                }
                self.page = Page::Licenses;
            }
        }
    }

    fn login(&mut self, ui: &mut Ui, mut password: Secret, mut failed: bool) {
        heading(ui, "Enter the password for Droplock");
        if let Some(file) = self.settings.damaged() {
            ui.colored_label(bad(ui), "Droplock's settings file is damaged, so no password can be checked. To start with new settings, delete this file:");
            ui.label(file.display().to_string());
            note(ui, "Your locked folders are not affected. They only need their own passwords.");
            self.page = Page::Login { password, failed };
            return;
        }
        let enter = password_field(ui, "Password", &mut password, false);
        if failed {
            ui.colored_label(bad(ui), "That password is not correct.");
        }
        ui.add_space(8.0);
        if primary(ui, !password.is_empty(), "Continue").clicked() || enter {
            if self.settings.check_login(&password) {
                let ctx = ui.ctx().clone();
                return self.open_start(&ctx);
            }
            failed = true;
            password = Secret::default();
        }
        self.page = Page::Login { password, failed };
    }

    fn home(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let stroke = if hovering { Stroke::new(2.0, ACCENT) } else { ui.visuals().widgets.inactive.bg_stroke };
        egui::Frame::new().fill(ui.visuals().faint_bg_color).stroke(stroke).corner_radius(12).inner_margin(28.0).show(
            ui,
            |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("Drop a folder here").size(22.0).strong());
                    ui.label(
                        "Or copy Droplock.exe into any folder and double-click it there to lock or unlock that folder.",
                    );
                    ui.add_space(12.0);
                    if primary(ui, true, "Choose a folder…").clicked()
                        && let Some(folder) = rfd::FileDialog::new().pick_folder()
                    {
                        self.page = open_folder(ctx, &folder);
                    }
                });
            },
        );

        if self.recent.is_empty() {
            return;
        }
        ui.add_space(20.0);
        ui.label(RichText::new("Recent folders").strong());
        let mut forget = None;
        for (path, status) in &self.recent {
            egui::Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(8).inner_margin(10.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("×").on_hover_text("Remove from this list").clicked() {
                            forget = Some(path.clone());
                        }
                        if *status != "Not found" && ui.button("Open").clicked() {
                            self.page = open_folder(ctx, path);
                        }
                        let color = match *status {
                            "Locked" => good(ui),
                            "Unlocked" | "Not finished" | "Damaged" => bad(ui),
                            _ => ui.visuals().weak_text_color(),
                        };
                        ui.colored_label(color, *status);
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            let name = path.file_name().map_or(path.as_os_str(), |n| n).to_string_lossy();
                            ui.add(egui::Label::new(RichText::new(name).strong()).truncate());
                            ui.add(egui::Label::new(RichText::new(path.display().to_string()).weak()).truncate());
                        });
                    });
                });
            });
        }
        if let Some(path) = forget {
            self.settings.recent.retain(|p| *p != path);
            let _ = self.settings.save();
            self.refresh_recent();
        }
    }

    fn drive(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let Page::Drive(OpenDrive { drive, folder, open_files, checked, confirm, error, notes, .. }) = &mut self.page
        else {
            return;
        };
        let slot = drive.lock();
        let Some(drive) = slot.as_ref() else {
            heading(ui, "Closing the drive"); // The result arrives in a moment.
            return;
        };
        if checked.elapsed() > Duration::from_secs(1) {
            *open_files = drive.open_files();
            *checked = Instant::now();
            if let Some(e) = drive.error() {
                *error = Some(format!("Recent changes could not be saved yet. {e}"));
            } else {
                *error = None;
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));
        heading(ui, &format!("Open as drive {}", drive.root().trim_end_matches('\\')));
        folder_label(ui, folder);
        ui.label(
            "Work with your files on this drive. Everything you save there is encrypted before it reaches the disk. \
             Closing this window locks the folder again.",
        );
        for n in error.iter().chain(notes.iter()) {
            ui.add_space(8.0);
            ui.colored_label(bad(ui), n.as_str());
        }
        ui.add_space(16.0);
        let root = drive.root();
        let mut action = None;
        if *confirm && !open_files.is_empty() {
            ui.colored_label(
                bad(ui),
                "These files are still open in other programs. Unsaved work in them will be lost:",
            );
            problem_list(ui, open_files.iter().cloned());
            ui.add_space(8.0);
            if primary(ui, true, "Close anyway").clicked() {
                action = Some(true);
            }
            if secondary(ui, "Keep the drive open").clicked() {
                *confirm = false;
                self.exit_when_done = false;
            }
        } else {
            *confirm = false;
            if primary(ui, true, "Close and lock").clicked() {
                action = Some(false);
            }
            if secondary(ui, "Show the drive").clicked() {
                platform::show_folder(&root);
            }
        }
        drop(slot);
        if let Some(force) = action {
            self.close_drive(ctx, force);
        }
    }

    fn unlocked(&mut self, ui: &mut Ui, ctx: &egui::Context, vault: Box<Vault>, report: Report) {
        let folder = vault.folder();
        ui.label(RichText::new("Unlocked").size(24.0).strong().color(good(ui)));
        ui.add_space(6.0);
        folder_label(ui, &folder);
        ui.label("Your files are back in the folder. To lock it again, click Lock again, or start Droplock from the folder later.");
        for note in &report.notes {
            ui.add_space(6.0);
            ui.label(note);
        }
        problem_list(ui, report.problems.iter().map(|(p, why)| format!("{}: {why}", p.display())));
        ui.add_space(16.0);
        let lock = primary(ui, true, "Lock again").clicked();
        if secondary(ui, "Leave it unlocked").clicked() {
            self.quit(ctx);
        }
        if secondary(ui, "Show the folder").clicked() {
            platform::show_folder(&folder);
        }
        self.page = if lock {
            run(ctx, "Locking", true, move |p| lock_page(vault, false, p))
        } else {
            Page::Unlocked { vault, report }
        };
    }

    fn quit(&mut self, ctx: &egui::Context) {
        self.may_close = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn settings_page(&mut self, ui: &mut Ui, mut form: SettingsForm) {
        heading(ui, "Settings");
        ui.label(RichText::new("For folders you lock from now on").strong());
        let o = &mut self.settings.options;
        let before = *o;
        ui.checkbox(&mut o.shred, "Overwrite the readable originals before deleting them");
        note(ui, "Defeats undelete tools on hard disks. SSDs and USB sticks may still keep hidden old copies.");
        ui.checkbox(&mut o.place_program, "Put a copy of Droplock in the folder");
        note(ui, "So that it can be unlocked on any Windows computer.");
        ui.checkbox(&mut o.sign, "Show a padlock on the folder's icon");
        ui.checkbox(&mut o.guard, "Block deletion of the encrypted data");
        note(ui, "Only on internal NTFS drives. It prevents accidents; an administrator can still delete it.");
        let changed = *o != before;

        ui.add_space(14.0);
        ui.label(RichText::new("Explorer").strong());
        if ui.checkbox(&mut form.menu, "Add Droplock to the right-click menu of folders").changed() {
            let exe = std::env::current_exe().ok();
            let result = platform::set_context_menu(if form.menu { exe.as_deref() } else { None });
            form.note = result.err().map(|e| format!("The menu could not be changed: {e}"));
            form.menu = platform::context_menu().is_some();
        }
        if let (Some(menu), Ok(exe)) = (platform::context_menu(), std::env::current_exe())
            && menu != platform::context_menu_command(&exe)
        {
            note(ui, "The menu starts another copy of Droplock. Turn it off and on to use this one.");
        }

        ui.add_space(14.0);
        ui.label(RichText::new("Password for opening Droplock").strong());
        note(
            ui,
            "Keeps others from using this window. Someone who can use your Windows account can reset it. Your folders are locked by their own passwords, not by this one.",
        );
        let mut login_changed = false;
        if self.settings.has_login() {
            if ui.button("Remove this password").clicked() {
                let _ = self.settings.set_login(None);
                login_changed = true;
            }
        } else {
            password_field(ui, "New password for Droplock", &mut form.login, false);
            if ui.add_enabled(!form.login.is_empty(), egui::Button::new("Set password")).clicked() {
                form.note = self.settings.set_login(Some(&form.login)).err().map(|e| e.to_string());
                form.login = Secret::default();
                login_changed = true;
            }
        }
        let mut safety = false;
        if vfs::SUPPORTED {
            safety = self.drive_settings(ui);
        }

        ui.add_space(14.0);
        ui.label(RichText::new("Privacy").strong());
        if ui.checkbox(&mut self.settings.hide_window, "Hide this window from screenshots and screen sharing").changed()
        {
            platform::hide_from_capture(self.window, self.settings.hide_window);
            safety = true;
        }
        if (changed || login_changed || safety)
            && let Err(e) = self.settings.save()
        {
            form.note = Some(format!("The settings could not be saved: {e}"));
        }
        if let Some(n) = &form.note {
            ui.add_space(8.0);
            ui.colored_label(bad(ui), n);
        }
        ui.add_space(14.0);
        note(ui, &format!("Droplock {}", env!("CARGO_PKG_VERSION")));
        let licenses = ui.link("Licenses of the software in Droplock").clicked();
        self.page = if licenses { Page::Licenses } else { Page::Settings(form) };
    }

    fn drive_settings(&mut self, ui: &mut Ui) -> bool {
        ui.add_space(14.0);
        ui.label(RichText::new("Virtual drive").strong());
        winfsp_status(ui);
        let mut changed = ui.checkbox(&mut self.settings.lock_with_screen, "Lock it when I lock the screen").changed();
        ui.horizontal(|ui| {
            let mut on = self.settings.idle_minutes > 0;
            if ui.checkbox(&mut on, "Lock it when I am away for").changed() {
                self.settings.idle_minutes = if on { 15 } else { 0 };
                changed = true;
            }
            let minutes = egui::DragValue::new(&mut self.settings.idle_minutes).range(1..=600).suffix(" min");
            changed |= on && ui.add(minutes).changed();
        });
        note(ui, "Waits while a program still has a file open, so that no work is lost.");
        changed
    }
}

fn winfsp_status(ui: &mut Ui) {
    if vfs::available() {
        note(ui, "Ready: WinFsp is installed.");
    } else {
        note(ui, "Needs the free WinFsp driver. Restart Droplock after installing it.");
        if ui.link("Get WinFsp").clicked() {
            platform::open_page(WINFSP_URL);
        }
    }
}

fn password_pair(
    ui: &mut Ui,
    folder: &Path,
    password: &mut Secret,
    repeat: &mut Secret,
    show: &mut bool,
    hint: &mut String,
    judged: &mut Judged,
) -> (bool, bool) {
    password_field(ui, "Password", password, *show);
    let enter = password_field(ui, "Repeat the password", repeat, *show);
    ui.horizontal(|ui| {
        ui.checkbox(show, "Show the password");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Suggest a strong one").clicked() {
                *password = strength::suggest();
                *repeat = password.clone();
                *show = true;
            }
        });
    });
    let matches = password == repeat;
    let mut allowed = false;
    if password.is_empty() {
        note(ui, "The encryption is only as strong as the password.");
    } else {
        let s = judged.get(password, folder);
        allowed = s.level > Level::TooWeak;
        let (color, text) = match s.level {
            Level::TooWeak => (bad(ui), "Too easy to guess. Make it longer, or use four random words."),
            Level::Weak => (bad(ui), "Weak"),
            Level::Good => (good(ui), "Good"),
            Level::Strong => (good(ui), "Strong"),
        };
        ui.colored_label(color, text);
        note(ui, &format!("Estimated time to guess it with 1,000 graphics cards: {}.", s.time));
    }
    if !repeat.is_empty() && !matches {
        ui.colored_label(bad(ui), "The passwords are not the same.");
    }
    ui.add_space(10.0);
    text_field(ui, "Password hint (optional)", hint);
    note(ui, "Anyone who opens this folder can read the hint.");
    ui.add_space(6.0);
    (matches && allowed, enter)
}

fn protect(ui: &mut Ui, ctx: &egui::Context, mut form: ProtectForm, settings: &Settings) -> Page {
    heading(ui, &titled("Lock", &form.folder));
    folder_label(ui, &form.folder);
    let mut scan_ok = false;
    match form.scan.get() {
        None => {
            ui.weak("Counting files…");
        }
        Some(Err(e)) => {
            ui.colored_label(bad(ui), e);
        }
        Some(Ok(s)) => {
            scan_ok = true;
            ui.weak(format!("{}, {}", files(s.files), human(s.bytes)));
            if s.links > 0 {
                note(ui, &format!("{} link(s) to other places will be left as they are.", s.links));
            }
        }
    }
    ui.add_space(12.0);
    let (ok, enter) = password_pair(
        ui,
        &form.folder,
        &mut form.password,
        &mut form.repeat,
        &mut form.show,
        &mut form.hint,
        &mut form.judged,
    );
    ui.checkbox(&mut form.recovery, "Create a recovery key");
    note(
        ui,
        if form.recovery {
            "A code to keep on paper. It opens the folder if you forget the password."
        } else {
            "Without it, a forgotten password means the files are lost forever. Nobody can recover them."
        },
    );
    ui.add_space(12.0);
    let ready = ok && scan_ok;
    if !(primary(ui, ready, "Lock").clicked() || enter && ready) {
        return Page::Protect(form);
    }
    if form.recovery {
        let key = RecoveryKey::generate();
        let text = key.format();
        return Page::SaveKey { form, key: Arc::new(key), text, saved: false, error: None };
    }
    start_protect(ctx, form, None, settings)
}

fn start_protect(ctx: &egui::Context, form: ProtectForm, key: Option<Arc<RecoveryKey>>, settings: &Settings) -> Page {
    let options = settings.options;
    run(ctx, "Locking", true, move |p| {
        match Vault::create(&form.folder, &form.password, &form.hint, key.as_deref(), options, Kdf::for_this_computer())
        {
            Ok(v) => lock_page(Box::new(v), true, p),
            Err(e) => failed("The folder was not locked", &e.to_string(), Some(form.folder)),
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn save_key(
    ui: &mut Ui,
    ctx: &egui::Context,
    form: ProtectForm,
    key: Arc<RecoveryKey>,
    text: Secret,
    mut saved: bool,
    mut error: Option<String>,
    settings: &Settings,
) -> Page {
    heading(ui, "Save your recovery key");
    ui.label(
        "If you forget the password, this key is the only way back to your files. \
         It is shown only now. Droplock does not keep it or send it anywhere.",
    );
    key_box(ui, &text, &form.folder, &mut error);
    ui.checkbox(&mut saved, "I have stored the key somewhere safe");
    ui.add_space(12.0);
    if primary(ui, saved, "Lock now").clicked() {
        return start_protect(ctx, form, Some(key), settings);
    }
    Page::SaveKey { form, key, text, saved, error }
}

fn key_box(ui: &mut Ui, text: &Secret, folder: &Path, error: &mut Option<String>) {
    ui.add_space(12.0);
    egui::Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(8).inner_margin(16.0).show(ui, |ui| {
        let (a, b) = text.split_at(20);
        ui.add(
            egui::Label::new(RichText::new(format!("{a}\n{b}")).strong().font(FontId::monospace(20.0)))
                .selectable(true),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Copy").on_hover_text("Stays on the clipboard for 30 seconds").clicked() {
                *error = platform::copy_secret(text).err().map(|e| format!("The key could not be copied: {e}"));
            }
            if ui.button("Save as a file…").clicked() {
                *error = save_key_file(text, folder).err();
            }
        });
    });
    if let Some(e) = error {
        ui.colored_label(bad(ui), e.as_str());
    }
    ui.add_space(12.0);
}

fn save_key_file(text: &Secret, folder: &Path) -> Result<(), String> {
    let name = folder.file_name().map_or("drive".into(), |n| n.to_string_lossy());
    let Some(file) = rfd::FileDialog::new()
        .set_file_name(format!("Droplock recovery key for {name}.txt"))
        .add_filter("Text", &["txt"])
        .save_file()
    else {
        return Ok(());
    };
    if file.starts_with(folder) {
        return Err("Save the key outside the folder. Inside, it would be locked away with the files.".into());
    }
    let body = Zeroizing::new(format!(
        "Droplock recovery key\r\n\r\nFolder: {}\r\nKey:    {}\r\n\r\n\
         Anyone who has this key can open the folder. Keep it away from this computer.\r\n",
        folder.display(),
        text.as_str()
    ));
    std::fs::write(&file, body.as_bytes()).map_err(|e| format!("The file could not be saved: {e}"))
}

fn unlock(ui: &mut Ui, ctx: &egui::Context, mut form: UnlockForm) -> Page {
    let state = form.header.state;
    heading(
        ui,
        &match state {
            State::Locked => titled("Unlock", &form.folder),
            State::Open => titled("Lock", &form.folder),
            State::Busy => "Locking or unlocking was not finished".into(),
        },
    );
    folder_label(ui, &form.folder);
    match state {
        State::Locked => {}
        State::Open => drop(ui.label("Enter the password of this folder to lock it again.")),
        State::Busy => drop(ui.label("Nothing is lost. Enter the password to finish or undo.")),
    }
    if form.other_program {
        ui.add_space(8.0);
        ui.colored_label(
            bad(ui),
            "The Droplock.exe in this folder is not the same program as this one. It may be another version, \
             or a fake that steals passwords. Unlock the folder from here, not with that file.",
        );
    }
    ui.add_space(12.0);
    let label = if form.use_recovery { "Recovery key" } else { "Password" };
    let enter = password_field(ui, label, &mut form.secret, form.show || form.use_recovery);
    if !form.use_recovery {
        ui.checkbox(&mut form.show, "Show the password");
        if !form.header.hint.is_empty() {
            if form.show_hint {
                ui.label(format!("Hint: {}", form.header.hint));
            } else if ui.link("Show the hint").clicked() {
                form.show_hint = true;
            }
        }
    }
    if state == State::Open {
        if ui.link("Use a new password").clicked() {
            match vault::forget_password(&form.folder) {
                Ok(()) => return open_folder(ctx, &form.folder),
                Err(e) => form.error = Some(e.to_string()),
            }
        }
    } else if form.header.has_recovery() {
        let text = if form.use_recovery { "Use the password" } else { "Forgot the password? Use the recovery key" };
        if ui.link(text).clicked() {
            form.use_recovery = !form.use_recovery;
            form.secret = Secret::default();
            form.error = None;
        }
    }

    if state == State::Locked && !form.use_recovery {
        ui.add_space(14.0);
        ui.label(RichText::new("How to open it").strong());
        ui.radio_value(&mut form.mode, Mode::Temporary, "Unlock the folder");
        note(ui, "Your files come back. The password is kept for the next time you lock it.");
        ui.radio_value(&mut form.mode, Mode::Complete, "Unlock and remove the password");
        note(ui, "Your files come back. Locking again asks for a new password.");
        if vfs::SUPPORTED {
            let drive = vfs::available();
            ui.add_enabled_ui(drive, |ui| {
                ui.radio_value(&mut form.mode, Mode::Drive, "Open as a virtual drive");
            });
            note(ui, "The folder stays locked and the files appear as a drive until you close Droplock.");
            if !drive {
                winfsp_status(ui);
            }
        }
        if let Some(Ok(s)) = form.new_files.get()
            && s.files > 0
        {
            ui.colored_label(bad(ui), format!("{} new file(s) in this folder are not locked.", s.files));
            ui.radio_value(&mut form.mode, Mode::AddNew, "Lock the new files too");
        }
    }
    if let Some(e) = &form.error {
        ui.add_space(8.0);
        ui.colored_label(bad(ui), e);
    }
    ui.add_space(14.0);
    let button = match state {
        _ if form.use_recovery => "Continue",
        State::Locked if form.mode == Mode::AddNew => "Lock",
        State::Locked => "Unlock",
        State::Open => "Lock",
        State::Busy => "Continue",
    };
    let ready = !form.secret.is_empty();
    let go = (primary(ui, ready, button).clicked() || enter) && ready;
    let change = !form.use_recovery && state != State::Open && ui.link("Change the password instead").clicked();
    let check = state == State::Locked && ui.link("Check the locked files for damage").clicked();
    if (change || check) && !ready {
        form.error =
            Some(format!("Enter the {} first.", if form.use_recovery { "recovery key" } else { "current password" }));
    }
    if !(go || (change || check) && ready) {
        return Page::Unlock(form);
    }

    let parsed = if form.use_recovery { RecoveryKey::parse(&form.secret) } else { None };
    if form.use_recovery && parsed.is_none() {
        form.error = Some("A recovery key has 32 letters and digits. Check for typing mistakes.".into());
        return Page::Unlock(form);
    }
    let then = ctx.clone();
    run(ctx, if check { "Checking" } else { "Opening" }, true, move |p| {
        let opened = match &parsed {
            Some(key) => Vault::open_with_recovery(&form.folder, key),
            None => Vault::open(&form.folder, &form.secret),
        };
        let vault = match opened {
            Ok(mut v) => {
                if settings::is_older_than_seen(v.id(), v.generation()) {
                    v.warnings.push(
                        "This is an older copy of the locked folder than the one last used on this computer. \
                         If you did not restore a backup, somebody else replaced it."
                            .into(),
                    );
                }
                Box::new(v)
            }
            Err(e) => {
                form.error = Some(e.to_string());
                if matches!(e, Error::WrongPassword) {
                    form.secret = Secret::default();
                }
                return Page::Unlock(form);
            }
        };
        if check {
            return check_page(&vault, p);
        }
        if change || form.use_recovery {
            return Page::NewPassword(NewPasswordForm {
                hint: vault.header.hint.clone(),
                // Whoever knew the old password may know the old key as well.
                new_key: vault.header.has_recovery(),
                vault,
                password: Secret::default(),
                repeat: Secret::default(),
                show: false,
                judged: Judged::default(),
            });
        }
        match state {
            // Unlocked before, so running Droplock again means: lock it.
            State::Open => lock_page(vault, false, p),
            State::Busy => {
                let n = vault.totals().0;
                let message = format!("Encrypted at the moment: {}.", files(n));
                Page::Partial { vault, message, problems: Vec::new() }
            }
            State::Locked => match form.mode {
                Mode::Drive => mount_page(vault, &then),
                Mode::Temporary => unlock_page(vault, false, p),
                Mode::Complete => unlock_page(vault, true, p),
                Mode::AddNew => lock_page(vault, false, p),
            },
        }
    })
}

fn new_password(ui: &mut Ui, ctx: &egui::Context, mut form: NewPasswordForm) -> Page {
    heading(ui, "Choose a new password");
    folder_label(ui, &form.vault.folder());
    ui.add_space(12.0);
    let folder = form.vault.folder();
    let (ok, enter) = password_pair(
        ui,
        &folder,
        &mut form.password,
        &mut form.repeat,
        &mut form.show,
        &mut form.hint,
        &mut form.judged,
    );
    ui.checkbox(&mut form.new_key, "Create a new recovery key");
    note(ui, "The previous recovery key stops working. Do this if someone else may have seen it.");
    ui.add_space(8.0);
    note(
        ui,
        "Does someone know the old password? Then also unlock and lock the folder once afterwards. \
         That encrypts everything again with a new key.",
    );
    ui.add_space(12.0);
    if !(primary(ui, ok, "Change the password").clicked() || enter && ok) {
        return Page::NewPassword(form);
    }
    run(ctx, "Changing the password", false, move |_| {
        let folder = form.vault.folder();
        let key = form.new_key.then(RecoveryKey::generate);
        match form.vault.change_password(&form.password, &form.hint, key.as_ref(), Kdf::for_this_computer()) {
            Err(e) => failed("The password was not changed", &e.to_string(), Some(folder)),
            Ok(()) => match key {
                Some(k) => Page::ShowKey { folder, text: k.format(), error: None },
                None => done("Password changed", "The new password works from now on.", Some(folder)),
            },
        }
    })
}

fn busy(ui: &mut Ui, ctx: &egui::Context, job: &Job) {
    ctx.request_repaint_after(Duration::from_millis(100));
    let p = &job.progress;
    let load = |v: &std::sync::atomic::AtomicU64| v.load(Relaxed);
    let (done, total_files) = (load(&p.done_files), load(&p.total_files));
    let (bytes, total) = (load(&p.done_bytes), load(&p.total_bytes));
    heading(ui, &format!("{}…", job.title));
    if total_files == 0 {
        ui.spinner();
        return;
    }
    let part = if total > 0 { bytes as f32 / total as f32 } else { done as f32 / total_files as f32 };
    ui.add(egui::ProgressBar::new(part.min(1.0)).desired_height(10.0).fill(ACCENT));
    ui.add_space(4.0);
    ui.label(format!("{done} of {}, {} of {}", files(total_files), human(bytes), human(total)));
    let seconds = job.started.elapsed().as_secs_f64();
    if seconds > 2.0 {
        ui.weak(format!("{} per second", human((bytes as f64 / seconds) as u64)));
    }
    ui.add_space(12.0);
    if p.cancel.load(Relaxed) {
        ui.weak("Stopping…");
    } else if job.stoppable && secondary(ui, "Stop").clicked() {
        p.cancel.store(true, Relaxed);
    }
}

// --- Building blocks -------------------------------------------------------

fn style(ctx: &egui::Context) {
    // Windows' own fonts cover far more languages than the built-in ones.
    let mut fonts = egui::FontDefinitions::default();
    let dir = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join("Fonts");
    for (i, file) in ["segoeui.ttf", "msyh.ttc", "malgun.ttf"].into_iter().enumerate() {
        if let Ok(bytes) = std::fs::read(dir.join(file)) {
            fonts.font_data.insert(file.into(), Arc::new(egui::FontData::from_owned(bytes)));
            let family = fonts.families.entry(egui::FontFamily::Proportional).or_default();
            family.insert(i.min(family.len()), file.into());
        }
    }
    ctx.set_fonts(fonts);
    let contrast = platform::high_contrast();
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        ctx.style_mut_of(theme, |s| {
            use egui::TextStyle::*;
            s.text_styles.insert(Body, FontId::proportional(15.0));
            s.text_styles.insert(Button, FontId::proportional(15.0));
            s.text_styles.insert(Small, FontId::proportional(13.0));
            s.spacing.item_spacing = vec2(8.0, 6.0);
            s.spacing.button_padding = vec2(12.0, 6.0);
            s.spacing.interact_size.y = 30.0;
            s.spacing.scroll.floating_allocated_width = 12.0; // Keeps the bar off the fields.
            s.visuals.selection.bg_fill = ACCENT.gamma_multiply(if theme == egui::Theme::Dark { 1.0 } else { 0.35 });
            s.visuals.hyperlink_color =
                if theme == egui::Theme::Dark { Color32::from_rgb(110, 200, 214) } else { ACCENT };
            let dark = theme == egui::Theme::Dark;
            s.visuals.weak_text_color = Some(Color32::from_gray(if dark { 172 } else { 88 }));
            s.visuals.widgets.noninteractive.fg_stroke.color = Color32::from_gray(if dark { 226 } else { 32 });
            let w = &mut s.visuals.widgets;
            for v in [&mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open, &mut w.noninteractive] {
                v.corner_radius = CornerRadius::same(6);
            }
            if let Some(c) = &contrast {
                high_contrast(&mut s.visuals, c);
            }
        });
    }
}

/// Uses only the colors that the user has chosen in Windows.
fn high_contrast(v: &mut egui::Visuals, c: &platform::Contrast) {
    let color = |[r, g, b]: [u8; 3]| Color32::from_rgb(r, g, b);
    let (window, text) = (color(c.window), color(c.text));
    v.override_text_color = Some(text);
    v.weak_text_color = Some(text);
    v.hyperlink_color = color(c.link);
    v.selection.bg_fill = color(c.button);
    v.selection.stroke = Stroke::new(1.0, color(c.button_text));
    (v.panel_fill, v.window_fill, v.faint_bg_color, v.extreme_bg_color) = (window, window, window, window);
    let w = &mut v.widgets;
    for (state, width) in [
        (&mut w.noninteractive, 1.0),
        (&mut w.inactive, 1.0),
        (&mut w.open, 1.0),
        (&mut w.hovered, 3.0),
        (&mut w.active, 3.0),
    ] {
        (state.bg_fill, state.weak_bg_fill) = (window, window);
        (state.bg_stroke, state.fg_stroke) = (Stroke::new(width, text), Stroke::new(width, text));
    }
}

fn good(ui: &Ui) -> Color32 {
    if let Some(text) = ui.visuals().override_text_color {
        return text;
    }
    if ui.visuals().dark_mode { Color32::from_rgb(120, 205, 150) } else { Color32::from_rgb(24, 118, 62) }
}

fn bad(ui: &Ui) -> Color32 {
    if let Some(text) = ui.visuals().override_text_color {
        return text;
    }
    if ui.visuals().dark_mode { Color32::from_rgb(245, 150, 125) } else { Color32::from_rgb(180, 50, 25) }
}

fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(24.0).strong());
    ui.add_space(6.0);
}

fn folder_label(ui: &mut Ui, folder: &Path) {
    let text = folder.display().to_string();
    ui.add(egui::Label::new(RichText::new(&text).weak()).truncate()).on_hover_text(text);
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().weak());
}

fn primary(ui: &mut Ui, enabled: bool, text: &str) -> egui::Response {
    let (fill, color) = match ui.visuals().override_text_color {
        Some(_) => (ui.visuals().selection.bg_fill, ui.visuals().selection.stroke.color),
        None => (ACCENT, Color32::WHITE),
    };
    let button = egui::Button::new(RichText::new(text).strong().color(color)).fill(fill);
    ui.add_enabled_ui(enabled, |ui| ui.add_sized(vec2(200.0, 38.0), button)).inner
}

fn secondary(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add_sized(vec2(200.0, 34.0), egui::Button::new(text))
}

/// A labelled one-line password field. Returns true when Enter was pressed.
fn password_field(ui: &mut Ui, label: &str, value: &mut Secret, show: bool) -> bool {
    let id = ui.label(label).id;
    let edit =
        egui::TextEdit::singleline(&mut **value).password(!show).desired_width(f32::INFINITY).margin(vec2(8.0, 7.0));
    let r = ui.add(edit).labelled_by(id);
    // The undo history would keep every version of the password in memory.
    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), r.id) {
        state.clear_undoer();
    }
    // Ready to type right away, like any password prompt.
    if label == "Password" && ui.memory(|m| m.focused().is_none()) {
        r.request_focus();
    }
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

fn text_field(ui: &mut Ui, label: &str, value: &mut String) {
    let id = ui.label(label).id;
    ui.add(egui::TextEdit::singleline(value).desired_width(f32::INFINITY).margin(vec2(8.0, 7.0))).labelled_by(id);
}

fn problem_list(ui: &mut Ui, items: impl Iterator<Item = String>) {
    const SHOWN: usize = 50;
    let items: Vec<String> = items.collect();
    if items.is_empty() {
        return;
    }
    ui.add_space(8.0);
    for item in items.iter().take(SHOWN) {
        ui.label(RichText::new(format!("• {item}")).small());
    }
    if items.len() > SHOWN {
        note(ui, &format!("and {} more", items.len() - SHOWN));
    }
}
