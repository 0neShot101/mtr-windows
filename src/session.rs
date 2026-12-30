// SPDX-License-Identifier: GPL-2.0-only
// Based on ui/select.c and ui/mtr.c of mtr, rewritten in Rust and changed for mtr-windows in 2026.
// Copyright (C) 1997,1998 Matt Kimball

//! Runs traces: schedules probes, handles events and drives the chosen output.

use std::fmt;
use std::io::{self, IsTerminal, Read, Write};
use std::net::IpAddr;
use std::path::{Path as FilePath, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::ansi_support::supports_ansi;
use ratatui::crossterm::event::{self, KeyCode, KeyEvent, KeyEventKind};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::core::BOOL;

use crate::address::{self, AddressError, Family, Resolved};
use crate::analysis::{Finding, Names, Status, route};
use crate::background::{self, BackgroundError};
use crate::cli::{Mode, Options, Target, seconds, use_color};
use crate::monitor::{Diagnosis, Monitor, Need};
use crate::output::log::{Format, LogFile};
use crate::output::{self, Context, address_label};
use crate::probe::{self, Engine};
use crate::resolve::Resolver;
use crate::trace::{Destination, ProbeRequest, ProbeResult, Protocol, Trace};
use crate::tui::view::{self, View};
use crate::tui::{Action, Screen, TCP_UNSUPPORTED, TOS_WARNING};

const REDRAW_INTERVAL: Duration = Duration::from_millis(100);
const CLOCK_INTERVAL: Duration = Duration::from_secs(1);
const LOOKUP_PATIENCE: Duration = Duration::from_secs(5);

/// Pause before the next attempt when a log finds no network to trace on.
const RETRY_INTERVAL: Duration = Duration::from_secs(10);

const EXIT_FAILURE: u8 = 1;
const EXIT_CHECK_UNKNOWN: u8 = 3;
const EXIT_INTERRUPTED: u8 = 130;

pub enum Event {
    Probe(ProbeResult),
    Name {
        address: IpAddr,
        name: Option<String>,
    },
    Asn {
        address: IpAddr,
        items: Option<Vec<String>>,
    },
    Key(KeyEvent),
    Resize,
    StdinClosed,
    Interrupt,
}

#[derive(Debug)]
pub enum SessionError {
    NotATerminal,
    TcpUnsupported,
    Address(AddressError),
    Background(BackgroundError),
    /// The operating system refused something that every trace needs.
    System {
        action: &'static str,
        source: io::Error,
    },
    Output(io::Error),
    File {
        path: PathBuf,
        source: io::Error,
    },
}

impl SessionError {
    /// The reader of our output went away, which needs no message.
    pub fn is_broken_pipe(&self) -> bool {
        matches!(self, SessionError::Output(source) if source.kind() == io::ErrorKind::BrokenPipe)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::NotATerminal => {
                formatter.write_str("standard output is not a terminal; use --report")
            }
            SessionError::TcpUnsupported => formatter.write_str(TCP_UNSUPPORTED),
            SessionError::Address(error) => error.fmt(formatter),
            SessionError::Background(error) => error.fmt(formatter),
            SessionError::System { action, source } => {
                write!(formatter, "{action}: {}", probe::io_error_text(source))
            }
            SessionError::Output(source) => {
                write!(formatter, "write error: {}", probe::io_error_text(source))
            }
            SessionError::File { path, source } => write!(
                formatter,
                "cannot write {}: {}",
                path.display(),
                probe::io_error_text(source)
            ),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<AddressError> for SessionError {
    fn from(error: AddressError) -> Self {
        SessionError::Address(error)
    }
}

impl From<BackgroundError> for SessionError {
    fn from(error: BackgroundError) -> Self {
        SessionError::Background(error)
    }
}

type Result<T, E = SessionError> = std::result::Result<T, E>;

fn system(action: &'static str) -> impl FnOnce(io::Error) -> SessionError {
    move |source| SessionError::System { action, source }
}

/// Traces every target and returns the exit code.
pub fn run(options: Options) -> Result<u8> {
    if options.mode == Mode::Live && !io::stdout().is_terminal() {
        return Err(SessionError::NotATerminal);
    }

    address::start_winsock().map_err(system("cannot start networking"))?;

    if options.trace.protocol == Protocol::Tcp && probe::check_tcp_support().is_err() {
        return Err(SessionError::TcpUnsupported);
    }

    if options.trace.tos != 0 {
        eprintln!("mtr: warning: {TOS_WARNING}");
    }

    let targets = resolve_targets(&options)?;
    let (sender, events) = mpsc::channel();
    let engine = Engine::start(sender.clone()).map_err(system("cannot open probe sockets"))?;
    let mut resolver = Resolver::start(&sender, &options.provider4, &options.provider6)
        .map_err(system("cannot start name lookups"))?;

    handle_interrupts(sender.clone())?;
    let log = open_log(&options, &sender)?;

    if options.mode.is_interactive() {
        read_keys(options.mode, sender)?;
    }

    let local_host = address::local_host_name();
    let mut results = Results {
        log,
        ..Results::default()
    };
    let mut tracer = Tracer {
        options: &options,
        local_host: &local_host,
        engine: &engine,
        resolver: &mut resolver,
        events: &events,
    };
    let mut end = End::Finished;

    for group in group_targets(&options, targets) {
        let targets = usable_targets(group, &mut results);

        if targets.is_empty() {
            continue;
        }

        end = if options.log.is_some() {
            tracer.log_until_stopped(&targets, &mut results)?
        } else {
            tracer.session(&targets)?.run(&mut results)?
        };

        if end == End::Interrupted {
            break;
        }
    }

    results.save(options.html.as_deref())?;
    Ok(results.exit_code(end, options.check))
}

fn open_log(options: &Options, events: &Sender<Event>) -> Result<Option<LogFile>> {
    let Some(folder) = &options.log else {
        return Ok(None);
    };
    let format = match options.mode {
        Mode::Json => Format::Json,
        _ => Format::Text,
    };
    let log =
        LogFile::open(folder, format, options.log_size, options.log_files).map_err(|source| {
            BackgroundError::Folder {
                path: folder.clone(),
                source,
            }
        })?;
    background::claim(folder, events.clone())?;

    Ok(Some(log))
}

/// What all sessions share.
struct Tracer<'a> {
    options: &'a Options,
    local_host: &'a str,
    engine: &'a Engine,
    resolver: &'a mut Resolver,
    events: &'a Receiver<Event>,
}

impl Tracer<'_> {
    fn session(&mut self, targets: &[(Target, Resolved)]) -> Result<Session<'_>> {
        Session::new(
            self.options.clone(),
            targets,
            self.local_host,
            self.engine,
            self.resolver,
            self.events,
        )
    }

    /// Traces in periods, each with fresh statistics, so that a record tells about its own time.
    fn log_until_stopped(
        &mut self,
        targets: &[(Target, Resolved)],
        results: &mut Results,
    ) -> Result<End> {
        // Mistakes in the options show here. Later failures come from the network and may pass.
        let mut session = self.session(targets);

        if session.is_ok() {
            background::announce_ready();
        }

        if session.is_ok() && !background::is_child() {
            eprintln!("mtr: writing logs, press Ctrl+C to stop");
        }

        let mut is_started = false;

        loop {
            let end = match session {
                Ok(session) => session.run(results)?,
                Err(error) if is_started => {
                    results.log_failure(&error);
                    self.pause(RETRY_INTERVAL)
                }
                Err(error) => return Err(error),
            };

            if end == End::Interrupted {
                return Ok(end);
            }

            is_started = true;
            session = self.session(targets);
        }
    }

    fn pause(&mut self, duration: Duration) -> End {
        let deadline = Instant::now() + duration;
        receive_lookups(self.resolver, self.events, deadline, |_| false)
    }
}

/// Handles results of lookups until all are there or the deadline has passed. Ctrl+C ends it.
fn receive_lookups(
    resolver: &mut Resolver,
    events: &Receiver<Event>,
    deadline: Instant,
    is_done: impl Fn(&Resolver) -> bool,
) -> End {
    while !is_done(resolver) {
        let timeout = deadline.saturating_duration_since(Instant::now());

        match events.recv_timeout(timeout) {
            Ok(Event::Name { address, name }) => resolver.finish_name(address, name),
            Ok(Event::Asn { address, items }) => resolver.finish_ipinfo(address, items),
            Ok(Event::Interrupt) => return End::Interrupted,
            Err(_) => return End::Finished,
            Ok(_) => {}
        }
    }

    End::Finished
}

/// Drops targets that resolved to no real address.
fn usable_targets(
    group: Vec<(Target, Resolved)>,
    results: &mut Results,
) -> Vec<(Target, Resolved)> {
    let (usable, unusable): (Vec<_>, Vec<_>) = group
        .into_iter()
        .partition(|(_, resolved)| !resolved.address.is_unspecified());

    if !unusable.is_empty() {
        eprintln!("mtr: Unable to start net module");
        results.has_failure = true;
    }

    usable
}

/// Exit codes that Nagios-compatible monitors expect.
fn check_code(status: Status) -> u8 {
    match status {
        Status::Ok => 0,
        Status::Warning => 1,
        Status::Critical => 2,
        Status::Unknown => EXIT_CHECK_UNKNOWN,
    }
}

/// Targets traced at the same time form one group.
fn group_targets(
    options: &Options,
    targets: Vec<(Target, Resolved)>,
) -> Vec<Vec<(Target, Resolved)>> {
    if options.parallel || options.mode.is_interactive() {
        return vec![targets];
    }

    targets.into_iter().map(|target| vec![target]).collect()
}

/// What the finished sessions leave for the end of the program.
#[derive(Default)]
struct Results {
    /// HTML sections, one per target.
    sections: Vec<String>,
    comparison: Option<Finding>,
    worst: Option<Status>,
    /// A target could not be traced at all.
    has_failure: bool,
    /// Takes the results in place of standard output.
    log: Option<LogFile>,
}

impl Results {
    fn log_failure(&self, error: &SessionError) {
        if let Some(log) = &self.log {
            let time = output::timestamp();
            append(
                log,
                &output::log::failure(log.format(), &time, &error.to_string()),
            );
        }
    }

    fn exit_code(&self, end: End, is_check: bool) -> u8 {
        if end == End::Interrupted {
            return EXIT_INTERRUPTED;
        }

        match (is_check, self.has_failure, self.worst) {
            (true, false, Some(status)) => check_code(status),
            (true, _, _) => EXIT_CHECK_UNKNOWN,
            (false, true, _) => EXIT_FAILURE,
            (false, false, _) => 0,
        }
    }

    fn save(&self, path: Option<&FilePath>) -> Result<()> {
        let Some(path) = path else {
            return Ok(());
        };

        write_file(
            path,
            &output::html::document(&self.sections, self.comparison.as_ref()),
        )?;
        eprintln!("mtr: saved {}", path.display());
        Ok(())
    }
}

/// A full disk must not end a trace that may run for weeks, so this only warns.
fn append(log: &LogFile, record: &str) {
    if let Err(error) = log.append(record) {
        // Nobody may be left to read the warning.
        let _ = writeln!(
            io::stderr(),
            "mtr: cannot write the log: {}",
            probe::io_error_text(&error)
        );
    }
}

fn write_file(path: &FilePath, text: &str) -> Result<()> {
    std::fs::write(path, text).map_err(|source| SessionError::File {
        path: path.to_owned(),
        source,
    })
}

/// Resolves the targets to trace. Reports printed one after another must share one address
/// family, as in upstream.
fn resolve_targets(options: &Options) -> Result<Vec<(Target, Resolved)>> {
    let is_simultaneous = options.parallel || options.mode == Mode::Live;
    let count = if options.mode == Mode::Split {
        1
    } else {
        options.targets.len()
    };
    let mut family = options.family;
    let mut resolved = Vec::with_capacity(count);

    for target in &options.targets[..count] {
        let result = address::resolve(&target.name, family);

        if count > 1 && !is_simultaneous && matches!(result, Err(AddressError::WrongFamily { .. }))
        {
            eprintln!("mtr: multiple report targets must use the same address family");
        }

        let address = result?;

        if !is_simultaneous {
            family = Some(Family::of(address.address));
        }

        resolved.push((target.clone(), address));
    }

    Ok(resolved)
}

static INTERRUPTS: OnceLock<Sender<Event>> = OnceLock::new();

fn handle_interrupts(events: Sender<Event>) -> Result<()> {
    // `run` is called once, so the cell is always empty here.
    let _ = INTERRUPTS.set(events);

    // SAFETY: the handler is a function that lives as long as the process. Windows runs it on
    // another thread, where it only uses a `Sync` cell that holds a `Sender`.
    let status = unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) };

    if status == 0 {
        return Err(system("cannot handle Ctrl+C")(io::Error::last_os_error()));
    }

    Ok(())
}

/// Windows calls this on a thread of its own. It must not panic.
///
/// # Safety
///
/// It has no requirements; it is `unsafe` only because the system's handler type is.
unsafe extern "system" fn on_console_event(kind: u32) -> BOOL {
    if !matches!(kind, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        return 0;
    }

    let is_sent = INTERRUPTS
        .get()
        .is_some_and(|events| events.send(Event::Interrupt).is_ok());

    i32::from(is_sent)
}

/// Reads keys on a thread that ends with the process.
fn read_keys(mode: Mode, events: Sender<Event>) -> Result<()> {
    let is_console = mode == Mode::Live || io::stdin().is_terminal();
    let reader = if is_console {
        read_console_keys
    } else {
        read_piped_keys
    };

    thread::Builder::new()
        .name("keys".to_owned())
        .spawn(move || reader(&events))
        .map(drop)
        .map_err(system("cannot read the keyboard"))
}

fn read_console_keys(events: &Sender<Event>) {
    loop {
        let event = match event::read() {
            // Windows reports both press and release; acting on both would double every key.
            Ok(event::Event::Key(key)) if key.kind != KeyEventKind::Release => Event::Key(key),
            Ok(event::Event::Resize(..)) => Event::Resize,
            Ok(_) => continue,
            Err(_) => Event::StdinClosed,
        };
        let is_closed = matches!(event, Event::StdinClosed);

        if events.send(event).is_err() || is_closed {
            return;
        }
    }
}

fn read_piped_keys(events: &Sender<Event>) {
    for byte in io::stdin().lock().bytes() {
        let Ok(byte) = byte else {
            break;
        };
        let key = KeyEvent::from(KeyCode::Char(char::from(byte)));

        if events.send(Event::Key(key)).is_err() {
            return;
        }
    }

    // A closed channel means that the program is ending anyway.
    let _ = events.send(Event::StdinClosed);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Finished,
    Interrupted,
}

/// Puts the terminal back when dropped, on every path out.
struct LiveTerminal(DefaultTerminal);

impl LiveTerminal {
    fn open() -> Result<Self> {
        ratatui::try_init().map(Self).map_err(|source| {
            ratatui::restore();
            SessionError::Output(source)
        })
    }
}

impl Drop for LiveTerminal {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

enum Frontend {
    Live {
        terminal: Box<LiveTerminal>,
        screen: Screen,
        color: bool,
    },
    Split(output::split::Log),
    Raw(output::raw::Log),
    /// Prints only when the trace is over.
    Report,
}

struct Session<'a> {
    options: Options,
    local_host: &'a str,
    engine: &'a Engine,
    resolver: &'a mut Resolver,
    events: &'a Receiver<Event>,
    /// Targets traced at the same time; never empty.
    monitors: Vec<Monitor>,
    frontend: Frontend,
    is_paused: bool,
    has_changed: bool,
    last_redraw: Option<Instant>,
    /// Latest time to save a requested report, even if lookups are still running.
    export_deadline: Option<Instant>,
}

impl<'a> Session<'a> {
    fn new(
        options: Options,
        targets: &[(Target, Resolved)],
        local_host: &'a str,
        engine: &'a Engine,
        resolver: &'a mut Resolver,
        events: &'a Receiver<Event>,
    ) -> Result<Self> {
        let mut monitors = targets
            .iter()
            .map(|(target, resolved)| open_monitor(&options, target, resolved))
            .collect::<Result<Vec<_>>>()?;
        let share = options.interval / monitors.len() as f64;

        for (index, monitor) in monitors.iter_mut().enumerate() {
            monitor.delay_start(seconds(share * index as f64));
        }

        let frontend = match options.mode {
            Mode::Live => Frontend::Live {
                terminal: Box::new(LiveTerminal::open()?),
                screen: Screen::new(options.diagnosis.resolve(true)),
                color: use_color(options.color),
            },
            Mode::Split => Frontend::Split(output::split::Log::default()),
            Mode::Raw => Frontend::Raw(output::raw::Log::default()),
            Mode::Report | Mode::Json | Mode::Xml | Mode::Csv | Mode::Check => Frontend::Report,
        };

        if options.mode == Mode::Report && options.log.is_none() {
            print(&format!("Start: {}\n", output::timestamp()))?;
        }

        Ok(Self {
            options,
            local_host,
            engine,
            resolver,
            events,
            monitors,
            frontend,
            is_paused: false,
            has_changed: true,
            last_redraw: None,
            export_deadline: None,
        })
    }

    /// Traces the targets and prints the results.
    fn run(mut self, results: &mut Results) -> Result<End> {
        let traced = self.trace_targets()?;
        let finished = self.finish(results)?;

        Ok(if finished == End::Interrupted {
            finished
        } else {
            traced
        })
    }

    fn trace_targets(&mut self) -> Result<End> {
        loop {
            let now = Instant::now();
            self.export_when_ready(now);

            if self
                .redraw_deadline()
                .is_some_and(|deadline| now >= deadline)
            {
                self.redraw()?;
                self.last_redraw = Some(now);
                self.has_changed = false;
            }

            let mut wake = self.redraw_deadline();
            let mut is_finished = true;

            for index in 0..self.monitors.len() {
                let need = self.monitors[index].poll(now, &self.options, self.is_paused);
                let next = match need {
                    Need::Finished => continue,
                    Need::Wait(until) => until,
                    Need::Send => {
                        self.send_next(index, now)?;
                        // More probes may be due, but waiting events come first.
                        Some(now)
                    }
                };

                is_finished = false;
                wake = [wake, next].into_iter().flatten().min();
            }

            if is_finished {
                return Ok(End::Finished);
            }

            if let Some(end) = self.wait(wake)? {
                return Ok(end);
            }
        }
    }

    fn send_next(&mut self, index: usize, now: Instant) -> Result<()> {
        self.has_changed = true;

        let Some(request) = self.monitors[index].next_probe(now, &self.options) else {
            return Ok(());
        };

        self.log_sent(&request)?;
        self.engine.send(request);
        Ok(())
    }

    fn log_sent(&self, request: &ProbeRequest) -> Result<()> {
        if !matches!(self.frontend, Frontend::Raw(_)) {
            return Ok(());
        }

        let hop = usize::from(request.ttl) - 1;
        print(&output::raw::sent(hop, request.token.sequence))
    }

    /// When the screen may be drawn next; `None` for outputs without one.
    fn redraw_deadline(&self) -> Option<Instant> {
        if !self.options.mode.is_interactive() {
            return None;
        }

        let Some(last) = self.last_redraw else {
            return Some(Instant::now());
        };
        let interval = if self.has_changed {
            REDRAW_INTERVAL
        } else {
            CLOCK_INTERVAL
        };

        Some(last + interval)
    }

    fn redraw(&mut self) -> Result<()> {
        self.request_route_lookups();

        match &mut self.frontend {
            Frontend::Live {
                terminal,
                screen,
                color,
            } => {
                let view = View {
                    screen,
                    options: &self.options,
                    monitors: &self.monitors,
                    names: &self.resolver.cache,
                    local_host: self.local_host,
                    time: &output::timestamp(),
                    color: *color,
                };
                terminal
                    .0
                    .draw(|frame| view::draw(frame, &view))
                    .map(drop)
                    .map_err(SessionError::Output)
            }
            Frontend::Split(log) => {
                let context = context(
                    &self.options,
                    &self.monitors[0],
                    self.resolver,
                    self.local_host,
                );
                print(&log.update(&context))
            }
            Frontend::Raw(_) | Frontend::Report => Ok(()),
        }
    }

    /// Waits for events until `wake` and handles all that are ready.
    fn wait(&mut self, wake: Option<Instant>) -> Result<Option<End>> {
        let timeout = wake.map(|wake| wake.saturating_duration_since(Instant::now()));
        let received = match timeout {
            Some(timeout) => self.events.recv_timeout(timeout),
            None => self
                .events
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
        };
        let Ok(mut event) = received else {
            // The interrupt handler keeps a sender, so this can only be a timeout.
            return Ok(None);
        };

        loop {
            if let Some(end) = self.handle(event)? {
                return Ok(Some(end));
            }

            match self.events.try_recv() {
                Ok(next) => event = next,
                Err(_) => return Ok(None),
            }
        }
    }

    fn handle(&mut self, event: Event) -> Result<Option<End>> {
        self.has_changed = true;

        match event {
            Event::Probe(result) => self.record(&result)?,
            Event::Name { address, name } => self.resolver.finish_name(address, name),
            Event::Asn { address, items } => self.resolver.finish_ipinfo(address, items),
            Event::Key(key) => return self.handle_key(key),
            Event::Resize => {}
            Event::StdinClosed => return Ok(Some(End::Finished)),
            Event::Interrupt => return Ok(Some(End::Interrupted)),
        }

        Ok(None)
    }

    fn record(&mut self, result: &ProbeResult) -> Result<()> {
        // Each trace ignores results that belong to another one.
        let recorded = self
            .monitors
            .iter_mut()
            .enumerate()
            .find_map(|(index, monitor)| Some((index, monitor.trace.record(result)?)));
        let Some((index, recorded)) = recorded else {
            return Ok(());
        };

        if recorded.new_address {
            self.request_lookups(recorded.address);
        }

        let context = context(
            &self.options,
            &self.monitors[index],
            self.resolver,
            self.local_host,
        );

        if let Frontend::Raw(log) = &mut self.frontend {
            print(&log.answered(&context, &recorded, result.token.sequence))?;
        }

        Ok(())
    }

    fn request_lookups(&mut self, address: IpAddr) {
        if self.options.dns {
            self.resolver.request_name(address);
        }

        if !self.options.ipinfo.is_empty() {
            self.resolver.request_ipinfo(address);
        }
    }

    fn request_all_lookups(&mut self) {
        for address in self
            .monitors
            .iter()
            .flat_map(route_addresses)
            .collect::<Vec<_>>()
        {
            self.request_lookups(address);
        }
    }

    /// Asks which networks a changed route uses, to tell a new provider from a detour. Nothing
    /// is asked while routes are stable or when lookups are switched off.
    fn request_route_lookups(&mut self) {
        if !self.options.dns {
            return;
        }

        let addresses: Vec<IpAddr> = self
            .monitors
            .iter()
            .filter(|monitor| !route::events(&monitor.trace).is_empty())
            .flat_map(route_addresses)
            .collect();

        for address in addresses {
            self.resolver.request_ipinfo(address);
        }
    }

    fn request_network_lookups(&mut self) {
        if !self.options.dns {
            return;
        }

        for address in self
            .monitors
            .iter()
            .flat_map(route_addresses)
            .collect::<Vec<_>>()
        {
            self.resolver.request_ipinfo(address);
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Result<Option<End>> {
        let action = match &mut self.frontend {
            Frontend::Live { screen, .. } => {
                screen.handle_key(key, &mut self.options, &mut self.monitors)
            }
            _ => split_action(key.code, &mut self.monitors[0].trace),
        };

        match action {
            Action::None | Action::Reset => {}
            Action::Quit => return Ok(Some(End::Finished)),
            Action::Pause => self.is_paused = true,
            Action::Resume => self.is_paused = false,
            Action::Bell => print("\x07")?,
            Action::Export => self.request_export(),
            Action::Clear => {
                if let Frontend::Live { terminal, .. } = &mut self.frontend {
                    terminal.0.clear().map_err(SessionError::Output)?;
                }
            }
        }

        // The key may have switched on AS information.
        self.request_all_lookups();
        Ok(None)
    }

    /// Asks for the network owners that the report names. The trace goes on meanwhile.
    fn request_export(&mut self) {
        self.request_network_lookups();
        self.export_deadline = Some(Instant::now() + LOOKUP_PATIENCE);
        self.show_status("Saving the report...".to_owned());
    }

    /// Saves a requested HTML report once its lookups are done.
    fn export_when_ready(&mut self, now: Instant) {
        let is_ready = self
            .export_deadline
            .is_some_and(|deadline| self.resolver.pending() == 0 || now >= deadline);

        if !is_ready {
            return;
        }

        self.export_deadline = None;
        let status = match self.write_snapshot() {
            Ok(path) => format!("Saved {}", path.display()),
            Err(error) => error.to_string(),
        };
        self.show_status(status);
    }

    fn show_status(&mut self, status: String) {
        self.has_changed = true;

        if let Frontend::Live { screen, .. } = &mut self.frontend {
            screen.show_status(status);
        }
    }

    fn write_snapshot(&self) -> Result<PathBuf> {
        let diagnosis = self.diagnose();
        let sections = self.html_sections(&diagnosis.findings)?;
        let comparison = diagnosis.comparison;
        let path =
            std::path::absolute(snapshot_name(&self.monitors[0].name)).map_err(|source| {
                SessionError::System {
                    action: "cannot find the current directory",
                    source,
                }
            })?;

        write_file(
            &path,
            &output::html::document(&sections, comparison.as_ref()),
        )?;
        Ok(path)
    }

    fn context<'b>(&'b self, monitor: &'b Monitor) -> Context<'b> {
        context(&self.options, monitor, self.resolver, self.local_host)
    }

    fn diagnose(&self) -> Diagnosis {
        let names = Names {
            label: &|address| {
                address_label(
                    &self.resolver.cache,
                    self.options.dns,
                    self.options.show_ips,
                    address,
                )
            },
            asn: &|address| self.resolver.cache.asn(address).map(str::to_owned),
        };

        Diagnosis::new(&self.monitors, &names)
    }

    fn html_sections(&self, diagnoses: &[Vec<Finding>]) -> Result<Vec<String>> {
        self.monitors
            .iter()
            .zip(diagnoses)
            .map(|(monitor, findings)| {
                output::html::section(&self.context(monitor), findings).map_err(json_error)
            })
            .collect()
    }

    /// Leaves the live screen, prints the final report and keeps what the end of the program
    /// needs.
    fn finish(mut self, results: &mut Results) -> Result<End> {
        for monitor in &mut self.monitors {
            monitor.trace.end_transit();
        }

        self.frontend = Frontend::Report;

        let mode = match self.options.mode {
            Mode::Live if self.options.report_on_exit => Mode::Report,
            mode => mode,
        };
        let is_silent = matches!(mode, Mode::Live | Mode::Split | Mode::Raw);
        let needs_result = self.options.check || self.options.html.is_some();

        if is_silent && !needs_result {
            return Ok(End::Finished);
        }

        self.request_all_lookups();
        self.request_route_lookups();

        if self.options.html.is_some() {
            self.request_network_lookups();
        }

        let end = self.await_lookups();
        let Diagnosis {
            findings: diagnoses,
            comparison,
        } = self.diagnose();

        if let Some(log) = &results.log {
            append(
                log,
                &self.log_records(log.format(), &diagnoses, comparison.as_ref()),
            );
            return Ok(end);
        }

        if !is_silent {
            self.print_results(mode, &diagnoses, comparison.as_ref())?;
        }

        if self.options.html.is_some() {
            results.sections.extend(self.html_sections(&diagnoses)?);
        }

        let worst = diagnoses.iter().map(|findings| Status::of(findings)).max();
        results.worst = results.worst.max(worst);
        results.comparison = comparison;
        Ok(end)
    }

    fn log_records(
        &self,
        format: Format,
        diagnoses: &[Vec<Finding>],
        comparison: Option<&Finding>,
    ) -> String {
        let time = output::timestamp();
        let mut text: String = self
            .monitors
            .iter()
            .zip(diagnoses)
            .map(|(monitor, findings)| {
                output::log::record(format, &time, &self.context(monitor), findings)
            })
            .collect();

        if let Some(finding) = comparison {
            text.push_str(&output::log::comparison(format, &time, finding));
        }

        text
    }

    fn print_results(
        &self,
        mode: Mode,
        diagnoses: &[Vec<Finding>],
        comparison: Option<&Finding>,
    ) -> Result<()> {
        if mode == Mode::Json {
            return print(&self.json_report(diagnoses, comparison)?);
        }

        for (monitor, findings) in self.monitors.iter().zip(diagnoses) {
            let context = self.context(monitor);
            let text = match mode {
                Mode::Xml => output::xml::render(&context),
                Mode::Csv => output::csv::render(&context, chrono::Utc::now().timestamp()),
                Mode::Check => output::check::line(&context, findings),
                _ => self.text_report(&context, findings),
            };
            print(&text)?;

            if let Some(code) = monitor.trace.send_error() {
                eprintln!("mtr: cannot send probes: {}", probe::error_text(code));
            }
        }

        match (mode, comparison) {
            (Mode::Check, Some(finding)) => print(&format!("MTR COMPARISON - {finding}\n")),
            (Mode::Report, Some(finding)) if self.shows_diagnosis() => {
                let findings = std::slice::from_ref(finding);
                print(&output::report::render_findings(
                    "Comparison",
                    findings,
                    self.uses_color(),
                ))
            }
            _ => Ok(()),
        }
    }

    /// One document per target as in upstream, or a single one for targets traced together.
    fn json_report(
        &self,
        diagnoses: &[Vec<Finding>],
        comparison: Option<&Finding>,
    ) -> Result<String> {
        let has_diagnosis = self.options.diagnosis.resolve(false);
        let mut reports: Vec<serde_json::Value> = self
            .monitors
            .iter()
            .zip(diagnoses)
            .map(|(monitor, findings)| {
                let findings = has_diagnosis.then_some(findings.as_slice());
                output::json::report(&self.context(monitor), findings)
            })
            .collect();

        let document = if !self.options.parallel {
            reports.swap_remove(0)
        } else {
            let mut document = serde_json::json!({ "reports": reports });

            if has_diagnosis {
                document["comparison"] = comparison.map(output::json::finding).into();
            }

            document
        };

        output::json::to_text(&document).map_err(json_error)
    }

    fn shows_diagnosis(&self) -> bool {
        self.options.diagnosis.resolve(io::stdout().is_terminal())
    }

    fn uses_color(&self) -> bool {
        // Older consoles need escape codes switched on, which this call also does.
        use_color(self.options.color) && (!io::stdout().is_terminal() || supports_ansi())
    }

    fn text_report(&self, context: &Context<'_>, findings: &[Finding]) -> String {
        let color = self.uses_color();
        let mut text = String::new();

        if self.monitors.len() > 1 {
            text.push_str(&format!(
                "\nTarget: {} ({})\n",
                context.target_name,
                context.trace.target()
            ));
        }

        text.push_str(&output::report::render(context, color));

        if self.shows_diagnosis() {
            text.push_str(&output::report::render_findings(
                "Diagnosis",
                findings,
                color,
            ));
        }

        text
    }

    /// Gives running lookups a moment to end. Another Ctrl+C stops the wait.
    fn await_lookups(&mut self) -> End {
        let deadline = Instant::now() + LOOKUP_PATIENCE;

        receive_lookups(self.resolver, self.events, deadline, |resolver| {
            resolver.pending() == 0
        })
    }
}

fn open_monitor(options: &Options, target: &Target, resolved: &Resolved) -> Result<Monitor> {
    let requested = address::requested_source(
        options.source.as_deref(),
        options.interface.as_deref(),
        resolved.address,
    )?;
    let local_address = match requested {
        Some(address) => address,
        None => address::default_source(resolved)?,
    };
    let unspecified = Family::of(resolved.address).unspecified();
    let destination = Destination {
        target: resolved.address,
        scope_id: resolved.scope_id,
        source: requested.unwrap_or(unspecified),
    };
    let mut settings = options.trace.clone();
    settings.port = target.port.or(settings.port);

    Ok(Monitor::new(
        target.name.clone(),
        local_address,
        Trace::new(settings, destination),
    ))
}

fn context<'b>(
    options: &'b Options,
    monitor: &'b Monitor,
    resolver: &'b Resolver,
    local_host: &'b str,
) -> Context<'b> {
    Context {
        options,
        trace: &monitor.trace,
        names: &resolver.cache,
        target_name: &monitor.name,
        local_host,
        local_address: monitor.local_address,
    }
}

fn route_addresses(monitor: &Monitor) -> impl Iterator<Item = IpAddr> + '_ {
    let trace = &monitor.trace;

    trace
        .visible()
        .flat_map(|at| trace.hop(at).addresses.iter().copied())
}

/// File name for a report saved from the live screen.
fn snapshot_name(target: &str) -> String {
    let safe: String = target
        .chars()
        .map(|character| match character {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' => character,
            _ => '-',
        })
        .collect();

    format!(
        "mtr-{safe}-{}.html",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    )
}

fn json_error(error: serde_json::Error) -> SessionError {
    SessionError::Output(error.into())
}

/// Keys understood in split mode, where only these have an effect.
fn split_action(code: KeyCode, trace: &mut Trace) -> Action {
    match code {
        KeyCode::Char('q' | 'Q' | '\x03') => Action::Quit,
        KeyCode::Char('p' | 'P') => Action::Pause,
        KeyCode::Char(' ') => Action::Resume,
        KeyCode::Char('r' | 'R') => {
            trace.reset();
            Action::None
        }
        _ => Action::None,
    }
}

fn print(text: &str) -> Result<()> {
    let mut output = io::stdout().lock();

    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(SessionError::Output)
}
