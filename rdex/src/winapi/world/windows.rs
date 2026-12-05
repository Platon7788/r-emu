//! The windows of a program, and what Windows tells their procedures. Nothing is drawn.

use std::collections::{BTreeMap, VecDeque};

use remu64::Result;

use super::hooks;
use super::messages::Queues;
use super::{Row, allocate, grow, text_at, world_of};
use crate::winapi::record::Record;
use crate::winapi::{ApiCall, ShimAbi, probe_work};

pub(super) const INVALID_WINDOW: u32 = 1400;
const ACCESS_DENIED: u32 = 5;
const INVALID_PARAMETER: u32 = 87;
const NO_CLASS: u32 = 1407;
const CLASS_EXISTS: u32 = 1410;
const NO_SUCH_CLASS: u32 = 1411;
const CLASS_HAS_WINDOWS: u32 = 1412;
const INVALID_INDEX: u32 = 1413;

pub(super) const CREATE: u32 = 1;
const DESTROY: u32 = 2;
const MOVE: u32 = 3;
const SIZE: u32 = 5;
const ACTIVATE: u32 = 6;
const SET_FOCUS: u32 = 7;
const KILL_FOCUS: u32 = 8;
pub(super) const SET_TEXT: u32 = 0xC;
pub(super) const GET_TEXT: u32 = 0xD;
pub(super) const GET_LENGTH: u32 = 0xE;
const SHOW: u32 = 0x18;
const ACTIVATE_PROGRAM: u32 = 0x1C;
const GET_LIMITS: u32 = 0x24;
pub(super) const NC_CREATE: u32 = 0x81;
const NC_DESTROY: u32 = 0x82;
const NC_SIZE: u32 = 0x83;
pub(super) const NC_ACTIVATE: u32 = 0x86;
const BEFORE_DESTROY: u32 = 0x90;
const TELL_PARENT: u32 = 0x210;

const POPUP: u32 = 0x8000_0000;
const CHILD: u32 = 0x4000_0000;
const VISIBLE: u32 = 0x1000_0000;
const DISABLED: u32 = 0x0800_0000;
const CLIP_SIBLINGS: u32 = 0x0400_0000;
const CAPTION: u32 = 0x00C0_0000;
const DIALOG_FRAME: u32 = 0x0040_0000;
const THICK_FRAME: u32 = 0x0004_0000;
const BORDER: u32 = 0x0080_0000;
const WINDOW_EDGE: u32 = 0x100;
/// `CW_USEDEFAULT`.
const ANYWHERE: i32 = i32::MIN;
/// The parent of windows that only get messages.
const MESSAGES_ONLY: u64 = 0xFFFF_FFFD;

pub(super) const DESKTOP: u64 = 0x10010;
pub(super) const SCREEN: [i32; 2] = [1920, 1080];
const FIRST: u64 = 0x2_0000;
const MOST_EXTRA: u32 = 0x1000;

/// The windows that others have: their numbers, classes, texts and owners.
#[rustfmt::skip]
const OTHERS: [(u64, &str, &str, (u32, u64)); 3] = [
    (DESKTOP, "#32769", "", (640, 648)),
    (0x10100, "Shell_TrayWnd", "", (4040, 4044)),
    (0x10102, "Progman", "Program Manager", (4040, 4044)),
];
/// Classes of Windows itself, whose procedures are not modelled.
const CONTROLS: [&str; 8] = [
    "button",
    "combobox",
    "edit",
    "listbox",
    "mdiclient",
    "scrollbar",
    "static",
    "#32770",
];

#[derive(Clone)]
struct Class {
    name: String,
    atom: u64,
    wide: bool,
    procedure: u64,
    /// Its style, and how many bytes more it and each window have.
    numbers: [u32; 3],
    /// The module, the icon, the cursor, the brush, the menu's name.
    pointers: [u64; 5],
}

#[derive(Clone, Default)]
pub(super) struct Window {
    class: String,
    /// The program's function that gets its messages; 0 for windows of others.
    pub procedure: u64,
    pub wide: bool,
    pub text: String,
    style: u32,
    more_style: u32,
    parent: u64,
    /// What the program set: the module, its number or menu, its data.
    module: u64,
    number: u64,
    data: u64,
    extra: Vec<u8>,
    /// Its process and its thread.
    pub owner: (u32, u64),
    /// Where it is, and how large.
    place: [i32; 4],
}

impl Window {
    fn is_child(&self) -> bool {
        self.style & CHILD != 0
    }

    /// What its frame takes at the left, at the top, and in all.
    fn frame(&self) -> [i32; 4] {
        match self.style {
            style if style & CAPTION == CAPTION => [8, 31, 16, 39],
            style if style & THICK_FRAME != 0 => [8, 8, 16, 16],
            style if style & BORDER != 0 => [1, 1, 2, 2],
            _ => [0; 4],
        }
    }

    /// The size without its frame.
    fn inside(&self) -> [i32; 2] {
        let frame = self.frame();
        [2, 3].map(|n| (self.place[n] - frame[n]).max(0))
    }
}

#[derive(Clone)]
pub(super) struct Windows {
    classes: Vec<Class>,
    pub all: BTreeMap<u64, Window>,
    made: u64,
    pub active: u64,
    pub queues: Queues,
}

impl Default for Windows {
    fn default() -> Self {
        let others = OTHERS.map(|(number, class, text, owner)| {
            let window = Window {
                class: class.into(),
                text: text.into(),
                wide: true,
                style: POPUP | VISIBLE,
                owner,
                place: [0, 0, SCREEN[0], SCREEN[1]],
                ..Window::default()
            };
            (number, window)
        });
        Self {
            classes: Vec::new(),
            all: others.into(),
            made: 0,
            active: 0,
            queues: Queues::default(),
        }
    }
}

impl Windows {
    /// The window and those in it and those it owns, from the outside in.
    fn family(&self, window: u64) -> Vec<u64> {
        let mut family = vec![window];
        let mut at = 0;
        while let Some(parent) = family.get(at).copied() {
            let own = self.all.iter().filter(|(_, own)| own.parent == parent);
            let own = own.map(|(number, _)| *number);
            let own = Vec::from_iter(own.filter(|own| !family.contains(own)));
            family.splice(at + 1..at + 1, own);
            at += 1;
        }
        family
    }

    /// The windows on the screen that have no other around them, the newest first.
    fn top(&self) -> Vec<u64> {
        let top = |own: &(&u64, &Window)| {
            *own.0 != DESKTOP && !own.1.is_child() && own.1.parent != MESSAGES_ONLY
        };
        let mut top = Vec::from_iter(self.all.iter().filter(top).map(|(number, _)| *number));
        top.reverse();
        top
    }

    /// Where a window is on the screen.
    fn corner(&self, window: u64) -> [i32; 2] {
        let mut corner = [0; 2];
        let mut next = Some(window);
        // A program can make a ring of parents.
        for _ in 0..self.all.len() {
            let Some(own) = next.and_then(|next| self.all.get(&next)) else {
                break;
            };
            let frame = if next == Some(window) {
                [0; 4]
            } else {
                own.frame()
            };
            for (value, n) in corner.iter_mut().zip(0..) {
                *value += own.place[n] + frame[n];
            }
            next = own.is_child().then_some(own.parent);
        }
        corner
    }

    /// Whether a thread of others has windows.
    pub fn has_thread(&self, thread: u64) -> bool {
        self.all.values().any(|own| own.owner.1 == thread)
    }

    fn message(&self, window: u64, kind: u32, wide: u64, long: u64) -> Step {
        Step::Message([window, kind.into(), wide, long])
    }

    fn size_and_place(&self, window: u64) -> [Step; 2] {
        let own = &self.all[&window];
        let pair = |[x, y]: [i32; 2]| u64::from(x as u16) | u64::from(y as u16) << 16;
        [
            self.message(window, SIZE, 0, pair(own.inside())),
            self.message(
                window,
                MOVE,
                0,
                pair([0, 1].map(|n| own.place[n] + own.frame()[n])),
            ),
        ]
    }

    /// Show or hide a window, and what it is told then.
    fn show(&mut self, window: u64, shown: bool, says_so: bool) -> Vec<Step> {
        let mut steps = Vec::new();
        let Some(own) = self.all.get_mut(&window) else {
            return steps;
        };
        own.style = own.style & !VISIBLE | if shown { VISIBLE } else { 0 };
        let is_child = own.is_child();
        let value = u64::from(shown);
        if says_so {
            steps.push(self.message(window, SHOW, value, 0));
        }
        if is_child {
            return steps;
        }
        self.active = if shown { window } else { 0 };
        let kinds = match shown {
            true => [ACTIVATE_PROGRAM, NC_ACTIVATE, ACTIVATE, SET_FOCUS],
            false => [NC_ACTIVATE, ACTIVATE, ACTIVATE_PROGRAM, KILL_FOCUS],
        };
        steps.extend(kinds.map(|kind| {
            let value = if [SET_FOCUS, KILL_FOCUS].contains(&kind) {
                0
            } else {
                value
            };
            self.message(window, kind, value, 0)
        }));
        steps
    }

    /// What is told before a window is gone.
    fn destroy(&mut self, window: u64) -> Vec<Step> {
        let family = self.family(window);
        let mut steps = vec![self.message(window, BEFORE_DESTROY, 0, 0)];
        if self
            .all
            .get(&window)
            .is_some_and(|own| own.style & VISIBLE != 0)
        {
            steps.extend(self.show(window, false, false));
        }
        let tell = |kind| move |own: &u64| Step::Message([*own, u64::from(kind), 0, 0]);
        steps.extend(family.iter().map(tell(DESTROY)));
        steps.extend(family.iter().rev().map(tell(NC_DESTROY)));
        steps
    }
}

/// Something of the program that Windows calls.
#[derive(Clone, Copy)]
pub(super) enum Step {
    /// The window's procedure, as it is then.
    Message([u64; 4]),
    Function(u64, [u64; 4]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// Answer this.
    With(u64),
    /// Answer the new window; the memory to give back.
    Made(u64, u64),
    /// Answer what the last call returned.
    Last,
    /// The same as yes or no.
    Truth,
    /// Go on while the program's function returns yes, and answer whether it did.
    While,
}

/// What a function of Windows still has to call, and what it answers then.
#[derive(Clone)]
pub(in crate::winapi) struct Plan {
    left: VecDeque<Step>,
    last: Option<Step>,
    end: End,
    memory: u64,
}

/// Call the steps one after another.
pub(super) fn tell(
    call: &mut ApiCall<'_>,
    steps: impl Into<VecDeque<Step>>,
    end: End,
) -> Result<u64> {
    hooks::refuse(call, &hooks::TOLD)?;
    let memory = if let End::Made(_, memory) = end {
        memory
    } else {
        0
    };
    let plan = Plan {
        left: steps.into(),
        last: None,
        end,
        memory,
    };
    go_on(call, plan, 0)
}

fn go_on(call: &mut ApiCall<'_>, mut plan: Plan, value: u64) -> Result<u64> {
    while let Some(step) = plan.left.pop_front() {
        plan.last = Some(step);
        let (function, arguments) = match step {
            Step::Function(function, arguments) => (function, arguments),
            Step::Message(message) => {
                let own = world_of(call).windows.all.get(&message[0]);
                match own.map_or(0, |own| own.procedure) {
                    0 => continue,
                    procedure => (procedure, message),
                }
            }
        };
        return call.call_back(function, arguments, plan);
    }
    if plan.memory != 0 {
        call.state_mut().heap.free(plan.memory);
    }
    Ok(match plan.end {
        End::With(value) | End::Made(value, _) => value,
        End::Last => value,
        End::Truth => u64::from(value != 0),
        End::While => 1,
    })
}

/// Begin with `begin`, or go on after a function of the program returned.
pub(super) fn talk(
    call: &mut ApiCall<'_>,
    wide: bool,
    begin: fn(&mut ApiCall<'_>, bool) -> Result<u64>,
) -> Result<u64> {
    let Some((mut plan, value)) = call.called_back() else {
        return begin(call, wide);
    };
    let windows = &mut world_of(call).windows;
    match plan.last {
        Some(Step::Message([window, kind, ..])) if plan.end != End::Last => {
            let is_new = matches!(plan.end, End::Made(..));
            let kind = kind as u32;
            if kind == NC_DESTROY {
                windows.all.remove(&window);
                windows.queues.forget(window);
            } else if is_new && kind == NC_CREATE && value as u32 == 0 {
                plan.end = End::With(0);
                plan.left = [windows.message(window, NC_DESTROY, 0, 0)].into();
            } else if is_new && kind == CREATE && value as u32 == u32::MAX {
                plan.end = End::With(0);
                plan.left = windows.destroy(window).into();
            }
        }
        Some(Step::Function(..)) if plan.end == End::While && value as u32 == 0 => {
            plan.end = End::With(0);
            plan.left.clear();
        }
        _ => {}
    }
    go_on(call, plan, value)
}

pub(super) fn thread_of(call: &ApiCall<'_>) -> Result<u64> {
    call.read_pointer(call.teb_layout().client_id_thread(call.teb()))
}

/// The window in argument `index`.
pub(super) fn window(call: &mut ApiCall<'_>, index: usize) -> Result<u64> {
    // Numbers of windows have 32 bits at every width.
    Ok(call.arg(index)? as u32 as u64)
}

/// The window in argument `index`, if there is one; else the last error says so.
pub(super) fn known(call: &mut ApiCall<'_>, index: usize) -> Result<Option<u64>> {
    let number = window(call, index)?;
    if world_of(call).windows.all.contains_key(&number) {
        return Ok(Some(number));
    }
    call.set_last_error(INVALID_WINDOW)?;
    Ok(None)
}

/// Where the parts of a `WNDCLASS` are: the style, the procedure, the numbers, the pointers.
fn parts(call: &ApiCall<'_>, at: u64, extended: bool) -> [u64; 4] {
    let first = at + if extended { 4 } else { 0 };
    match call.teb_layout().pointer_bytes() {
        4 => [first, first + 4, first + 8, first + 16],
        _ => [first, at + 8, at + 16, at + 24],
    }
}

/// The name of a class at `at`, which may be its atom.
fn class_name(call: &mut ApiCall<'_>, at: u64, wide: bool) -> Result<String> {
    if at > 0xFFFF {
        return text_at(call, at, wide);
    }
    let classes = &world_of(call).windows.classes;
    let own = classes.iter().find(|class| class.atom == at);
    Ok(own.map_or_else(|| format!("#{at}"), |class| class.name.clone()))
}

/// `ATOM RegisterClass(const WNDCLASS *)`, and `RegisterClassEx`.
fn register(call: &mut ApiCall<'_>, wide: bool, extended: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let [style, procedure, numbers, pointers] = parts(call, at, extended);
    let width = call.teb_layout().pointer_bytes();
    if extended && u64::from(call.read_u32(at)?) != pointers - at + 7 * width {
        call.set_last_error(INVALID_PARAMETER)?;
        return Ok(0);
    }
    let name = call.read_pointer(pointers + 5 * width)?;
    let name = class_name(call, name, wide)?;
    let mut found = [0; 5];
    for (value, n) in found.iter_mut().zip(0..) {
        *value = call.read_pointer(pointers + n * width)?;
    }
    let numbers = [
        call.read_u32(style)?,
        call.read_u32(numbers)?,
        call.read_u32(numbers + 4)?,
    ];
    let procedure = call.read_pointer(procedure)?;
    if numbers[2] > MOST_EXTRA {
        return Err(call.fail("so many bytes for each window are not modelled"));
    }
    let classes = &world_of(call).windows.classes;
    if classes
        .iter()
        .any(|class| class.name.eq_ignore_ascii_case(&name))
    {
        call.set_last_error(CLASS_EXISTS)?;
        return Ok(0);
    }
    let atom = super::atoms::number_of(call, name.clone(), 2)?;
    world_of(call).windows.classes.push(Class {
        name,
        atom,
        wide,
        procedure,
        numbers,
        pointers: found,
    });
    Ok(atom)
}

/// `BOOL UnregisterClass(LPCTSTR, HINSTANCE)`.
fn unregister(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let name = call.arg(0)?;
    let name = class_name(call, name, wide)?;
    let windows = &mut world_of(call).windows;
    let is_own = |class: &String| class.eq_ignore_ascii_case(&name);
    let error = match windows.classes.iter().position(|class| is_own(&class.name)) {
        None => NO_SUCH_CLASS,
        Some(_) if windows.all.values().any(|own| is_own(&own.class)) => CLASS_HAS_WINDOWS,
        Some(at) => {
            windows.classes.remove(at);
            return Ok(1);
        }
    };
    call.set_last_error(error)?;
    Ok(0)
}

/// `BOOL GetClassInfo(HINSTANCE, LPCTSTR, LPWNDCLASS)`, and `GetClassInfoEx`.
fn class_info(call: &mut ApiCall<'_>, wide: bool, extended: bool) -> Result<u64> {
    let (name_at, to) = (call.arg(1)?, call.arg(2)?);
    let name = class_name(call, name_at, wide)?;
    let classes = &world_of(call).windows.classes;
    let own = classes
        .iter()
        .find(|class| class.name.eq_ignore_ascii_case(&name));
    let Some(class) = own.cloned() else {
        if CONTROLS.contains(&&*name.to_lowercase()) {
            return Err(call.fail(format!("the class {name} of Windows is not modelled")));
        }
        call.set_last_error(NO_SUCH_CLASS)?;
        return Ok(0);
    };
    let [style, procedure, numbers, pointers] = parts(call, to, extended);
    let width = call.teb_layout().pointer_bytes();
    call.write_u32(style, class.numbers[0])?;
    call.write_pointer(procedure, class.procedure)?;
    call.write_u32(numbers, class.numbers[1])?;
    call.write_u32(numbers + 4, class.numbers[2])?;
    for (value, n) in class.pointers.into_iter().chain([name_at]).zip(0..) {
        call.write_pointer(pointers + n * width, value)?;
    }
    Ok(class.atom)
}

/// `HWND CreateWindowEx(DWORD, LPCTSTR class, LPCTSTR name, DWORD style, int x, int y, int
/// width, int height, HWND parent, HMENU, HINSTANCE, LPVOID)`.
fn create(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (class_at, name_at) = (call.arg(1)?, call.arg(2)?);
    let (mut more_style, mut style) = (call.arg_u32(0)?, call.arg_u32(3)?);
    let mut place = [0; 4];
    for (value, n) in place.iter_mut().zip(4..) {
        *value = call.arg_u32(n)? as i32;
    }
    let (parent, menu) = (window(call, 8)?, call.arg(9)?);
    let (module, parameter) = (call.arg(10)?, call.arg(11)?);
    let class = class_name(call, class_at, wide)?;
    let classes = &world_of(call).windows.classes;
    let own = classes
        .iter()
        .find(|own| own.name.eq_ignore_ascii_case(&class));
    let Some(class) = own.cloned() else {
        if CONTROLS.contains(&&*class.to_lowercase()) {
            return Err(call.fail(format!("windows of the class {class} are not modelled")));
        }
        call.set_last_error(NO_CLASS)?;
        return Ok(0);
    };
    if class.wide != wide {
        return Err(call.fail("a window of a class of the other letters is not modelled"));
    }
    let windows = &world_of(call).windows;
    if parent != 0 && parent != MESSAGES_ONLY && !windows.all.contains_key(&parent) {
        call.set_last_error(INVALID_WINDOW)?;
        return Ok(0);
    }
    let is_plain = style & (POPUP | CHILD) == 0;
    let given = style;
    if is_plain {
        style |= CAPTION;
    }
    if style & CHILD == 0 {
        style |= CLIP_SIBLINGS;
    }
    if given & (DIALOG_FRAME | THICK_FRAME) != 0 {
        more_style |= WINDOW_EDGE;
    }
    if place[0] == ANYWHERE {
        (place[0], place[1]) = if is_plain { (26, 26) } else { (0, 0) };
    }
    if place[2] == ANYWHERE {
        (place[2], place[3]) = if is_plain { (1440, 753) } else { (0, 0) };
    }
    let mut record = Record::new(&call.teb_layout());
    record.pointers(&[parameter, module, menu, parent]);
    record.numbers(&[3, 2, 1, 0].map(|n| place[n] as u32));
    record.numbers(&[given]);
    record.pointers(&[name_at, class_at]);
    record.numbers(&[more_style]);
    record.align(8);
    let limits = record.bytes.len() as u64;
    record.numbers(&[
        0,
        0,
        1936,
        1064,
        -8_i32 as u32,
        -8_i32 as u32,
        136,
        39,
        1940,
        1100,
    ]);
    let edges = record.bytes.len() as u64;
    let end = [place[0] + place[2], place[1] + place[3]];
    record.numbers(&[place[0], place[1], end[0], end[1]].map(|at| at as u32));
    let (engine, state) = call.split();
    let memory = allocate(engine, state, record.bytes.len() as u64)?;
    probe_work::write(call.engine(), memory, &record.bytes)?;
    grow(call, 200 + u64::from(class.numbers[2]))?;

    let layout = call.teb_layout();
    let process = call.read_pointer(layout.client_id_process(call.teb()))?;
    let thread = thread_of(call)?;
    let windows = &mut world_of(call).windows;
    windows.made += 1;
    let number = FIRST + 2 * windows.made;
    windows.all.insert(
        number,
        Window {
            class: class.name,
            procedure: class.procedure,
            wide,
            text: String::new(),
            style: style & !VISIBLE,
            more_style,
            parent,
            module,
            number: menu,
            data: 0,
            extra: (0..class.numbers[2]).map(|_| 0).collect(),
            owner: (process as u32, thread),
            place,
        },
    );
    let mut steps = Vec::new();
    if is_plain {
        steps.push(windows.message(number, GET_LIMITS, 0, memory + limits));
    }
    steps.push(windows.message(number, NC_CREATE, 0, memory));
    steps.push(windows.message(number, NC_SIZE, 0, memory + edges));
    steps.push(windows.message(number, CREATE, 0, memory));
    if !is_plain {
        steps.extend(windows.size_and_place(number));
    }
    if style & CHILD != 0 {
        let what = u64::from(CREATE) | menu << 16 & 0xFFFF_0000;
        steps.push(windows.message(parent, TELL_PARENT, what, number));
    }
    if style & VISIBLE != 0 {
        steps.extend(windows.show(number, true, true));
        if is_plain {
            steps.extend(windows.size_and_place(number));
        }
    }
    tell(call, steps, End::Made(number, memory))
}

/// End the window, and answer `value`.
pub(super) fn end(call: &mut ApiCall<'_>, window: u64, value: u64) -> Result<u64> {
    let steps = world_of(call).windows.destroy(window);
    tell(call, steps, End::With(value))
}

/// `BOOL DestroyWindow(HWND)`.
fn destroy(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let thread = thread_of(call)?;
    if world_of(call).windows.all[&window].owner.1 != thread {
        call.set_last_error(ACCESS_DENIED)?;
        return Ok(0);
    }
    end(call, window, 1)
}

/// `BOOL ShowWindow(HWND, int)`: whether it was visible.
fn show(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let shown = call.arg_u32(1)? != 0;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let windows = &mut world_of(call).windows;
    let own = &windows.all[&window];
    let before = own.style & VISIBLE != 0;
    let is_plain = own.style & (POPUP | CHILD) == 0;
    if before == shown || own.procedure == 0 {
        return Ok(before.into());
    }
    let mut steps = windows.show(window, shown, true);
    if shown && is_plain {
        steps.extend(windows.size_and_place(window));
    }
    tell(call, steps, End::With(before.into()))
}

/// Move a window, and give it another size, where there are such.
fn change(call: &mut ApiCall<'_>, window: u64, place: [Option<i32>; 4]) -> Result<u64> {
    let windows = &mut world_of(call).windows;
    let own = windows.all.get_mut(&window).expect("known");
    let before = own.place;
    for (own, new) in own.place.iter_mut().zip(place) {
        *own = new.unwrap_or(*own);
    }
    let after = own.place;
    let [size, at] = windows.size_and_place(window);
    let mut steps = Vec::new();
    if before[..2] != after[..2] {
        steps.push(at);
    }
    if before[2..] != after[2..] {
        steps.push(size);
    }
    tell(call, steps, End::With(1))
}

/// `BOOL MoveWindow(HWND, int x, int y, int width, int height, BOOL)`.
fn move_to(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let mut place = [None; 4];
    for (value, n) in place.iter_mut().zip(1..) {
        *value = Some(call.arg_u32(n)? as i32);
    }
    match known(call, 0)? {
        None => Ok(0),
        Some(window) => change(call, window, place),
    }
}

/// `BOOL SetWindowPos(HWND, HWND after, int x, int y, int width, int height, UINT)`.
fn set_place(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let flags = call.arg_u32(6)?;
    let mut place = [None; 4];
    for (value, n) in place.iter_mut().zip(2..) {
        // `SWP_NOMOVE` and `SWP_NOSIZE`.
        let stays = flags & if n < 4 { 2 } else { 1 } != 0;
        *value = (!stays).then_some(call.arg_u32(n)? as i32);
    }
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    if flags & 0xC0 != 0 {
        let shown = flags & 0x40 != 0;
        let windows = &mut world_of(call).windows;
        if (windows.all[&window].style & VISIBLE != 0) != shown {
            let steps = windows.show(window, shown, true);
            return tell(call, steps, End::With(1));
        }
    }
    change(call, window, place)
}

/// `BOOL GetWindowRect(HWND, LPRECT)`, and `GetClientRect`.
fn rectangle(call: &mut ApiCall<'_>, inside: bool) -> Result<u64> {
    let to = call.arg(1)?;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let windows = &world_of(call).windows;
    let own = &windows.all[&window];
    let [x, y] = windows.corner(window);
    let [.., width, height] = own.place;
    let edges = match inside {
        true => [0, 0, own.inside()[0], own.inside()[1]],
        false => [x, y, x + width, y + height],
    };
    for (value, n) in edges.into_iter().zip(0..) {
        call.write_u32(to + 4 * n, value as u32)?;
    }
    Ok(1)
}

/// `LONG_PTR GetWindowLongPtr(HWND, int)`, and `SetWindowLongPtr` with a new value.
fn long(call: &mut ApiCall<'_>, sets: bool, size: usize) -> Result<u64> {
    let index = call.arg_u32(1)? as i32;
    let new = if sets { call.arg(2)? } else { 0 };
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let own = world_of(call).windows.all.get_mut(&window).expect("known");
    if let Ok(at) = usize::try_from(index) {
        let part = own
            .extra
            .get_mut(at..)
            .and_then(|part| part.get_mut(..size));
        let Some(part) = part else {
            call.set_last_error(INVALID_INDEX)?;
            return Ok(0);
        };
        let mut bytes = [0; 8];
        bytes[..size].copy_from_slice(part);
        if sets {
            part.copy_from_slice(&new.to_le_bytes()[..size]);
        }
        return Ok(u64::from_le_bytes(bytes));
    }
    let mut numbers = [u64::from(own.style), own.more_style.into()];
    let field = match index {
        -4 => &mut own.procedure,
        -6 => &mut own.module,
        -8 => &mut own.parent,
        -12 => &mut own.number,
        -16 => &mut numbers[0],
        -20 => &mut numbers[1],
        -21 => &mut own.data,
        _ => {
            call.set_last_error(INVALID_INDEX)?;
            return Ok(0);
        }
    };
    let before = *field;
    if sets {
        *field = new;
        (own.style, own.more_style) = (numbers[0] as u32, numbers[1] as u32);
    }
    // A number of 32 bits has a sign.
    Ok(if size == 4 {
        before as u32 as i32 as u64
    } else {
        before
    })
}

fn long_32(call: &mut ApiCall<'_>, sets: bool) -> Result<u64> {
    long(call, sets, 4)
}

/// `BOOL EnumWindows(WNDENUMPROC, LPARAM)`, and those of one window or thread.
fn each(call: &mut ApiCall<'_>, inside: bool) -> Result<u64> {
    let first = usize::from(inside);
    let (function, data) = (call.arg(first)?, call.arg(first + 1)?);
    let parent = if inside { window(call, 0)? } else { 0 };
    let windows = &world_of(call).windows;
    let all = match parent {
        0 | DESKTOP => windows.top(),
        parent => windows.family(parent)[1..].to_vec(),
    };
    let steps = all
        .into_iter()
        .map(|own| Step::Function(function, [own, data, 0, 0]));
    tell(call, VecDeque::from_iter(steps), End::While)
}

/// `BOOL EnumThreadWindows(DWORD, WNDENUMPROC, LPARAM)`.
fn each_of_thread(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let (thread, function, data) = (call.arg_u32(0)?, call.arg(1)?, call.arg(2)?);
    let windows = &world_of(call).windows;
    let all = windows.top().into_iter();
    let own = all.filter(|own| windows.all[own].owner.1 == u64::from(thread));
    let steps = own.map(|own| Step::Function(function, [own, data, 0, 0]));
    let steps = VecDeque::from_iter(steps);
    tell(call, steps, End::While)
}

/// `HWND FindWindow(LPCTSTR class, LPCTSTR name)`, and `FindWindowEx` with a parent and the
/// window before it first.
fn find(call: &mut ApiCall<'_>, wide: bool, first: usize) -> Result<u64> {
    let (class, text) = (call.arg(first)?, call.arg(first + 1)?);
    let (parent, after) = match first {
        0 => (0, 0),
        _ => (window(call, 0)?, window(call, 1)?),
    };
    let class = if class == 0 {
        None
    } else {
        Some(class_name(call, class, wide)?)
    };
    let text = if text == 0 {
        None
    } else {
        Some(text_at(call, text, wide)?)
    };
    let windows = &world_of(call).windows;
    let mut all = match parent {
        0 | DESKTOP => windows.top(),
        parent => {
            let own = windows.all.iter().filter(|(_, own)| own.parent == parent);
            own.map(|(number, _)| *number).collect()
        }
    };
    if let Some(at) = all.iter().position(|own| *own == after) {
        all.drain(..=at);
    }
    let found = all.into_iter().find(|number| {
        let own = &windows.all[number];
        class
            .as_ref()
            .is_none_or(|class| own.class.eq_ignore_ascii_case(class))
            && text
                .as_ref()
                .is_none_or(|text| own.text.eq_ignore_ascii_case(text))
    });
    Ok(found.unwrap_or(0))
}

/// `DWORD GetWindowThreadProcessId(HWND, LPDWORD)`.
fn owner(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(1)?;
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let (process, thread) = world_of(call).windows.all[&window].owner;
    if to != 0 {
        call.write_u32(to, process)?;
    }
    Ok(thread)
}

/// Something about the window in argument 0; 0 if there is none.
fn fact(call: &mut ApiCall<'_>, of: fn(&mut Window) -> u64) -> Result<u64> {
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let own = world_of(call).windows.all.get_mut(&window);
    Ok(of(own.expect("known")))
}

/// `int GetClassName(HWND, LPTSTR, int)`.
fn class_of(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (to, room) = (call.arg(1)?, call.arg_u32(2)?);
    let Some(window) = known(call, 0)? else {
        return Ok(0);
    };
    let name = world_of(call).windows.all[&window].class.clone();
    super::messages::copy(call, &name, to, room, wide)
}

/// The window that is used now, if this thread has it.
fn active(call: &mut ApiCall<'_>) -> Result<u64> {
    let thread = thread_of(call)?;
    let windows = &world_of(call).windows;
    let own = windows.all.get(&windows.active);
    Ok(own
        .filter(|own| own.owner.1 == thread)
        .map_or(0, |_| windows.active))
}

pub(super) const PAIRS: &[Row] = pairs! {
    "RegisterClassA" "RegisterClassW" 1 |call, wide| register(call, wide, false);
    "RegisterClassExA" "RegisterClassExW" 1 |call, wide| register(call, wide, true);
    "UnregisterClassA" "UnregisterClassW" 2 unregister;
    "GetClassInfoA" "GetClassInfoW" 3 |call, wide| class_info(call, wide, false);
    "GetClassInfoExA" "GetClassInfoExW" 3 |call, wide| class_info(call, wide, true);
    "CreateWindowExA" "CreateWindowExW" 12 |call, wide| talk(call, wide, create);
    "FindWindowA" "FindWindowW" 2 |call, wide| find(call, wide, 0);
    "FindWindowExA" "FindWindowExW" 4 |call, wide| find(call, wide, 2);
    "GetClassNameA" "GetClassNameW" 3 class_of;
    "GetWindowLongA" "GetWindowLongW" 2 |call, _| long_32(call, false);
    "SetWindowLongA" "SetWindowLongW" 3 |call, _| long_32(call, true);
};

#[rustfmt::skip]
pub(super) const ROWS: &[Row] = &[
    ("GetWindowLongPtrA", ShimAbi::X64Only, |call| long(call, false, 8)),
    ("GetWindowLongPtrW", ShimAbi::X64Only, |call| long(call, false, 8)),
    ("SetWindowLongPtrA", ShimAbi::X64Only, |call| long(call, true, 8)),
    ("SetWindowLongPtrW", ShimAbi::X64Only, |call| long(call, true, 8)),
    ("DestroyWindow", ShimAbi::stdcall(1), |call| talk(call, false, destroy)),
    ("ShowWindow", ShimAbi::stdcall(2), |call| talk(call, false, show)),
    ("MoveWindow", ShimAbi::stdcall(6), |call| talk(call, false, move_to)),
    ("SetWindowPos", ShimAbi::stdcall(7), |call| talk(call, false, set_place)),
    ("EnumWindows", ShimAbi::stdcall(2), |call| talk(call, false, each)),
    ("EnumChildWindows", ShimAbi::stdcall(3), |call| talk(call, true, each)),
    ("EnumThreadWindows", ShimAbi::stdcall(3), |call| talk(call, false, each_of_thread)),
    ("GetWindowRect", ShimAbi::stdcall(2), |call| rectangle(call, false)),
    ("GetClientRect", ShimAbi::stdcall(2), |call| rectangle(call, true)),
    ("GetWindowThreadProcessId", ShimAbi::stdcall(2), owner),
    ("IsWindow", ShimAbi::stdcall(1), |call| fact(call, |_| 1)),
    ("IsWindowVisible", ShimAbi::stdcall(1), |call| {
        fact(call, |own| u64::from(own.style & VISIBLE != 0))
    }),
    ("IsWindowUnicode", ShimAbi::stdcall(1), |call| fact(call, |own| own.wide.into())),
    ("GetParent", ShimAbi::stdcall(1), |call| {
        fact(call, |own| if own.parent == MESSAGES_ONLY { 0 } else { own.parent })
    }),
    ("EnableWindow", ShimAbi::stdcall(2), |call| {
        let disabled = call.arg_u32(1)? == 0;
        fact(call, if disabled { disable } else { enable })
    }),
    ("SetForegroundWindow", ShimAbi::stdcall(1), |call| fact(call, |_| 1)),
    ("UpdateWindow", ShimAbi::stdcall(1), |call| fact(call, |_| 1)),
    ("InvalidateRect", ShimAbi::stdcall(3), |call| {
        world_of(call);
        Ok(1)
    }),
    ("IsChild", ShimAbi::stdcall(2), |call| {
        let (parent, child) = (window(call, 0)?, window(call, 1)?);
        Ok(world_of(call).windows.family(parent)[1..].contains(&child).into())
    }),
    ("GetActiveWindow", ShimAbi::stdcall(0), active),
    ("GetFocus", ShimAbi::stdcall(0), active),
    ("GetDesktopWindow", ShimAbi::stdcall(0), |call| {
        world_of(call);
        Ok(DESKTOP)
    }),
    ("GetForegroundWindow", ShimAbi::stdcall(0), |call| {
        let active = world_of(call).windows.active;
        Ok(if active == 0 { DESKTOP } else { active })
    }),
];

/// Both answer whether it was disabled.
fn disable(own: &mut Window) -> u64 {
    let before = own.style & DISABLED != 0;
    own.style |= DISABLED;
    before.into()
}

fn enable(own: &mut Window) -> u64 {
    let before = own.style & DISABLED != 0;
    own.style &= !DISABLED;
    before.into()
}
