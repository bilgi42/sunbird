//! DM sections: DMs plugins pin into named sections at the top of the DM
//! list, each under a header whose press goes to the plugin.
//!
//! The list draws entry `i` from one getter of the DM channels in list order,
//! which its keyboard navigation and jumps read too. Its detour moves the
//! sections' channels to the front and keeps every channel, so the count and
//! everything indexing the list stay right. The entry detour puts a section's
//! header above its first DM, and a collapsed section's DMs in a div that
//! draws them at no height. The list keeps the height it measured for each
//! entry, so a change has its render measure them all again.

use std::{
   collections::HashSet,
   ffi::c_void,
   panic::{
      self,
      AssertUnwindSafe,
   },
   ptr,
   sync::{
      Mutex,
      OnceLock,
      PoisonError,
      atomic::{
         AtomicBool,
         Ordering,
      },
      mpsc,
   },
};

use phoenix_hook::image::Image;
use phoenix_runtime::DmSectionSpec;
use phoenix_sigs::locate::dm_list::DmList;

use crate::{
   gpui::{
      RawAnyElement,
      RawDiv,
      RcFnVtbl,
      gpui_px,
      h_row,
      push_any,
      push_div,
      raw_div,
      str_to_any,
      style_div,
      v_stack,
      write_any,
   },
   mana_theme::{
      color_to_hsla,
      sunbird_palette,
   },
   modal,
};

/// A slice's pointer and length, as `ids` returns them in `rax:rdx`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Slice {
   ptr: *const u64,
   len: usize,
}

/// `fn(env, &App) -> &[ChannelId]`.
type IdsFn = unsafe extern "C" fn(*mut u8, *mut u8) -> Slice;
/// `fn(out, env, &Sidebar, index, top, window, cx) -> out`.
type ItemFn = unsafe extern "C" fn(
   *mut RawAnyElement,
   *mut u8,
   *mut u8,
   usize,
   usize,
   usize,
   usize,
) -> *mut RawAnyElement;
/// `fn(out, env, &Sidebar, window, cx) -> out`.
type RenderFn = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8, *mut c_void, *mut c_void) -> *mut u8;
/// `fn(&Field) -> Option<&State>`.
type StateFn = unsafe extern "C" fn(*mut u8) -> *const u8;
/// `ListState::remeasure(&self)`.
type RemeasureFn = unsafe extern "C" fn(*mut u8);

/// What the detours read, set before any hook goes in.
struct Found {
   state:     StateFn,
   remeasure: RemeasureFn,
   list:      DmList,
}

static FOUND: OnceLock<Found> = OnceLock::new();
/// Each detour's original, set right after its hook went in.
static IDS: OnceLock<IdsFn> = OnceLock::new();
static ITEM: OnceLock<ItemFn> = OnceLock::new();
static RENDER: OnceLock<RenderFn> = OnceLock::new();
/// Set once all three hooks are in. Until then the detours only pass through.
static HOOKED: AtomicBool = AtomicBool::new(false);
/// Whether any plugin has sections, read before taking the lock.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Set when the sections changed since the list last measured its entries.
static REMEASURE: AtomicBool = AtomicBool::new(false);
static ORDER: Mutex<Order> = Mutex::new(Order::new());
/// The DM list's channels as Discord last listed them, sorted, so a menu can
/// tell a DM's channel from another.
static LISTED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// `AlignItems::Center`.
const ALIGN_CENTER: u8 = 4;
/// `CursorStyle::PointingHand`.
const CURSOR_POINTING_HAND: u8 = 5;
/// `Display::None`.
const DISPLAY_NONE: u8 = 3;
const HEADER_FONT_PX: f32 = 12.0;
const DOT_PX: f32 = 8.0;
/// How many replaced orders stay allocated, for a caller still reading the
/// slice an earlier call returned.
const KEPT: usize = 4;

/// A section as drawn: its header and how many of its DMs are in the list.
#[derive(Clone)]
struct Drawn {
   id:        u64,
   name:      String,
   color:     Option<u32>,
   collapsed: bool,
   count:     usize,
}

/// Where a DM moved to the front sits.
#[derive(Clone, Copy)]
struct Row {
   section: usize,
   first:   bool,
}

/// Each plugin's sections and the order they make of Discord's.
struct Order {
   owners:   Vec<(u64, Vec<DmSectionSpec>)>,
   /// Bumped on every change, so `ids` builds the order anew.
   changed:  u64,
   built:    u64,
   /// Discord's order the last build read.
   source:   Vec<u64>,
   channels: Vec<u64>,
   /// The section of each of `channels`' first `rows.len()` channels.
   rows:     Vec<Row>,
   drawn:    Vec<Drawn>,
   replaced: Vec<Vec<u64>>,
}

impl Order {
   const fn new() -> Self {
      Self {
         owners:   Vec::new(),
         changed:  0,
         built:    u64::MAX,
         source:   Vec::new(),
         channels: Vec::new(),
         rows:     Vec::new(),
         drawn:    Vec::new(),
         replaced: Vec::new(),
      }
   }

   /// The sections' channels that are in `source`, section by section, then
   /// the rest of `source` in Discord's order.
   fn build(&mut self, source: &[u64]) {
      let present = source.iter().copied().collect::<HashSet<u64>>();
      let mut taken = HashSet::new();
      let mut order = Vec::with_capacity(source.len());
      let mut rows = Vec::new();
      let mut drawn = Vec::new();
      for section in self.owners.iter().flat_map(|(_, sections)| sections) {
         let at = drawn.len();
         let before = order.len();
         for &channel in &section.channels {
            if present.contains(&channel) && taken.insert(channel) {
               rows.push(Row {
                  section: at,
                  first:   order.len() == before,
               });
               order.push(channel);
            }
         }
         drawn.push(Drawn {
            id:        section.id,
            name:      section.name.clone(),
            color:     section.color,
            collapsed: section.collapsed,
            count:     order.len() - before,
         });
      }
      order.extend(source.iter().copied().filter(|id| !taken.contains(id)));
      self.replaced.push(std::mem::replace(&mut self.channels, order));
      if self.replaced.len() > KEPT {
         self.replaced.remove(0);
      }
      self.rows = rows;
      self.drawn = drawn;
      source.clone_into(&mut self.source);
      self.built = self.changed;
   }
}

/// Hooks the DM list's order, entries and render from [`crate::prepare`], all
/// three or none.
pub fn install(image: &Image<'static>, ix: &crate::located::LazyIndex<'_>) {
   if !crate::gpui::supports_push_any() {
      log::warn!("dm sections: GPUI push primitives unavailable");
      return;
   }
   let found = match crate::located::DM_LIST.get(ix) {
      Ok(found) => found,
      Err(err) => {
         log::warn!("dm sections: {err}");
         return;
      },
   };
   // SAFETY: the locator found these with these signatures.
   let _ = FOUND.set(unsafe {
      Found {
         state:     std::mem::transmute::<usize, StateFn>(found.state),
         remeasure: std::mem::transmute::<usize, RemeasureFn>(found.remeasure),
         list:      found,
      }
   });
   // SAFETY: runs before Discord's threads; each detour has its target's ABI,
   // the entry and render with the return slot first, and each original is
   // kept before the next hook. A hook that went in stays in, passing through
   // until all three are.
   unsafe {
      let Some(original) = crate::hook_sret::<RenderFn>(
         image,
         found.render,
         render as *const () as usize,
         "dm sections: render",
      ) else {
         return;
      };
      let _ = RENDER.set(original);
      let Some(original) = crate::hook_sret::<ItemFn>(
         image,
         found.item,
         item as *const () as usize,
         "dm sections: entry",
      ) else {
         return;
      };
      let _ = ITEM.set(original);
      let Some(original) =
         crate::hook::<IdsFn>(image, found.ids, ids as *const () as usize, "dm sections: order")
      else {
         return;
      };
      let _ = IDS.set(original);
   }
   HOOKED.store(true, Ordering::Release);
   log::info!("dm sections: hooked the DM list @ {:#x}", found.item);
}

/// Whether sections can be drawn.
pub fn ready() -> bool {
   HOOKED.load(Ordering::Acquire)
}

/// Puts plugin `owner`'s `sections` at the top of the DM list in place of the
/// ones it had there.
pub fn show(owner: u64, sections: &[DmSectionSpec]) {
   let mut order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
   if let Some(at) = order.owners.iter().position(|(id, _)| *id == owner) {
      order.owners[at].1 = sections.to_vec();
   } else {
      order.owners.push((owner, sections.to_vec()));
   }
   changed(&mut order);
   drop(order);
   redraw();
}

pub fn remove(owner: u64) {
   let mut order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
   let before = order.owners.len();
   order.owners.retain(|(id, _)| *id != owner);
   if order.owners.len() == before {
      return;
   }
   changed(&mut order);
   drop(order);
   redraw();
}

fn changed(order: &mut Order) {
   order.changed = order.changed.wrapping_add(1);
   ACTIVE.store(
      order.owners.iter().any(|(_, sections)| !sections.is_empty()),
      Ordering::Release,
   );
   REMEASURE.store(true, Ordering::Release);
}

fn redraw() {
   crate::redraw::invalidate_or_fallback(&[crate::redraw::Target::Dms]);
}

extern "C" fn ids(env: *mut u8, app: *mut u8) -> Slice {
   // The original is kept right after the hook, before Discord runs.
   let Some(original) = IDS.get() else {
      return Slice {
         ptr: ptr::null(),
         len: 0,
      };
   };
   // SAFETY: the trampoline runs the original with Phoenix's arguments.
   let source = unsafe { original(env, app) };
   if !HOOKED.load(Ordering::Acquire) || source.ptr.is_null() {
      return source;
   }
   // SAFETY: Discord returns a live slice of channel ids, which nothing
   // changes while the UI thread is in here.
   let channels = unsafe { std::slice::from_raw_parts(source.ptr, source.len) };
   list(channels);
   if !ACTIVE.load(Ordering::Acquire) {
      return source;
   }
   let mut order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
   if order.built != order.changed || order.source != channels {
      order.build(channels);
   }
   // The slice outlives the lock: only a later `build` on this thread
   // replaces it, and the last `KEPT` replaced ones stay allocated.
   let slice = Slice {
      ptr: order.channels.as_ptr(),
      len: order.channels.len(),
   };
   drop(order);
   slice
}

/// Keeps `channels` as the DM list's when they changed.
fn list(channels: &[u64]) {
   let mut listed = LISTED.lock().unwrap_or_else(PoisonError::into_inner);
   if listed.len() == channels.len() && channels.iter().all(|id| listed.binary_search(id).is_ok()) {
      return;
   }
   channels.clone_into(&mut listed);
   listed.sort_unstable();
}

/// Whether `channel` is in the DM list.
pub fn listed(channel: u64) -> bool {
   LISTED
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .binary_search(&channel)
      .is_ok()
}

extern "C" fn render(
   out: *mut u8,
   env: *mut u8,
   sidebar: *mut u8,
   window: *mut c_void,
   cx: *mut c_void,
) -> *mut u8 {
   let Some(original) = RENDER.get() else {
      return out;
   };
   gate_poll();
   if HOOKED.load(Ordering::Acquire)
      && let Some(found) = FOUND.get()
   {
      // SAFETY: the render receives the live Window on GPUI's UI thread.
      unsafe { crate::redraw::capture(crate::redraw::Target::Dms, window) };
      if !sidebar.is_null() && REMEASURE.swap(false, Ordering::AcqRel) && !remeasure(found, sidebar)
      {
         REMEASURE.store(true, Ordering::Release);
      }
   }
   // SAFETY: the trampoline runs the original with Phoenix's arguments.
   unsafe { original(out, env, sidebar, window, cx) }
}

/// Has the list measure its entries again, unless it has no state yet or its
/// `RefCell` is borrowed, which `remeasure` would panic on.
fn remeasure(found: &Found, sidebar: *mut u8) -> bool {
   // SAFETY: Discord hands its live sidebar, whose field the state getter
   // reads. The state keeps the list as a pointer to the box of its `RefCell`d
   // `ListState`, an `Rc` allocation and so 8-aligned.
   unsafe {
      let state = (found.state)(sidebar.offset(found.list.field));
      if state.is_null() {
         return false;
      }
      let field = state.offset(found.list.list).cast_mut();
      let list = field.cast::<*const u8>().read_unaligned();
      if list.is_null()
         || !list.addr().is_multiple_of(align_of::<usize>())
         || list
            .offset(found.list.borrow)
            .cast::<usize>()
            .read_unaligned()
            != 0
      {
         return false;
      }
      (found.remeasure)(field);
   }
   true
}

extern "C" fn item(
   out: *mut RawAnyElement,
   env: *mut u8,
   sidebar: *mut u8,
   index: usize,
   top: usize,
   window: usize,
   cx: usize,
) -> *mut RawAnyElement {
   let Some(original) = ITEM.get() else {
      return out;
   };
   // SAFETY: the trampoline runs the original with Phoenix's arguments.
   let returned = unsafe { original(out, env, sidebar, index, top, window, cx) };
   let (true, true, Some(found)) = (
      HOOKED.load(Ordering::Acquire) && ACTIVE.load(Ordering::Acquire),
      !returned.is_null() && !sidebar.is_null(),
      FOUND.get(),
   ) else {
      return returned;
   };
   // SAFETY: as in `remeasure`; the state counts the entries above the DMs.
   let above = unsafe {
      let state = (found.state)(sidebar.offset(found.list.field));
      if state.is_null() {
         return returned;
      }
      state.offset(found.list.top).cast::<usize>().read_unaligned()
   };
   let Some(at) = index.checked_sub(above) else {
      return returned;
   };
   let drawn = {
      let order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
      order
         .rows
         .get(at)
         .and_then(|row| Some((row.first, order.drawn.get(row.section)?.clone())))
   };
   if let Some((first, section)) = drawn {
      let _ = panic::catch_unwind(AssertUnwindSafe(|| decorate(returned, first, &section)));
   }
   returned
}

/// Puts the DM `sret` holds under its section's header when it is the
/// section's first, and draws it at no height when the section is collapsed.
fn decorate(sret: *mut RawAnyElement, first: bool, section: &Drawn) {
   if !first && !section.collapsed {
      return;
   }
   let Some(mut column) = v_stack(0.0) else {
      return;
   };
   if first && let Some(header) = header(section) {
      column = push_div(column, header);
   }
   // SAFETY: moves the DM's element out of `sret`, which gets it back or the
   // column holding it.
   let mut element = unsafe { ptr::read(sret) };
   let mut holder = if section.collapsed {
      let Some(mut hidden) = raw_div() else {
         // SAFETY: puts back the element read above, which nothing took.
         unsafe { ptr::write(sret, element) };
         return;
      };
      style_div(&mut hidden, |s| s.set(s.at.display, DISPLAY_NONE));
      Some(hidden)
   } else {
      None
   };
   let held = match holder.as_mut() {
      Some(hidden) => push_any(hidden, &mut element),
      None => push_any(&mut column, &mut element),
   };
   if !held {
      // SAFETY: as above.
      unsafe { ptr::write(sret, element) };
      return;
   }
   if let Some(hidden) = holder {
      column = push_div(column, hidden);
   }
   write_any(column, sret);
}

/// The section's name in small capitals after its color and a chevron, like
/// the DM list's own "Direct Messages" header, pressed to open or close it.
fn header(section: &Drawn) -> Option<RawDiv> {
   let palette = sunbird_palette();
   let mut header = h_row(6.0, false)?;
   style_div(&mut header, |s| {
      s.length(s.at.padding[0], gpui_px(12.0));
      s.lengths(&[s.at.padding[1], s.at.padding[3]], gpui_px(8.0));
      s.length(s.at.padding[2], gpui_px(4.0));
      s.set(s.at.align_items, ALIGN_CENTER);
      s.set(s.at.mouse_cursor, CURSOR_POINTING_HAND);
      s.length(s.at.font_size, gpui_px(HEADER_FONT_PX));
      s.length(s.at.line_height, gpui_px(HEADER_FONT_PX + 4.0));
      s.hsla(s.at.text_color, color_to_hsla(palette.text_muted, None));
   });
   let chevron = if section.collapsed { "\u{25B8}" } else { "\u{25BE}" };
   header = push_div(header, label(chevron)?);
   if let Some(rgb) = section.color {
      let mut dot = raw_div()?;
      let color = phoenix_themes::Color::from_rgba_u32(rgb << 8 | 0xFF);
      style_div(&mut dot, |s| {
         s.length(s.at.size[0], gpui_px(DOT_PX));
         s.length(s.at.size[1], gpui_px(DOT_PX));
         s.lengths(&s.at.corner_radii, gpui_px(DOT_PX / 2.0));
         s.solid_background(color_to_hsla(color, None));
      });
      header = push_div(header, dot);
   }
   let name = format!("{} ({})", section.name.to_uppercase(), section.count);
   header = push_div(header, label(&name)?);
   // Section ids are wasm ids, never 0, so the data pointer is never null.
   modal::listen_mouse_down(&mut header, section.id as *mut u8, &PRESS_VTBL);
   Some(header)
}

fn label(text: &str) -> Option<RawDiv> {
   let mut label = raw_div()?;
   let mut text = str_to_any(text)?;
   push_any(&mut label, &mut text).then_some(label)
}

/// A press on a header. It is zero-sized, so the section's id rides in its
/// data pointer, which GPUI never reads or frees.
static PRESS_VTBL: RcFnVtbl = RcFnVtbl {
   drop_in_place: noop_drop as *const c_void,
   size:          0,
   align:         1,
   call_once:     press as *const c_void,
   call_mut:      press as *const c_void,
   call:          press as *const c_void,
   extra:         ptr::null(),
};

const unsafe extern "C" fn noop_drop(_data: *mut u8) {}

/// Rust ABI like the `Fn::call` slot it fills, see `modal::scrim_press`.
unsafe fn press(
   data: *const u8,
   _event: *mut u8,
   phase: u8,
   hitbox: *const c_void,
   window: *const c_void,
   _app: *mut u8,
) {
   let _ = panic::catch_unwind(|| {
      if phase == modal::PHASE_BUBBLE
         && modal::hovered(hitbox, window)
         && let Some(tx) = worker()
      {
         let _ = tx.send(data as u64);
      }
   });
}

/// The thread that runs presses, kept only once it started.
fn worker() -> Option<&'static mpsc::Sender<u64>> {
   static WORKER: OnceLock<mpsc::Sender<u64>> = OnceLock::new();
   static STARTING: Mutex<()> = Mutex::new(());
   if let Some(tx) = WORKER.get() {
      return Some(tx);
   }
   let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
   if let Some(tx) = WORKER.get() {
      return Some(tx);
   }
   let (tx, rx) = mpsc::channel::<u64>();
   let spawned = std::thread::Builder::new()
      .name("sunbird-dm-sections".to_owned())
      .spawn(move || {
         while let Ok(id) = rx.recv() {
            phoenix_runtime::wasm_button_pressed(id);
         }
      });
   match spawned {
      Ok(_) => Some(WORKER.get_or_init(|| tx)),
      Err(err) => {
         log::warn!("dm sections: no thread for header presses: {err}");
         None
      },
   }
}

// GATE-ONLY: remove before committing.
fn gate_poll() {
   #[derive(serde::Deserialize)]
   struct GateSection {
      id:        u64,
      name:      String,
      #[serde(default)]
      color:     Option<u32>,
      #[serde(default)]
      collapsed: bool,
      channels:  Vec<String>,
   }
   static LAST: Mutex<(Option<std::time::Instant>, Option<std::time::SystemTime>)> =
      Mutex::new((None, None));
   let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
   if last.0.is_some_and(|at| at.elapsed().as_millis() < 250) {
      return;
   }
   last.0 = Some(std::time::Instant::now());
   let file = "/tmp/dm-sections.json";
   let mtime = std::fs::metadata(file).and_then(|m| m.modified()).ok();
   if mtime == last.1 {
      return;
   }
   last.1 = mtime;
   drop(last);
   let sections = std::fs::read_to_string(file)
      .ok()
      .and_then(|text| serde_json::from_str::<Vec<GateSection>>(&text).ok())
      .unwrap_or_default();
   log::info!("dm sections gate: {} sections", sections.len());
   let specs = sections
      .into_iter()
      .map(|s| DmSectionSpec {
         id:        s.id | phoenix_runtime::wasm::OWNED,
         name:      s.name,
         color:     s.color,
         collapsed: s.collapsed,
         channels:  s.channels.iter().filter_map(|c| c.parse().ok()).collect(),
      })
      .collect::<Vec<_>>();
   std::thread::spawn(move || show(1, &specs));
}
