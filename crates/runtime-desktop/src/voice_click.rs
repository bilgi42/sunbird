//! The `voice-double-click` tweak: a voice or stage channel in the channel
//! list joins on a double click instead of a single one.
//!
//! The channel row gives voice and stage rows a left mouse-down listener that
//! joins on the press. Both `call` slots of its closure's vtable hold
//! [`press`], which drops a single press on a channel the user is not in
//! while a plugin holds the tweak, and hands every other call on unchanged.
//! The menu's Join, keyboard, links and calls never reach this listener.

use std::{
   ffi::c_void,
   sync::{
      OnceLock,
      atomic::{
         AtomicBool,
         Ordering,
      },
   },
};

use phoenix_hook::image::Image;
use phoenix_sigs::locate::voice_click::{
   CALL,
   CALL_MUT,
};

use crate::{
   double_click::{
      BUTTON,
      CLICK_COUNT,
      LEFT,
   },
   modal,
};

/// The closure's `Fn::call`, Rust ABI: `(data, event, phase, hitbox, window,
/// app)`.
type CallFn = unsafe fn(*const u8, *const u8, u8, *const c_void, *const c_void, *mut c_void);

static ORIGINAL: OnceLock<CallFn> = OnceLock::new();
static SWAPPED: AtomicBool = AtomicBool::new(false);
/// Whether a plugin holds the tweak.
static GATING: AtomicBool = AtomicBool::new(false);
static WARNED: AtomicBool = AtomicBool::new(false);

pub fn install(image: &Image<'static>, ix: &crate::located::LazyIndex<'_>) {
   // Without either, a press could not tell the row it lands on or the
   // channel the user is in.
   if !modal::tests_hover() || !crate::client_commands::located() {
      return log::warn!("voice click: no hitbox test or command runner");
   }
   let found = match crate::located::VOICE_CLICK.get(ix) {
      Ok(found) => found,
      Err(err) => return log::warn!("voice click: {err}"),
   };
   let slots = [found.vtable + CALL_MUT, found.vtable + CALL];
   if slots
      .iter()
      .any(|&slot| image.read_usize(slot) != Some(found.call))
   {
      return log::warn!("voice click: {:#x} holds another listener", found.vtable);
   }
   // SAFETY: `sigs` matched `call` to the closure's `Fn::call`, which `CallFn`
   // spells.
   let _ = ORIGINAL.set(unsafe { std::mem::transmute::<usize, CallFn>(found.call) });
   let writes = slots.map(|slot| (slot, press as *const () as usize));
   // SAFETY: runs before Discord's threads, both slots hold `call` as checked
   // above, and `press` takes its arguments and forwards them to it.
   if let Err(err) = unsafe { image.swap_words(&writes) } {
      return log::warn!("voice click: {err}");
   }
   SWAPPED.store(true, Ordering::Release);
   log::info!("voice click: listener {:#x}", found.call);
}

pub fn ready() -> bool {
   SWAPPED.load(Ordering::Acquire)
}

pub fn enable(on: bool) {
   if ready() && GATING.swap(on, Ordering::AcqRel) != on {
      log::info!("voice click: double click {}", if on { "on" } else { "off" });
   }
}

/// Rust ABI like the `Fn::call` slots it fills. Every voice row's listener
/// sees each press in the window, in both phases.
unsafe fn press(
   data: *const u8,
   event: *const u8,
   phase: u8,
   hitbox: *const c_void,
   window: *const c_void,
   app: *mut c_void,
) {
   let dropped = GATING.load(Ordering::Acquire)
      && std::panic::catch_unwind(|| {
         // SAFETY: GPUI's arguments for the closure.
         unsafe { single_press(data, event, phase, hitbox, window) }
      })
      .unwrap_or(false);
   if !dropped && let Some(original) = ORIGINAL.get() {
      // SAFETY: the closure's own `call`, with the arguments GPUI handed it.
      unsafe { original(data, event, phase, hitbox, window, app) };
   }
}

/// Whether this is a single left press on the row of a channel the user is
/// not in.
///
/// # Safety
/// GPUI's arguments for the closure.
unsafe fn single_press(
   data: *const u8,
   event: *const u8,
   phase: u8,
   hitbox: *const c_void,
   window: *const c_void,
) -> bool {
   if phase != modal::PHASE_BUBBLE {
      return false;
   }
   // SAFETY: GPUI passes the live `MouseDownEvent`.
   let (count, button) = unsafe {
      (
         event.add(CLICK_COUNT).cast::<u64>().read_unaligned(),
         event.add(BUTTON).read(),
      )
   };
   if button != LEFT || count >= 2 || !modal::hovered(hitbox, window) {
      return false;
   }
   // SAFETY: the closure captures the row's channel id first, as `sigs`
   // checked.
   let channel = unsafe { data.cast::<u64>().read_unaligned() };
   !connected_to(channel)
}

/// Whether the user is in voice on `channel`. When the client cannot say,
/// the press joins as Discord's own does.
fn connected_to(channel: u64) -> bool {
   #[derive(serde::Deserialize)]
   struct VoiceState {
      channel_id: Option<Snowflake>,
   }

   #[derive(serde::Deserialize)]
   #[serde(untagged)]
   enum Snowflake {
      Number(u64),
      Text(String),
   }

   let state = phoenix_runtime::discord::command("voice_state", "{}")
      .map_err(|err| err.to_string())
      .and_then(|json| {
         serde_json::from_str::<VoiceState>(&json).map_err(|err| err.to_string())
      });
   match state {
      Ok(VoiceState {
         channel_id: Some(Snowflake::Number(id)),
      }) => id == channel,
      Ok(VoiceState {
         channel_id: Some(Snowflake::Text(id)),
      }) => id.parse() == Ok(channel),
      Ok(VoiceState { channel_id: None }) => false,
      Err(err) => {
         if !WARNED.swap(true, Ordering::Relaxed) {
            log::warn!("voice click: voice_state: {err}");
         }
         true
      },
   }
}
