//! Gives still images and plain videos the media viewer's GIF favorite star,
//! which Phoenix only shows for animated images and GIF videos.

use std::sync::{
   Mutex,
   OnceLock,
   PoisonError,
};

use phoenix_runtime::UiRefusal;
use phoenix_sigs::locate::{
   CodePatch,
   apply_all,
   mobile,
};

static PATCHES: OnceLock<Option<[CodePatch; 4]>> = OnceLock::new();
/// The handles of plugins holding the star on, patched while any does.
static HOLDS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

pub fn take() -> Result<u64, UiRefusal> {
   let patches = PATCHES.get_or_init(|| {
      let state = phoenix_runtime::state()?;
      crate::located::get("viewer_star", &state.image, false, mobile::viewer_star)
         .inspect_err(|err| log::warn!("favorite media: {err}"))
         .ok()
   });
   let Some(patches) = patches.as_ref() else {
      return Err(UiRefusal::NotFoundInThisBuild);
   };
   let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
   if holds.is_empty() && !write(patches, true) {
      write(patches, false);
      return Err(UiRefusal::Failed);
   }
   let handle = crate::bridge::next_handle();
   holds.push(handle);
   // Held through the write, so a release cannot restore in between.
   drop(holds);
   Ok(handle)
}

/// Drops a hold [`take`] handed out, restoring Phoenix's code after the last.
/// False when `handle` is not one.
pub fn release(handle: u64) -> bool {
   let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
   let Some(at) = holds.iter().position(|&held| held == handle) else {
      return false;
   };
   holds.swap_remove(at);
   if holds.is_empty()
      && let Some(patches) = PATCHES.get().and_then(Option::as_ref)
   {
      write(patches, false);
   }
   drop(holds);
   true
}

fn write(patches: &[CodePatch; 4], on: bool) -> bool {
   let Some(state) = phoenix_runtime::state() else {
      return false;
   };
   // SAFETY: each patch is one aligned arm64 instruction, which a thread
   // runs whole, old or new, and the locator orders them so every mix of
   // old and new keeps the viewer's own behavior or the patched one, when
   // restored in reverse.
   unsafe { apply_all(&state.image, patches, on) }
      .inspect_err(|err| log::error!("favorite media: {err}"))
      .is_ok()
}
