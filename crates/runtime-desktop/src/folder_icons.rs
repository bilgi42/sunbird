//! Plugin pictures in place of a collapsed server folder's grid of server
//! icons, for `phoenix.ui.setServerFolderIcon` and wasm `ui.set-folder-icon`.
//!
//! A detour on the grid has Discord build the folder's tile with no servers,
//! then pushes one image layer over it. The tile's color, shape and unread
//! badge come from that same call and stay Discord's. The folder's voice and
//! stream badge comes from its servers, so it goes too. Discord keeps the image
//! a layer drew last until the new one loads, so a link that never loads leaves
//! the picture before it, or the first server's icon at the picture's size.

use std::{
   collections::BTreeMap,
   ffi::c_void,
   panic::{
      self,
      AssertUnwindSafe,
   },
   sync::{
      Arc,
      OnceLock,
      PoisonError,
      RwLock,
      atomic::{
         AtomicBool,
         Ordering,
      },
   },
};

use phoenix_hook::image::Image;
use phoenix_sigs::{
   index::Isa,
   locate::folder_icon::{
      FOLDER,
      GridFields,
      ID_BYTES,
      LAYER_BYTES,
      LayerFields,
      MASK_BYTES,
      SOURCE_BYTES,
   },
};

use crate::accessories;

/// Where the picture sits in the folder's 48 px tile, in pixels, before the
/// tile's slide while the folder opens. Measured design values, like
/// `server_list::BUTTON_PX`: the picture covers the tile and its mask rounds
/// it.
struct Placement {
   x:      u16,
   y:      u16,
   size:   u16,
   corner: u16,
}

const PLACEMENT: Placement = Placement {
   x:      0,
   y:      0,
   size:   48,
   corner: 0,
};

// Every one is over 16 bytes, so each C ABI returns it through a hidden slot
// (`x8` on arm64, the first argument on x86-64), as Discord's own functions
// do. Layers pack at a 0x38 stride, and Linux x86-64's grid keeps a mask at 8
// past a 16-byte boundary, so none needs more than 8.
#[repr(C, align(8))]
struct Mask([u8; MASK_BYTES]);

#[repr(C, align(8))]
struct Source([u8; SOURCE_BYTES]);

#[repr(C, align(8))]
struct Layer {
   source: Source,
   fields: [u8; LAYER_BYTES - SOURCE_BYTES],
}

#[repr(C, align(8))]
struct Id([u8; ID_BYTES]);

// `FolderGrid::fields` accepts a grid only for buffers of these sizes.
const _: () = assert!(
   size_of::<Mask>() == MASK_BYTES
      && size_of::<Source>() == SOURCE_BYTES
      && size_of::<Layer>() == LAYER_BYTES
      && size_of::<Id>() == ID_BYTES
);

/// The grid: `ElementId`, color, the folder's servers and their count, the
/// mention badge, the slide, two words passed through, and `cx`. Win64 passes
/// the slide in the stack slot after the badge's, so it goes there; arm64 and
/// System V pass it in a float register wherever it sits. Hooked plainly,
/// since `crate::hook_sret` would take `x7` (`cx`) on arm64.
type GridFn = unsafe extern "C" fn(
   *const u8,
   *const u8,
   *const usize,
   usize,
   *const u8,
   f32,
   usize,
   usize,
   *mut c_void,
) -> Mask;
/// `BlobMask::layer(self, layer) -> BlobMask`, moving both.
type LayerFn = unsafe extern "C" fn(*mut Mask, *mut Layer) -> Mask;
/// `<ImageSource as From<&str>>::from`, which copies the string.
type SourceFn = unsafe extern "C" fn(*const u8, usize) -> Source;
/// `ElementId::from((name, id))`, the id a folder's grid is named with.
type FolderIdFn = unsafe extern "C" fn(*const u8, usize, u64) -> Id;

/// A plugin's picture.
struct Icon {
   id:  u64,
   url: Arc<str>,
}

/// The pictures set, by the integer in the `ElementId` of the folder each is
/// on, oldest first. A folder shows its latest, so removing that one shows the
/// one before.
struct Icons {
   by_folder: BTreeMap<u64, Vec<Icon>>,
   /// The folder each picture is on, by picture id.
   folder_of: BTreeMap<u64, u64>,
}

static ICONS: RwLock<Icons> = RwLock::new(Icons::new());
/// Whether [`ICONS`] holds any, read before every grid draws.
static ANY: AtomicBool = AtomicBool::new(false);
static HOOKED: OnceLock<Hooked> = OnceLock::new();

/// The grid's trampoline and what drawing a picture takes.
struct Hooked {
   original:  GridFn,
   layer:     LayerFn,
   source:    SourceFn,
   folder_id: FolderIdFn,
   at:        GridFields,
}

/// Hooks the folder grid from [`crate::prepare`], before `server_list` hooks
/// the entry the locator reads.
pub fn install(image: &Image<'static>, ix: &crate::located::LazyIndex<'_>) {
   let found = crate::located::FOLDER_GRID.get(ix).and_then(|found| {
      let at = found.fields(Isa::HOST, || Ok(crate::located::SCALE_FADE.get(ix)?.layout))?;
      Ok((found, at))
   });
   let (found, at) = match found {
      Ok(found) => found,
      Err(err) => {
         log::warn!("folder icons: {err}, no folder pictures");
         return;
      },
   };
   // SAFETY: the locator found these with these signatures on this build,
   // and `fields` checked the sizes they return by value.
   let (layer, source, folder_id) = unsafe {
      (
         std::mem::transmute::<usize, LayerFn>(found.layer),
         std::mem::transmute::<usize, SourceFn>(found.source),
         std::mem::transmute::<usize, FolderIdFn>(found.folder_id),
      )
   };
   // SAFETY: runs before Discord's threads, and `grid` has the grid's native
   // ABI.
   let Some(original) = (unsafe {
      crate::hook::<GridFn>(
         image,
         found.grid,
         grid as *const () as usize,
         "folder icons",
      )
   }) else {
      return;
   };
   let _ = HOOKED.set(Hooked {
      original,
      layer,
      source,
      folder_id,
      at,
   });
   log::info!("folder icons: hooked the folder grid @ {:#x}", found.grid);
}

/// Shows `url` on folder `folder` as picture `id`, replacing the picture `id`
/// showed before, and redraws. False when the grid is not hooked.
pub fn set(id: u64, folder: u64, url: &str) -> bool {
   let Some(key) = HOOKED.get().and_then(|hooked| hooked.key(folder)) else {
      return false;
   };
   let mut icons = ICONS.write().unwrap_or_else(PoisonError::into_inner);
   icons.set(id, key, url.into());
   ANY.store(true, Ordering::Release);
   drop(icons);
   accessories::invalidate_discord_windows();
   true
}

pub fn remove(ids: &[u64]) {
   if ids.is_empty() {
      return;
   }
   let mut icons = ICONS.write().unwrap_or_else(PoisonError::into_inner);
   if icons.remove(ids) {
      ANY.store(!icons.by_folder.is_empty(), Ordering::Release);
      drop(icons);
      accessories::invalidate_discord_windows();
   }
}

impl Icons {
   const fn new() -> Self {
      Self {
         by_folder: BTreeMap::new(),
         folder_of: BTreeMap::new(),
      }
   }

   /// Shows `url` on the folder `key` names as picture `id`, in place of what
   /// `id` showed before.
   fn set(&mut self, id: u64, key: u64, url: Arc<str>) {
      self.remove(&[id]);
      self.folder_of.insert(id, key);
      self
         .by_folder
         .entry(key)
         .or_default()
         .push(Icon { id, url });
   }

   /// Takes pictures `ids` down, and whether any was up.
   fn remove(&mut self, ids: &[u64]) -> bool {
      let mut removed = false;
      for id in ids {
         let Some(key) = self.folder_of.remove(id) else {
            continue;
         };
         removed = true;
         if let Some(stack) = self.by_folder.get_mut(&key) {
            stack.retain(|icon| icon.id != *id);
            if stack.is_empty() {
               self.by_folder.remove(&key);
            }
         }
      }
      removed
   }

   /// The picture the folder `key` names shows.
   fn shown(&self, key: u64) -> Option<&Arc<str>> {
      self.by_folder.get(&key)?.last().map(|icon| &icon.url)
   }
}

impl Hooked {
   /// The integer in folder `folder`'s `ElementId`, as Discord builds it.
   fn key(&self, folder: u64) -> Option<u64> {
      // SAFETY: `folder_id` builds an `ElementId` named by `FOLDER`, a static,
      // into a slot of `ID_BYTES`, which `fields` checked it writes no further.
      let id = unsafe { (self.folder_id)(FOLDER.as_ptr(), FOLDER.len(), folder) };
      let at = &self.at.id;
      if *id.0.get(at.tag_at)? != at.tag {
         return None;
      }
      let key = id.0.get(at.key_at..at.key_at + 8)?;
      Some(u64::from_ne_bytes(key.try_into().ok()?))
   }

   /// The picture set for the folder `id` names, and its layer built but for
   /// the source.
   fn picked(&self, id: *const u8, slide: f32) -> Option<(Arc<str>, Layer)> {
      let at = &self.at.id;
      // SAFETY: Discord hands the folder's live `ElementId`, inside which the
      // located tag and key sit.
      if unsafe { id.add(at.tag_at).read() } != at.tag {
         return None;
      }
      // SAFETY: as above, the tag naming the variant with the key.
      let key = unsafe { id.add(at.key_at).cast::<u64>().read_unaligned() };
      let url = ICONS
         .read()
         .unwrap_or_else(PoisonError::into_inner)
         .shown(key)
         .map(Arc::clone)?;
      Some((url, layer(&self.at.layer, slide)?))
   }
}

/// A layer drawing the picture at [`PLACEMENT`], its source still empty.
fn layer(offsets: &LayerFields, slide: f32) -> Option<Layer> {
   #[expect(
      clippy::cast_possible_truncation,
      clippy::cast_sign_loss,
      reason = "saturates at 0 and u16::MAX like the grid's own rounding"
   )]
   let slide = slide.round() as u16;
   let mut layer = Layer {
      source: Source([0; SOURCE_BYTES]),
      fields: [0; LAYER_BYTES - SOURCE_BYTES],
   };
   let mut put = |at: usize, values: &[u16]| {
      for (index, value) in values.iter().enumerate() {
         layer
            .fields
            .get_mut(at + 2 * index..at + 2 * index + 2)?
            .copy_from_slice(&value.to_ne_bytes());
      }
      Some(())
   };
   let corner = PLACEMENT.corner;
   put(offsets.kind, &[offsets.image])?;
   put(offsets.corners, &[corner; 4])?;
   put(offsets.origin, &[
      PLACEMENT.x,
      PLACEMENT.y.saturating_add(slide),
   ])?;
   put(offsets.extent, &[PLACEMENT.size; 2])?;
   Some(layer)
}

/// Discord's grid, or with a picture set for the folder, its tile without
/// servers and the picture over it. Discord's code is called once either
/// way: past the tile, nothing located could drop the mask.
unsafe extern "C" fn grid(
   id: *const u8,
   color: *const u8,
   guilds: *const usize,
   count: usize,
   badge: *const u8,
   slide: f32,
   a5: usize,
   a6: usize,
   cx: *mut c_void,
) -> Mask {
   // The jump is written just before `HOOKED` is set, all before Discord
   // runs.
   let hooked = HOOKED.wait();
   let picked = if ANY.load(Ordering::Acquire) && !id.is_null() {
      panic::catch_unwind(AssertUnwindSafe(|| hooked.picked(id, slide)))
         .ok()
         .flatten()
   } else {
      None
   };
   let Some((url, mut layer)) = picked else {
      // SAFETY: the trampoline runs the grid with Discord's own arguments.
      return unsafe { (hooked.original)(id, color, guilds, count, badge, slide, a5, a6, cx) };
   };
   // SAFETY: as above, with no servers to draw.
   let mut mask = unsafe { (hooked.original)(id, color, guilds, 0, badge, slide, a5, a6, cx) };
   // SAFETY: `url` is live UTF-8 for the call, and the source copies it.
   layer.source = unsafe { (hooked.source)(url.as_ptr(), url.len()) };
   // SAFETY: `mask` is the grid's own, `layer` holds a source and the fields
   // the push reads at their located offsets, and the push moves both out of
   // these buffers, which are not touched again.
   unsafe { (hooked.layer)(&raw mut mask, &raw mut layer) }
}

#[cfg(test)]
mod tests {
   use super::Icons;

   #[test]
   fn latest_shows_and_removing_it_shows_the_one_before() {
      let mut icons = Icons::new();
      icons.set(1, 7, "a".into());
      icons.set(2, 7, "b".into());
      icons.set(3, 8, "c".into());
      assert_eq!(icons.shown(7).map(|url| &**url), Some("b"));
      assert!(icons.remove(&[2]));
      assert_eq!(icons.shown(7).map(|url| &**url), Some("a"));
      icons.set(1, 8, "d".into());
      assert_eq!(icons.shown(7), None);
      assert_eq!(icons.shown(8).map(|url| &**url), Some("d"));
      assert!(!icons.remove(&[]));
      assert!(icons.remove(&[1, 3]));
      assert!(!icons.remove(&[1]));
      assert!(icons.by_folder.is_empty() && icons.folder_of.is_empty());
   }
}
