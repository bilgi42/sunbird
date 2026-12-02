//! What draws a collapsed server folder's grid of server icons, and what a
//! hook needs to draw one picture there instead.
//!
//! The grid is a `mana_gpui` `BlobMask`: the folder's color and shape, its
//! unread badge, and a layer per server icon, pushed through
//! `BlobMask::layer`. A layer is an `ImageSource`, then `u16`s: its kind, four
//! corner radii, its offset and its size.

use crate::{
   Found,
   index::{
      Index,
      Isa,
      Op,
      Reg,
      Step,
      Value,
      flow::{
         self,
         Val,
      },
   },
   locate::{
      rail,
      scale_fade::ScaleFadeLayout,
   },
   one,
};

/// The folder's voice and stream badge, which the grid and the folder being
/// dragged load.
pub const MEDIA_BADGE: &[u8] = b"guild-folder-media-badge";
/// The name in a folder's `ElementId`.
pub const FOLDER: &[u8] = b"folder";
/// How far past the layer's start its kind is looked for.
const MAX_SOURCE: isize = 0x40;
/// The places that draw the grid, all in the function drawing a folder: one
/// for a collapsed folder and one while it opens.
const GRID_SITES: usize = 2;

/// A collapsed folder's grid and what replacing its icons takes.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct FolderGrid {
   /// `fn(out: &mut BlobMask, id: &ElementId, color: &(u32, Hsla), guilds:
   /// *const Arc<Guild>, count: usize, badge: &Badge, slide: f32, usize,
   /// usize, cx) -> out`, the grid of the first four servers' icons. Win64
   /// passes `slide` in its stack slot between `badge` and the two words.
   pub grid:      usize,
   /// `BlobMask::layer(out: &mut BlobMask, self: &mut BlobMask, layer:
   /// &Layer) -> out`, which moves `self` into `out` with `layer` added.
   pub layer:     usize,
   /// How many integer arguments [`Self::grid`] takes, the slot included, from
   /// the highest stack slot it reads, `None` when it reads none. A float
   /// argument counts only where Win64 gives it a slot.
   pub args:      Option<usize>,
   /// The bytes of a `BlobMask`, which [`Self::layer`] moves.
   pub mask_size: usize,
   pub layout:    LayerLayout,
   /// `<ImageSource as From<&str>>::from(out, ptr, len) -> out`: a URL, or an
   /// asset path when the string parses as none.
   pub source:    usize,
   /// `fn(out: &mut ElementId, name: *const u8, len: usize, id: u64) -> out`,
   /// the id a folder's grid is named with, its integer a hash of the id.
   pub folder_id: usize,
   /// Read off [`Self::folder_id`] on x86-64 only. arm64 builds set the tag
   /// in an outlined stub that also calls the hasher, which the walk cannot
   /// see into, and `scale_fade` reads the same layout there.
   pub id:        Option<IdLayout>,
}

/// Where an `ElementId` keeps the tag of the variant [`FolderGrid::folder_id`]
/// builds, and its integer.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct IdLayout {
   pub tag_at: usize,
   pub tag:    u8,
   pub key_at: usize,
}

/// Where a layer keeps its fields, as the grid writes them.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct LayerLayout {
   /// The bytes [`FolderGrid::layer`] copies.
   pub size:    usize,
   /// The `ImageSource`, at the layer's start, is this many bytes.
   pub source:  usize,
   /// Where the kind sits, and the kind of an image.
   pub kind:    usize,
   pub image:   u16,
   /// Where the four corner radii start.
   pub corners: usize,
   /// Where the offset in the tile starts, `x` then `y`.
   pub origin:  usize,
   /// Where the size starts, width then height.
   pub extent:  usize,
   /// How wide and high the grid draws each icon.
   pub icon:    u16,
}

/// The bytes of a `BlobMask`, which the grid and the layer push return by
/// value, so a hook's buffer for one must be exactly this.
pub const MASK_BYTES: usize = 0x1E0;
/// The bytes of an `ImageSource`, a layer's start.
pub const SOURCE_BYTES: usize = 0x20;
/// Room for a layer, 0x38 bytes on the build this was read from.
pub const LAYER_BYTES: usize = 0x40;
/// Room for an `ElementId`, whose size nothing locates.
pub const ID_BYTES: usize = 0x80;

/// Where a hook writes a layer's fields and reads a folder's `ElementId`.
#[derive(Clone, Copy, Debug)]
pub struct GridFields {
   pub layer: LayerFields,
   pub id:    IdLayout,
}

/// Where a hook writes a layer's fields, as offsets past its source.
#[derive(Clone, Copy, Debug)]
pub struct LayerFields {
   pub kind:    usize,
   pub image:   u16,
   pub corners: usize,
   pub origin:  usize,
   pub extent:  usize,
}

impl FolderGrid {
   /// Where a hook drawing over this grid with buffers of [`MASK_BYTES`],
   /// [`SOURCE_BYTES`], [`LAYER_BYTES`] and [`ID_BYTES`] finds its fields, or
   /// why it can't on `isa`. `fade` gives the `ElementId` layout where
   /// [`Self::id`] is `None`.
   ///
   /// The hook forwards ten arguments, which Win64 gives each a register or
   /// stack slot, System V passes with the slide in `xmm0` and the last three
   /// on the stack, and arm64 passes in registers. A build that adds one reads
   /// one more, so the hook stays off there.
   pub fn fields(
      &self,
      isa: Isa,
      fade: impl FnOnce() -> Found<ScaleFadeLayout>,
   ) -> Found<GridFields> {
      let args = match isa {
         Isa::X86_64 { win64: true } => Some(10),
         Isa::X86_64 { win64: false } => Some(9),
         Isa::Aarch64 => None,
         Isa::Thumb2 => return Err("no folder grid on Thumb-2".to_owned()),
      };
      if self.args != args {
         return Err(format!(
            "the folder grid reads {:?} arguments, not {args:?}",
            self.args
         ));
      }
      if self.mask_size != MASK_BYTES {
         return Err(format!(
            "the folder mask is {:#x} bytes, not {MASK_BYTES:#x}",
            self.mask_size
         ));
      }
      let layout = &self.layout;
      if layout.source != SOURCE_BYTES || layout.size <= SOURCE_BYTES || layout.size > LAYER_BYTES {
         return Err(format!(
            "a layer is {:#x} bytes from a {:#x} byte source, not up to {LAYER_BYTES:#x} from \
             {SOURCE_BYTES:#x}",
            layout.size, layout.source
         ));
      }
      let field = |at: usize, len: usize| {
         at.checked_sub(SOURCE_BYTES)
            .filter(|past| {
               past
                  .checked_add(len)
                  .is_some_and(|end| end <= layout.size - SOURCE_BYTES)
            })
            .ok_or_else(|| {
               format!(
                  "a layer field at {at:#x} is outside its {:#x} bytes",
                  layout.size
               )
            })
      };
      let layer = LayerFields {
         kind:    field(layout.kind, 2)?,
         image:   layout.image,
         corners: field(layout.corners, 8)?,
         origin:  field(layout.origin, 4)?,
         extent:  field(layout.extent, 4)?,
      };
      let id = if let Some(id) = self.id {
         id
      } else {
         let fade = fade()?;
         IdLayout {
            tag_at: fade.element_id_tag_off,
            tag:    fade.element_id_tag,
            key_at: fade.element_id_key,
         }
      };
      for (at, len) in [(id.tag_at, 1), (id.key_at, 8)] {
         if at.checked_add(len).is_none_or(|end| end > ID_BYTES) {
            return Err(format!(
               "an ElementId field at {at:#x} is past {ID_BYTES:#x}"
            ));
         }
      }
      Ok(GridFields { layer, id })
   }
}

/// A store into the frame, at its offset from the entry stack pointer, with
/// its width and the constant it writes when the walk knows it.
#[derive(Clone, Copy)]
struct Put {
   at:    isize,
   size:  u8,
   value: Option<u64>,
}

/// Finds the grid, the layer push it makes, the layer's layout, and what
/// builds a source and a folder's id. `img_new` is `img(&str)` from
/// [`crate::locate::image::img_builders`].
///
/// The grid is the loader of [`MEDIA_BADGE`] that the one loader of
/// [`rail::FOLDER`] calls (the server list's entry, or from build 2383 its
/// callee), and only that function calls it, from [`GRID_SITES`] places. Its
/// one call taking a layer built in its frame, a kind and six `u16`s then a
/// square size, is the push.
pub fn folder_grid(ix: &Index<'_>, img_new: usize) -> Found<FolderGrid> {
   let folders = rail::loader(ix, rail::FOLDER)?;
   let mut loaders = ix
      .text(MEDIA_BADGE)
      .into_iter()
      .flat_map(|at| ix.loads_of(at..at + 1))
      .filter_map(|(site, _)| ix.function(site).map(|func| func.start))
      .collect::<Vec<_>>();
   loaders.sort_unstable();
   loaders.dedup();
   let mut grids = Vec::new();
   for &loader in &loaders {
      let sites = ix.func(loader)?.flat_call_sites();
      if sites.len() == GRID_SITES
         && sites
            .iter()
            .all(|&site| ix.function(site).is_some_and(|func| func.start == folders))
      {
         grids.push(loader);
      }
   }
   let grid = one(
      &format!("the folder grid {folders:#x} calls from {GRID_SITES} places"),
      &grids,
   )?;
   crate::locate::entry_hookable(ix, grid)?;

   let (layer, mut layout) = layer_push(ix, grid)?;
   let (size, mask_size) = push_sizes(ix, layer)?;
   if size < layout.extent + 4 {
      return Err(format!(
         "{layer:#x} copies {size:#x} bytes of a layer sized at {:#x} or more",
         layout.extent + 4
      ));
   }
   layout.size = size;
   let source = source_from_str(ix, img_new, layout.source)?;
   let folder_id = folder_id(ix, folders, grid)?;
   Ok(FolderGrid {
      grid,
      args: crate::locate::stack_arity(ix, &ix.func(grid)?),
      layer,
      mask_size,
      layout,
      source,
      folder_id,
      id: (ix.isa != Isa::Aarch64)
         .then(|| id_layout(ix, folder_id))
         .transpose()?,
   })
}

/// The push in `grid` and the layer layout its stores show: the call taking
/// a frame slot in its second argument, the slot holding, from where the
/// source ends, a constant kind, six more `u16`s, and a square size.
fn layer_push(ix: &Index<'_>, grid: usize) -> Found<(usize, LayerLayout)> {
   let isa = ix.isa;
   let (Some(out), Some(this), Some(arg)) = (isa.slot(), isa.slot_arg(0), isa.slot_arg(1)) else {
      return Err("no registers for a layer push".to_owned());
   };
   let steps = ix.func(grid)?.flat_steps();
   let mut puts = Vec::<Put>::new();
   let mut found = Vec::new();
   flow::walk(isa, &steps, |_, step, regs| {
      let val = |reg: Reg| regs[usize::from(reg)];
      let known = |value: Value| {
         match value {
            Value::Imm(value) => Some(value),
            Value::Reg(reg) => {
               match val(reg) {
                  Val::Imm(value) => Some(value),
                  _ => None,
               }
            },
         }
      };
      match step.op {
         Op::Store {
            value,
            base,
            offset,
            size,
         } => {
            if let Val::Stack(at) = val(base) {
               puts.push(Put {
                  at: at + offset,
                  size,
                  value: known(value),
               });
            }
         },
         Op::StorePair {
            values,
            base,
            offset,
            size,
         } => {
            if let Val::Stack(at) = val(base) {
               for (reg, past) in values.into_iter().zip([0, isize::from(size)]) {
                  puts.push(Put {
                     at: at + offset + past,
                     size,
                     value: known(Value::Reg(reg)),
                  });
               }
            }
         },
         Op::Call(callee) => {
            if let (Val::Stack(_), Val::Stack(_), Val::Stack(slot)) =
               (val(out), val(this), val(arg))
            {
               let layouts = layer_layouts(&puts, slot);
               if !layouts.is_empty() {
                  found.push((callee, layouts));
               }
            }
            puts.clear();
         },
         _ if flow::calls(step) => puts.clear(),
         _ => {},
      }
   });
   match &found[..] {
      [(push, layouts)] => {
         Ok((
            *push,
            one(&format!("the layer layout {grid:#x} pushes"), layouts)?,
         ))
      },
      _ => {
         Err(format!(
            "{grid:#x} pushes {} layers built in its frame",
            found.len()
         ))
      },
   }
}

/// Every layout `puts` give a layer at `slot`. A field holds the last store
/// touching any of its bytes, and only when that store covers exactly it,
/// since a wider or shifted one leaves a value the walk does not rebuild.
fn layer_layouts(puts: &[Put], slot: isize) -> Vec<LayerLayout> {
   let at = |offset: isize, size: u8| {
      let (start, end) = (slot + offset, slot + offset + isize::from(size));
      puts
         .iter()
         .rev()
         .find(|put| put.at < end && start < put.at + isize::from(put.size))
         .filter(|put| put.at == start && put.size == size)
   };
   (8..=MAX_SOURCE)
      .step_by(8)
      .filter_map(|source| {
         let image = u16::try_from(at(source, 2)?.value?).ok()?;
         if !(1..=6).all(|field| at(source + 2 * field, 2).is_some()) {
            return None;
         }
         let extent = at(source + 14, 4)?.value?;
         let (width, height) = (extent & 0xFFFF, extent >> 16);
         if width != height || width == 0 {
            return None;
         }
         let source = usize::try_from(source).ok()?;
         Some(LayerLayout {
            size: 0,
            source,
            kind: source,
            image,
            corners: source + 2,
            origin: source + 10,
            extent: source + 14,
            icon: u16::try_from(width).ok()?,
         })
      })
      .collect()
}

/// How many bytes of a layer `push` reads, and the size of the `BlobMask` it
/// moves: its loads through the layer pointer, and the constant length of its
/// one copy from `self` into the return slot, a call or a tail jump.
fn push_sizes(ix: &Index<'_>, push: usize) -> Found<(usize, usize)> {
   let isa = ix.isa;
   let (Some(out), Some(this), Some(layer)) = (isa.slot(), isa.slot_arg(0), isa.slot_arg(1)) else {
      return Err("no registers for a layer push".to_owned());
   };
   let (Some(dst), Some(src), Some(len)) = (isa.arg(0), isa.arg(1), isa.arg(2)) else {
      return Err("no registers for a copy".to_owned());
   };
   let func = ix.func(push)?;
   let steps = func.steps();
   let mut read = 0;
   let mut before = false;
   flow::follow(isa, &steps, layer, |step, holds| {
      let (base, offset, bytes) = match step.op {
         Op::Load {
            base, offset, size, ..
         } => (base, offset, isize::from(size)),
         Op::LoadPair {
            base, offset, size, ..
         } => (base, offset, 2 * isize::from(size)),
         _ => return,
      };
      if holds(base) {
         before |= offset < 0;
         read = read.max(offset + bytes);
      }
   });
   if before {
      return Err(format!("{push:#x} reads before the layer it is handed"));
   }
   let calls_out = |step: &Step| {
      flow::calls(step)
         || matches!(step.op, Op::Jump(target) if !(func.start..func.end).contains(&target))
   };
   let carries = |entry: Reg, arg: Reg| {
      let mut carried = Vec::with_capacity(steps.len());
      flow::follow(isa, &steps, entry, |step, holds| {
         carried.push(calls_out(step) && holds(arg));
      });
      carried
   };
   let copies = carries(out, dst)
      .into_iter()
      .zip(carries(this, src))
      .map(|(into_slot, from_self)| into_slot && from_self)
      .collect::<Vec<_>>();
   let mut lengths = Vec::new();
   flow::walk(isa, &steps, |index, _, regs| {
      if copies.get(index) == Some(&true) {
         lengths.push(match regs[usize::from(len)] {
            Val::Imm(value) => usize::try_from(value).ok(),
            _ => None,
         });
      }
   });
   let mask = one(&format!("the copy of self {push:#x} returns"), &lengths)?
      .ok_or_else(|| format!("{push:#x} copies self by no constant length"))?;
   let read = usize::try_from(read)
      .ok()
      .filter(|&read| read > 0)
      .ok_or_else(|| format!("{push:#x} reads no layer"))?;
   Ok((read, mask))
}

/// `<ImageSource as From<&str>>::from`, the call `img(&str)` builds its source
/// with.
///
/// It is the one call taking the string whose return slot no later call
/// takes, since `img(&str)` moves the source into the element itself, and the
/// only one writing `bytes`, a source's size, through that slot. x86-64
/// builds also leave the string in the argument registers across the element
/// state's constructor, whose slot a later call copies out.
fn source_from_str(ix: &Index<'_>, img_new: usize, bytes: usize) -> Found<usize> {
   let isa = ix.isa;
   let (Some(out), Some(ptr), Some(len)) = (isa.slot(), isa.slot_arg(0), isa.slot_arg(1)) else {
      return Err("no registers for a string".to_owned());
   };
   let steps = ix.func(img_new)?.flat_steps();
   let takes = |reg: Reg| {
      let mut sites = Vec::new();
      let mut index = 0;
      flow::follow(isa, &steps, reg, |step, holds| {
         if matches!(step.op, Op::Call(_)) && holds(reg) {
            sites.push(index);
         }
         index += 1;
      });
      sites
   };
   let lens = takes(len);
   let strings = takes(ptr)
      .into_iter()
      .filter(|site| lens.contains(site))
      .collect::<Vec<_>>();
   let mut candidates = Vec::<Taker>::new();
   flow::walk(isa, &steps, |index, step, regs| {
      if !flow::calls(step) {
         return;
      }
      let val = |reg: Reg| regs[usize::from(reg)];
      for reg in (0..).map_while(|n| isa.arg(n)).chain([out]) {
         if let Val::Stack(at) = val(reg) {
            for taker in candidates.iter_mut().filter(|taker| taker.slot == at) {
               taker.passed_on = true;
            }
         }
      }
      if let Op::Call(callee) = step.op
         && strings.contains(&index)
         && let Val::Stack(slot) = val(out)
      {
         candidates.push(Taker {
            callee,
            slot,
            passed_on: false,
         });
      }
   });
   let kept = candidates
      .iter()
      .filter(|taker| !taker.passed_on)
      .map(|taker| taker.callee)
      .collect::<Vec<_>>();
   let source = one(
      &format!(
         "the source {img_new:#x} builds, of {} calls taking its string",
         strings.len()
      ),
      &kept,
   )?;
   let mut sized = candidates
      .iter()
      .map(|taker| taker.callee)
      .filter(|&callee| slot_extent(ix, callee).is_ok_and(|written| written == bytes))
      .collect::<Vec<_>>();
   sized.sort_unstable();
   sized.dedup();
   if sized != [source] {
      return Err(format!(
         "{img_new:#x} hands its string to {sized:x?} writing {bytes:#x} bytes, not only \
          {source:#x}"
      ));
   }
   Ok(source)
}

/// A call `img(&str)` hands its string to, and the frame slot it returns in.
struct Taker {
   callee:    usize,
   slot:      isize,
   /// Whether a later call takes the slot.
   passed_on: bool,
}

/// How far `func` writes through its return slot, past the slot's start.
fn slot_extent(ix: &Index<'_>, func: usize) -> Found<usize> {
   let slot = ix.isa.slot().ok_or("no return slot register")?;
   let mut end = 0;
   let mut before = false;
   flow::follow(ix.isa, &ix.func(func)?.steps(), slot, |step, holds| {
      let (base, offset, bytes) = match step.op {
         Op::Store {
            base, offset, size, ..
         } => (base, offset, isize::from(size)),
         Op::StorePair {
            base, offset, size, ..
         } => (base, offset, 2 * isize::from(size)),
         _ => return,
      };
      if holds(base) {
         before |= offset < 0;
         end = end.max(offset + bytes);
      }
   });
   if before {
      return Err(format!("{func:#x} writes before its return slot"));
   }
   usize::try_from(end)
      .ok()
      .filter(|&end| end > 0)
      .ok_or_else(|| format!("{func:#x} writes nothing through its return slot"))
}

/// What `folders` builds the grid's id with: the call taking [`FOLDER`],
/// whose result is the id the grid gets.
fn folder_id(ix: &Index<'_>, folders: usize, grid: usize) -> Found<usize> {
   let isa = ix.isa;
   let (Some(out), Some(ptr), Some(len)) = (isa.slot(), isa.slot_arg(0), isa.slot_arg(1)) else {
      return Err("no registers for an element id".to_owned());
   };
   let name = |at: usize| ix.image.read(at, FOLDER.len()) == Some(FOLDER);
   let steps = ix.func(folders)?.flat_steps();
   let mut built = Vec::new();
   let mut named = Vec::new();
   flow::walk(isa, &steps, |_, step, regs| {
      let Op::Call(callee) = step.op else {
         return;
      };
      let val = |reg: Reg| regs[usize::from(reg)];
      match (val(out), val(ptr), val(len)) {
         (Val::Stack(slot), Val::Addr(at), Val::Imm(n)) if n == FOLDER.len() as u64 && name(at) => {
            built.push((callee, slot));
         },
         (_, Val::Stack(id), _) if callee == grid => named.push(id),
         _ => {},
      }
   });
   let mut ctors = built
      .iter()
      .filter(|&&(_, slot)| named.contains(&slot))
      .map(|&(callee, _)| callee)
      .collect::<Vec<_>>();
   ctors.sort_unstable();
   ctors.dedup();
   one("the folder id the grid is named with", &ctors)
}

/// Where `ctor` writes an `ElementId`'s tag and integer through its slot: the
/// one constant byte, and the one word stored straight from a call's return,
/// the hash.
fn id_layout(ix: &Index<'_>, ctor: usize) -> Found<IdLayout> {
   let isa = ix.isa;
   let slot = isa.slot().ok_or("no return slot register")?;
   let ret = isa.ret();
   let steps = ix.func(ctor)?.flat_steps();
   let mut through = Vec::new();
   let mut index = 0;
   flow::follow(isa, &steps, slot, |step, holds| {
      if let Op::Store { base, .. } = step.op
         && holds(base)
      {
         through.push(index);
      }
      index += 1;
   });
   let mut tags = Vec::new();
   let mut keys = Vec::new();
   let mut returned = false;
   flow::walk(isa, &steps, |index, step, regs| {
      if let Op::Store {
         value,
         offset,
         size,
         ..
      } = step.op
         && through.contains(&index)
      {
         let known = match value {
            Value::Imm(value) => Some(value),
            Value::Reg(reg) => {
               match regs[usize::from(reg)] {
                  Val::Imm(value) => Some(value),
                  _ => None,
               }
            },
         };
         match (value, size, known) {
            (_, 1, Some(tag)) => tags.push((offset, tag)),
            (Value::Reg(reg), 8, None) if reg == ret && returned => keys.push(offset),
            _ => {},
         }
      }
      returned = flow::calls(step) || returned && step.writes & 1 << ret == 0;
   });
   let (tag_at, tag) = one(&format!("the ElementId tag {ctor:#x} writes"), &tags)?;
   let key_at = one(&format!("the ElementId hash {ctor:#x} writes"), &keys)?;
   Ok(IdLayout {
      tag_at: usize::try_from(tag_at)
         .map_err(|_| format!("{ctor:#x} writes a tag before its slot"))?,
      tag:    u8::try_from(tag).map_err(|_| format!("{ctor:#x} writes tag {tag:#x}"))?,
      key_at: usize::try_from(key_at)
         .map_err(|_| format!("{ctor:#x} writes a hash before its slot"))?,
   })
}

#[cfg(test)]
mod tests {
   use super::{
      Put,
      layer_layouts,
   };

   const SLOT: isize = -0x100;

   /// A layer at `SLOT` as the grid writes it: an image kind, four corners, an
   /// offset, then a 0x13 px square.
   fn layer() -> Vec<Put> {
      let put = |at: isize, size: u8, value: u64| {
         Put {
            at: SLOT + at,
            size,
            value: Some(value),
         }
      };
      let mut puts = vec![put(0x20, 2, 1)];
      puts.extend((0x22..0x2E).step_by(2).map(|at| put(at, 2, 0)));
      puts.push(put(0x2E, 4, 0x0013_0013));
      puts
   }

   #[test]
   fn a_field_holds_the_last_store_covering_exactly_it() {
      let mut puts = layer();
      puts.push(Put {
         at:    SLOT + 0x38,
         size:  8,
         value: None,
      });
      puts.push(Put {
         at:    SLOT + 0x2E,
         size:  4,
         value: Some(0x0030_0030),
      });
      let layouts = layer_layouts(&puts, SLOT);
      assert_eq!(layouts.len(), 1);
      assert_eq!((layouts[0].extent, layouts[0].icon), (0x2E, 0x30));
   }

   #[test]
   fn a_later_store_overlapping_a_field_rejects_the_layer() {
      let mut puts = layer();
      puts.push(Put {
         at:    SLOT + 0x30,
         size:  2,
         value: Some(0),
      });
      assert!(layer_layouts(&puts, SLOT).is_empty());
   }
}
