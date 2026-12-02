//! What draws a collapsed server folder's grid of server icons, and what a
//! hook needs to draw one picture there instead.
//!
//! The grid is a `mana_gpui` `BlobMask`: the folder's color and shape, its
//! unread badge, and a layer per server icon, pushed through
//! `BlobMask::layer`. A layer is an `ImageSource`, then `u16`s: its kind, four
//! corner radii, its offset and its size.

use iced_x86::{
   Decoder,
   DecoderOptions,
   InstructionInfoFactory,
   Mnemonic,
   OpAccess,
   Register,
};
use phoenix_hook::arm64::Insn;

use crate::{
   Found,
   index::{
      Index,
      Isa,
      Native,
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
/// How many calls deep the folder id's slot is followed: arm64 builds hand it
/// to an outlined stub, which hands it to the hasher's last step.
const CALL_DEPTH: usize = 2;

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
   /// How far [`Self::folder_id`] writes through its slot, past its start.
   pub id_bytes:  usize,
   /// Read off [`Self::folder_id`] on x86-64 only. arm64 builds set the tag
   /// in an outlined stub that also calls the hasher, which this decode cannot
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
/// Room for an `ElementId`, which [`FolderGrid::fields`] checks the folder id
/// writes within.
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
      if self.id_bytes > ID_BYTES {
         return Err(format!(
            "the folder id writes {:#x} bytes, past {ID_BYTES:#x}",
            self.id_bytes
         ));
      }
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
/// The grid is the loader of [`MEDIA_BADGE`] called from exactly
/// [`GRID_SITES`] places, all in the one loader of [`rail::FOLDER`] (the
/// server list's entry, or from build 2383 its callee). Its one call taking a
/// layer built in its frame, a kind and six `u16`s then a square size, is the
/// push.
pub fn folder_grid(ix: &Index<'_>, img_new: usize) -> Found<FolderGrid> {
   let folders = rail::loader(ix, rail::FOLDER)?;
   let in_folders = |site: &usize| ix.function(*site).is_some_and(|func| func.start == folders);
   let mut grids = ix
      .text(MEDIA_BADGE)
      .into_iter()
      .flat_map(|at| ix.loads_of(at..at + 1))
      .filter_map(|(site, _)| ix.function(site).map(|func| func.start))
      .collect::<Vec<_>>();
   grids.sort_unstable();
   grids.dedup();
   grids.retain(|&grid| {
      ix.func(grid).is_ok_and(|func| {
         let sites = func.flat_call_sites();
         sites.len() == GRID_SITES && sites.iter().all(in_folders)
      })
   });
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
   let slot = ix.isa.slot().ok_or("no return slot register")?;
   let id_bytes = usize::try_from(reach(ix, folder_id, slot, CALL_DEPTH)?)
      .ok()
      .filter(|&end| end > 0)
      .ok_or_else(|| format!("{folder_id:#x} writes no ElementId"))?;
   Ok(FolderGrid {
      grid,
      args: crate::locate::stack_arity(ix, &ix.func(grid)?),
      layer,
      mask_size,
      layout,
      source,
      folder_id,
      id_bytes,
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
   let mut failed = None;
   flow::follow(isa, &steps, layer, |step, holds| {
      for access in accesses(ix, step, false) {
         match access {
            // The hook's layer has nothing before it.
            Access::At { base, offset, .. } if holds(base) && offset < 0 => {
               failed.get_or_insert_with(|| format!("{:#x} reads a layer at {offset}", step.at));
            },
            Access::At { base, offset, size } if holds(base) => read = read.max(offset + size),
            Access::Unplaced(base) if holds(base) => {
               failed.get_or_insert_with(|| format!("{:#x} reads a layer unplaced", step.at));
            },
            _ => {},
         }
      }
   });
   if let Some(failed) = failed {
      return Err(format!("{push:#x}: {failed}"));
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
/// one call taking it that writes `bytes`, a source, through its slot. x86-64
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
   let mut indirect = 0;
   flow::walk(isa, &steps, |index, step, regs| {
      if !flow::calls(step) {
         return;
      }
      let val = |reg: Reg| regs[usize::from(reg)];
      for reg in (0..).map_while(|n| isa.arg(n)).chain([out]) {
         if let Val::Stack(at) = val(reg) {
            for taker in candidates.iter_mut().filter(|taker| taker.slot == Some(at)) {
               taker.passed_on = true;
            }
         }
      }
      if !strings.contains(&index) {
         return;
      }
      let Op::Call(callee) = step.op else {
         indirect += 1;
         return;
      };
      candidates.push(Taker {
         callee,
         slot: match val(out) {
            Val::Stack(slot) => Some(slot),
            _ => None,
         },
         passed_on: false,
      });
   });
   if indirect != 0 {
      return Err(format!(
         "{img_new:#x} hands its string to {indirect} calls through a register"
      ));
   }
   let kept = candidates
      .iter()
      .filter(|taker| taker.slot.is_some() && !taker.passed_on)
      .map(|taker| taker.callee)
      .collect::<Vec<_>>();
   let kept = one(
      &format!(
         "the source {img_new:#x} builds, of {} calls taking its string",
         candidates.len()
      ),
      &kept,
   )?;
   let mut sized = Vec::new();
   for taker in &candidates {
      if usize::try_from(through(ix, taker.callee, out)?.end) == Ok(bytes) {
         sized.push(taker.callee);
      }
   }
   sized.sort_unstable();
   sized.dedup();
   if sized != [kept] {
      return Err(format!(
         "{img_new:#x} hands its string to {sized:#x?} writing a {bytes:#x} byte source, not \
          {kept:#x}"
      ));
   }
   Ok(kept)
}

/// A call `img(&str)` hands its string to, and the frame slot it returns in.
struct Taker {
   callee:    usize,
   slot:      Option<isize>,
   /// Whether a later call takes the slot.
   passed_on: bool,
}

/// The end of what `func` writes through the pointer `entry` holds, past it,
/// with the callees it reaches, `depth` calls deep.
fn reach(ix: &Index<'_>, func: usize, entry: Reg, depth: usize) -> Found<isize> {
   let through = through(ix, func, entry)?;
   let mut end = through.end;
   for (callee, reg) in through.callees {
      if depth == 0 {
         return Err(format!(
            "{func:#x} hands the pointer to {callee:#x}, past the walk"
         ));
      }
      end = end.max(reach(ix, callee, reg, depth - 1)?);
   }
   Ok(end)
}

/// What `func`'s own steps write through the pointer `entry` holds.
struct Through {
   /// The end of the writes, past the pointer.
   end:     isize,
   /// The direct callees the pointer reaches, each with the register it is in.
   callees: Vec<(usize, Reg)>,
}

/// What `func` writes through `entry`'s pointer and whom it hands it to. On
/// x86-64 a callee sees argument registers. On arm64 a direct callee sees
/// every register, since an outlined stub runs on its caller's, and one
/// through a register sees the arguments: the outliner calls stubs only
/// directly. It fails on a write it cannot place, on the pointer passed
/// through a register, and on the pointer moved.
fn through(ix: &Index<'_>, func: usize, entry: Reg) -> Found<Through> {
   let isa = ix.isa;
   let body = ix.func(func)?;
   let steps = reachable(&body.flat_steps(), body.start..body.end);
   let mut branched = Vec::new();
   flow::walk(isa, &steps, |_, step, regs| {
      if let Native::Arm64(Insn::Br { rn }) = step.native
         && let Val::Addr(target) = regs[usize::from(rn)]
      {
         branched.push((step.at, target));
      }
   });
   let argument = |reg: Reg| {
      (0..)
         .map_while(|n| isa.arg(n))
         .chain(isa.slot())
         .any(|arg| arg == reg)
   };
   let mut through = Through {
      end:     0,
      callees: Vec::new(),
   };
   let mut failed = None;
   flow::follow(isa, &steps, entry, |step, holds| {
      for access in accesses(ix, step, true) {
         match access {
            Access::At { base, offset, size } if holds(base) => {
               if offset < 0 {
                  failed.get_or_insert_with(|| format!("{:#x} writes before it", step.at));
               }
               through.end = through.end.max(offset + size);
            },
            Access::Unplaced(base) if holds(base) => {
               failed.get_or_insert_with(|| format!("{:#x} writes through it unplaced", step.at));
            },
            _ => {},
         }
      }
      let moved = match step.op {
         Op::Offset { base, .. } => holds(base),
         _ => step.writeback.is_some_and(|(reg, _)| holds(reg)),
      };
      if moved {
         failed.get_or_insert_with(|| format!("{:#x} moves it", step.at));
      }
      let direct = match step.op {
         Op::Call(target) => Some(target),
         Op::Jump(target) if !(body.start..body.end).contains(&target) => Some(target),
         _ if flow::calls(step) || jumps_away(step) => {
            branched
               .iter()
               .find(|&&(at, _)| at == step.at)
               .map(|&(_, target)| target)
         },
         _ => return,
      };
      for reg in (0..31).filter(|&reg| holds(reg)) {
         match direct {
            Some(callee) if isa == Isa::Aarch64 || argument(reg) => {
               through.callees.push((callee, reg));
            },
            None if argument(reg) => {
               failed.get_or_insert_with(|| format!("{:#x} passes it through a register", step.at));
            },
            _ => {},
         }
      }
   });
   failed.map_or(Ok(through), |failed| Err(format!("{func:#x}: {failed}")))
}

/// The steps control reaches from the first by falling through, branching or
/// jumping, which leaves out landing pads: they run only while a panic
/// unwinds, and one unwinding into the hook ends Discord. All of them when a
/// jump through a register leaves the rest unknown.
fn reachable(steps: &[Step], body: std::ops::Range<usize>) -> Vec<Step> {
   let mut seen = vec![false; steps.len()];
   let mut next = vec![0];
   while let Some(index) = next.pop() {
      let Some(step) = steps.get(index).filter(|_| !seen[index]) else {
         continue;
      };
      seen[index] = true;
      if jumps_away(step) {
         return steps.to_vec();
      }
      let target = match step.op {
         Op::Branch(target) => Some(target),
         Op::Jump(target) if body.contains(&target) => Some(target),
         _ => None,
      };
      if let Some(target) = target {
         next.extend(steps.iter().position(|step| step.at == target));
      }
      if !matches!(step.op, Op::Ret | Op::Jump(_)) {
         next.push(index + 1);
      }
   }
   steps
      .iter()
      .zip(seen)
      .filter_map(|(step, seen)| seen.then_some(*step))
      .collect()
}

/// Memory a step loads or stores through a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
   /// `size` bytes from `base + offset`.
   At {
      base:   Reg,
      offset: isize,
      size:   isize,
   },
   /// An access through the register the walk cannot place: through an index
   /// register, repeated, or in a form left undecoded.
   Unplaced(Reg),
}

/// The stores, or else the loads, `step` makes through registers, the vector
/// ones [`Op`] leaves as [`Op::Other`] included.
fn accesses(ix: &Index<'_>, step: &Step, store: bool) -> Vec<Access> {
   let at = |base, offset, size| vec![Access::At { base, offset, size }];
   match (step.native, step.op) {
      (Native::X86(_), _) => x86_accesses(ix, step, store),
      (
         Native::Arm64(_),
         Op::Store {
            base, offset, size, ..
         },
      ) if store => at(base, offset, isize::from(size)),
      (
         Native::Arm64(_),
         Op::Load {
            base, offset, size, ..
         },
      ) if !store => at(base, offset, isize::from(size)),
      (
         Native::Arm64(_),
         Op::StorePair {
            base, offset, size, ..
         },
      ) if store => at(base, offset, 2 * isize::from(size)),
      (
         Native::Arm64(_),
         Op::LoadPair {
            base, offset, size, ..
         },
      ) if !store => at(base, offset, 2 * isize::from(size)),
      (Native::Arm64(_), Op::Atomic { base, .. }) => vec![Access::Unplaced(base)],
      (Native::Arm64(Insn::Other(word)), Op::Other) => {
         arm64_access(word, store).into_iter().collect()
      },
      _ => Vec::new(),
   }
}

/// Every memory operand `step` stores to, or loads from, by its own decoding,
/// since a step keeps only the mnemonic of an SSE move.
fn x86_accesses(ix: &Index<'_>, step: &Step, store: bool) -> Vec<Access> {
   let Some(code) = ix.image.read(step.at, usize::from(step.len)) else {
      // Bytes it cannot read again might touch any register.
      return (0..16).map(Access::Unplaced).collect();
   };
   let insn = Decoder::with_ip(64, code, step.at as u64, DecoderOptions::NONE).decode();
   let repeated = insn.has_rep_prefix() || insn.has_repne_prefix();
   let gpr = |register: Register| {
      let full = register.full_register();
      full
         .is_gpr64()
         .then(|| Reg::try_from(full.number()).ok())
         .flatten()
   };
   InstructionInfoFactory::new()
      .info(&insn)
      .used_memory()
      .iter()
      .filter(|used| {
         match used.access() {
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => true,
            OpAccess::Write | OpAccess::CondWrite => store,
            OpAccess::Read | OpAccess::CondRead => !store,
            _ => false,
         }
      })
      .flat_map(|used| {
         let base = gpr(used.base());
         let index = gpr(used.index());
         let placed = base
            .filter(|_| index.is_none() && !repeated)
            .and_then(|base| {
               Some(Access::At {
                  base,
                  offset: isize::try_from(used.displacement().cast_signed()).ok()?,
                  size: used.memory_size().size().cast_signed(),
               })
            });
         placed.map_or_else(
            || {
               base
                  .into_iter()
                  .chain(index)
                  .map(Access::Unplaced)
                  .collect()
            },
            |access| vec![access],
         )
      })
      .collect()
}

/// An arm64 store, or else load, [`Op`] leaves undecoded: a vector
/// register's `str`, `stur` or `stp` (or `ldr`, `ldur`, `ldp`), placed, and
/// any other form, unplaced.
fn arm64_access(word: u32, store: bool) -> Option<Access> {
   let base = ((word >> 5) & 0x1F) as Reg;
   let signed =
      |value: u32, bits: u32| ((value << (32 - bits)).cast_signed() >> (32 - bits)) as isize;
   let at = |offset: isize, size: isize| Access::At { base, offset, size };
   // Bit 22 is a load's for every form but a general register's single one,
   // which stores only with `opc` 00.
   let loads = word & 1 << 22 != 0;
   // A vector register's size: `size` 00 with `opc` 1x is a `q` register.
   let vector = if word & 0x80_0000 != 0 {
      16
   } else {
      1 << (word >> 30)
   };
   // `str` (vector), unsigned offset: size 111 1 01 opc imm12 Rn Rt.
   if word & 0x3F00_0000 == 0x3D00_0000 && loads != store {
      return Some(at(
         ((word >> 10) & 0xFFF).cast_signed() as isize * vector,
         vector,
      ));
   }
   // `stur` and indexed `str` (vector): size 111 1 00 opc 0 imm9 mode Rn Rt,
   // mode 0 unscaled, 1 post, 3 pre.
   if word & 0x3F20_0000 == 0x3C00_0000 && (word >> 10) & 3 != 2 && loads != store {
      let offset = if (word >> 10) & 3 == 1 {
         0
      } else {
         signed((word >> 12) & 0x1FF, 9)
      };
      return Some(at(offset, vector));
   }
   // `stp`/`stnp` (vector): opc 101 1 mode L imm7 Rt2 Rn Rt, mode 1 post.
   if word & 0x3E00_0000 == 0x2C00_0000 && word >> 30 != 3 && loads != store {
      let size = 4 << (word >> 30);
      let offset = if (word >> 23) & 3 == 1 {
         0
      } else {
         signed((word >> 15) & 0x7F, 7) * size
      };
      return Some(at(offset, 2 * size));
   }
   let class = word & 0x0A00_0000 == 0x0800_0000;
   let literal = word & 0x3B00_0000 == 0x1800_0000;
   let stores = if word & 0x3C00_0000 == 0x3800_0000 {
      word & 0xC0_0000 == 0
   } else {
      !loads
   };
   (class && !literal && stores == store).then_some(Access::Unplaced(base))
}

/// An indirect jump, through a register or a table.
const fn jumps_away(step: &Step) -> bool {
   match step.native {
      Native::X86(Mnemonic::Jmp) => matches!(step.op, Op::Other),
      Native::Arm64(Insn::Br { .. }) => true,
      _ => false,
   }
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
      Access,
      Put,
      arm64_access,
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
   fn vector_accesses_are_placed_and_other_undecoded_ones_are_not() {
      let at = |base, offset, size| Some(Access::At { base, offset, size });
      for (word, insn, store) in [
         (0x3D80_0660, "str q0, [x19, #0x10]", at(19, 0x10, 16)),
         (0xAD01_0500, "stp q0, q1, [x8, #0x20]", at(8, 0x20, 32)),
         (0xFC1F_8262, "stur d2, [x19, #-8]", at(19, -8, 8)),
         (0xAC81_0500, "stp q0, q1, [x8], #0x20", at(8, 0, 32)),
         (0xF821_6A60, "str x0, [x19, x1]", Some(Access::Unplaced(19))),
         (0x3DC0_0660, "ldr q0, [x19, #0x10]", None),
         (0xB980_0660, "ldrsw x0, [x19, #4]", None),
      ] {
         assert_eq!(arm64_access(word, true), store, "{insn}");
      }
      assert_eq!(arm64_access(0x3DC0_0660, false), at(19, 0x10, 16));
      assert_eq!(arm64_access(0x3D80_0660, false), None);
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
