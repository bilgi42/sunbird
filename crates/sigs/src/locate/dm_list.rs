//! The DM list's channel order and the entries it draws, where DM sections
//! reorder the list and draw a header above a section's first entry.

use iced_x86::{
   Decoder,
   DecoderOptions,
   Mnemonic,
   OpKind,
   Register,
};

use phoenix_hook::image::Format;

use crate::{
   Found,
   index::{
      Index,
      Isa,
      Op,
      Reg,
      Step,
      flow,
   },
   locate::rail,
   only,
};

/// A DM entry's element id.
const ITEM: &[u8] = b"dm-item";
/// The element id of an entry above the DMs (Friends, Nitro, the header).
const TOP_ITEM: &[u8] = b"dm-top-item";
/// The list's element id, which the DM list's render names it with.
const LIST: &[u8] = b"dm-list-box";

/// What reorders the DM list and remeasures it.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct DmList {
   /// `fn(env, &App) -> &[ChannelId]`, the DM channels in list order. The list,
   /// its keyboard navigation and its jumps all read it.
   pub ids:       usize,
   /// `fn(out: &mut AnyElement, env, &Sidebar, index: usize, top, window, cx)
   /// -> out`, which draws entry `index`: the entries above the DMs first,
   /// then `ids` in order.
   pub item:      usize,
   /// `fn(out: &mut Div, env, &Sidebar, window, cx) -> out`, the list's
   /// render.
   pub render:    usize,
   /// `fn(&Field) -> Option<&State>`, the DM list's state.
   pub state:     usize,
   /// Where the sidebar keeps the field `state` reads.
   pub field:     isize,
   /// Where the state counts the entries above the DMs.
   pub top:       isize,
   /// Where the state keeps the list's `ListState`, a pointer to the box of an
   /// `Rc<RefCell<_>>`.
   pub list:      isize,
   /// Where that box keeps the `RefCell`'s borrow count.
   pub borrow:    isize,
   /// `ListState::remeasure(&self)`, shared with the server list.
   pub remeasure: usize,
}

/// The DM list's order and entries, on x86-64 Linux only: arm64 builds fold
/// the entry into the list's render, Win64 returns `ids`' slice in registers
/// no `extern` ABI names, and no macOS Intel build was read.
///
/// The entry draws a DM with a helper `fn(env, &Sidebar, index, &App) ->
/// Option<ChannelId>` that reads the state's count of entries above the DMs
/// and indexes `ids`, so `ids` is the call both the entry and that helper make
/// with the entry's `env`. The render clones the `ListState`'s `Rc` from the
/// state the entry also reads, through a getter that panics without one.
pub fn dm_list(ix: &Index<'_>) -> Found<DmList> {
   if !supported(ix) {
      return Err("unsupported desktop target".to_owned());
   }
   let item = rail::loader(ix, TOP_ITEM)?;
   let drawn = rail::loader(ix, ITEM)?;
   if drawn != item {
      return Err(format!(
         "DM entries are drawn by {drawn:#x} and top entries by {item:#x}"
      ));
   }
   let render = rail::loader(ix, LIST)?;
   let env = ix.isa.slot_arg(0).ok_or("no register for env")?;
   let first = ix.isa.arg(0).ok_or("no register for the first argument")?;
   let mut with_env = Vec::new();
   flow::follow(ix.isa, &ix.func(item)?.steps(), env, |step, holds| {
      if let Op::Call(target) = step.op
         && holds(first)
      {
         with_env.push(target);
      }
   });
   with_env.sort_unstable();
   with_env.dedup();
   let pairs = with_env
      .iter()
      .flat_map(|&helper| {
         let calls = ix.func(helper).map_or_else(|_| Vec::new(), |func| func.calls());
         with_env
            .iter()
            .filter(move |&&ids| ids != helper && calls.contains(&ids))
            .map(move |&ids| (ids, helper))
      })
      .collect::<Vec<_>>();
   let (ids, helper) = only(pairs, "the DM ids and their index helper")?;
   let (state, field, top) = helper_state(ix, helper, ids)?;
   let list = only(rc_fields(ix, render), "the DM list field")?;
   let rail = rail::list(ix)?;
   for func in [ids, item, render] {
      crate::locate::entry_moved(ix.image, func)?;
   }
   Ok(DmList {
      ids,
      item,
      render,
      state,
      field,
      top,
      list,
      borrow: rail.borrow,
      remeasure: rail.remeasure,
   })
}

/// Whether `ix` is a build [`dm_list`] reads.
#[must_use]
pub fn supported(ix: &Index<'_>) -> bool {
   ix.isa == (Isa::X86_64 { win64: false }) && ix.image.format == Format::Elf
}

/// The state getter the helper calls with `&sidebar.field`, the field, and
/// the first word it reads from the state before calling `ids`: the count of
/// entries above the DMs, which it subtracts from the index.
fn helper_state(ix: &Index<'_>, helper: usize, ids: usize) -> Found<(usize, isize, isize)> {
   let sidebar = ix.isa.arg(1).ok_or("no register for the sidebar")?;
   let first = ix.isa.arg(0).ok_or("no register for the first argument")?;
   let ret = ix.isa.ret();
   let steps = ix.func(helper)?.steps();
   let mut field = None;
   let mut getter = None;
   let mut top = None;
   flow::follow(ix.isa, &steps, sidebar, |step, holds| {
      match step.op {
         Op::Offset { reg, base, offset } if reg == first && holds(base) && getter.is_none() => {
            field = Some(offset);
         },
         Op::Call(target) if target == ids => {},
         Op::Call(target) if getter.is_none() && field.is_some() => getter = Some(target),
         Op::Load {
            base,
            offset,
            size: 8,
            ..
         } if base == ret && getter.is_some() && top.is_none() => top = Some(offset),
         _ => {},
      }
   });
   match (getter, field, top) {
      (Some(getter), Some(field), Some(top)) => Ok((getter, field, top)),
      _ => {
         Err(format!(
            "the DM index helper {helper:#x} reads no state (getter {getter:x?}, field \
             {field:x?}, count {top:x?})"
         ))
      },
   }
}

/// The fields the render loads from a call's return and then increments the
/// word they point to, an `Rc`'s strong count.
fn rc_fields(ix: &Index<'_>, render: usize) -> Vec<isize> {
   let ret = ix.isa.ret();
   let steps = ix.func(render).map_or_else(|_| Vec::new(), |func| func.steps());
   steps
      .windows(3)
      .filter_map(|run| {
         let Op::Load {
            reg,
            base,
            offset,
            size: 8,
         } = run[1].op
         else {
            return None;
         };
         (flow::calls(&run[0]) && base == ret && increments(ix, &run[2], reg)).then_some(offset)
      })
      .collect()
}

/// Whether `step` is `inc qword [reg]`.
fn increments(ix: &Index<'_>, step: &Step, reg: Reg) -> bool {
   let Some(code) = ix.image.read(step.at, usize::from(step.len)) else {
      return false;
   };
   let insn = Decoder::with_ip(64, code, step.at as u64, DecoderOptions::NONE).decode();
   let base = insn.memory_base().full_register();
   insn.mnemonic() == Mnemonic::Inc
      && insn.op0_kind() == OpKind::Memory
      && insn.memory_index() == Register::None
      && insn.memory_displacement64() == 0
      && base.is_gpr64()
      && Reg::try_from(base.number()).ok() == Some(reg)
}
