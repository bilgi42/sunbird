//! The channel list's voice join. A voice or stage row joins its channel from
//! its `ListItem`'s `on_click`, which runs on the release and is not told how
//! many clicks it ends. The left mouse-down listener the row adds to those
//! rows alone sees the press with its click count first.

use std::ops::Range;

use crate::{
   Found,
   index::{
      Index,
      Isa,
      Op,
      op,
      Reg,
      Step,
      Value,
      flow::{
         self,
         Val,
      },
   },
   locate::{
      Frame,
      channel::{
         self,
         ChannelRow,
      },
      framed_steps,
      one_decoded,
      stack_arity,
   },
};

/// `MouseButton::Left`, past the two `Navigate` niches.
const LEFT: u64 = 2;
/// `MouseDownEvent`'s button byte. `click_count` sits before it at 0x8, so a
/// move here may have moved that too.
const EVENT_BUTTON: isize = 0x10;
/// The listener's captures: the channel id, then its button byte.
const LISTENER_SIZE: usize = 0x10;
const LISTENER_ALIGN: usize = 8;
const CAPTURED_BUTTON: isize = 8;
/// `{drop, size, align, call_once, call_mut, call}`.
pub const CALL_MUT: usize = 0x20;
pub const CALL: usize = 0x28;
/// The listener's `call(data, event, phase, hitbox, window, app)`.
pub const PRESS_ARGS: usize = 6;
/// Steps of the helpers that box a closure, and of the listener's `call`.
const HELPER_STEPS: usize = 64;
const CALL_STEPS: usize = 64;
/// Steps from the hitbox's move to the hover test's call.
const HOVER_REACH: usize = 3;
/// Instructions of a `call` that only reorders its arguments.
const SHIM_STEPS: usize = 8;
/// The largest closure size taken for one.
const MAX_CLOSURE: usize = 0x400;
const RBP: Reg = 5;

/// What the `voice-double-click` tweak swaps.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct VoiceClick {
   /// The left mouse-down listener.
   pub press:   Closure,
   /// The `on_click`, whose `call` takes `(data, event, window, app)`.
   pub click:   Closure,
   /// Where the `on_click` closure keeps the row's channel id.
   pub channel: usize,
}

/// A closure the row hands a helper to box.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct Closure {
   /// The row's call to the helper.
   pub site:   usize,
   /// The closure's vtable, which only the helper loads and whose `call_mut`
   /// and `call` slots hold `call`.
   pub vtable: usize,
   pub call:   usize,
}

/// Locates [`VoiceClick`] in the channel row.
///
/// The listener is the one the row's single call passing `MouseButton::Left`
/// pushes. The `on_click` is the one closure the row boxes from a frame
/// struct it stored the channel id into, at the offset of that store.
pub fn voice_click(ix: &Index<'_>) -> Found<VoiceClick> {
   let row = channel::channel_row(ix)?;
   let steps = framed_steps(&ix.func(row.func)?);
   let walked = walk_row(ix, &row, &steps)?;
   let press = one_decoded("voice row listener", walked.buttons, |(site, helper)| {
      let vtable = pushed_vtable(ix, helper)?;
      let call = listener(ix, vtable)?;
      // arm64 passes all six in registers, and an opening `stp` that moves
      // `sp` reads there as stack arguments.
      if let Isa::X86_64 { .. } = ix.isa
         && let Some(args) = stack_arity(ix, &ix.func(call)?)
         && args > PRESS_ARGS
      {
         return Err(format!("{call:#x} reads {args} arguments"));
      }
      Ok(Closure { site, vtable, call })
   })?;
   let (click, channel) = one_decoded("voice row on_click", walked.boxes, |boxed| {
      let (s0, s1) = (boxed.0, boxed.1);
      let r = on_click(ix, &walked.stores, walked.channel, boxed);
      if std::env::var_os("VDBG").is_some() { eprintln!("DBG {:#x} {:#x} {:?}", s0, s1, r.as_ref().err()); }
      r
   })?;
   Ok(VoiceClick {
      press,
      click,
      channel,
   })
}

/// What one walk of the row gathers.
struct Walked {
   /// Calls passing `MouseButton::Left`: `(site, helper)`.
   buttons: Vec<(usize, usize)>,
   /// Calls after the label's handing on a frame struct as their second
   /// argument: `(site, helper, struct slot, stores since the call before)`.
   boxes:   Vec<(usize, usize, isize, Range<usize>)>,
   /// 8-byte stores into the frame: `(slot, value)`.
   stores:  Vec<(isize, Val)>,
   /// What a load of the channel id's slot holds.
   channel: Val,
}

fn walk_row(ix: &Index<'_>, row: &ChannelRow, steps: &[Step]) -> Found<Walked> {
   let frame = match row.frame {
      Frame::Stack => ix.isa.sp(),
      Frame::Reg(iced_x86::Register::RBP) => RBP,
      Frame::Reg(other) => return Err(format!("the row's frame is in {other:?}")),
   };
   let channel_at =
      isize::try_from(row.channel).map_err(|_| "the channel slot is out of range")?;
   let [Some(button), Some(captures)] = [ix.isa.arg(1), ix.isa.slot_arg(1)] else {
      return Err("no argument registers".to_owned());
   };
   // Where the stores since the last call start.
   let mut called = 0;
   let mut walked = Walked {
      buttons: Vec::new(),
      boxes:   Vec::new(),
      stores:  Vec::new(),
      channel: Val::Unknown,
   };
   flow::walk(ix.isa, steps, |_, step, regs| {
      let reg = |reg: Reg| regs[usize::from(reg)];
      let slot = |base: Reg, offset: isize| {
         match reg(base) {
            Val::Stack(at) => Some(at + offset),
            _ => None,
         }
      };
      match step.op {
         Op::Call(_) if step.at == row.site => {
            if let Some(at) = slot(frame, channel_at) {
               walked.channel = Val::Spilled { slot: at, bias: 0 };
            }
         },
         Op::Call(helper) => {
            if reg(button) == Val::Imm(LEFT) {
               walked.buttons.push((step.at, helper));
            }
            if walked.channel != Val::Unknown
               && let Val::Stack(at) = reg(captures)
            {
               walked.boxes.push((step.at, helper, at, called..walked.stores.len()));
            }
         },
         Op::Store {
            value: Value::Reg(value),
            base,
            offset,
            size: 8,
         } => walked.stores.extend(slot(base, offset).map(|at| (at, reg(value)))),
         Op::StorePair {
            values: [first, second],
            base,
            offset,
            size: 8,
         } => {
            if let Some(at) = slot(base, offset) {
               walked.stores.extend([(at, reg(first)), (at + 8, reg(second))]);
            }
         },
         _ => {},
      }
      if flow::calls(step) {
         called = walked.stores.len();
      }
   });
   if std::env::var_os("VDBG").is_some() { eprintln!("DBG channel {:?} boxes {}", walked.channel, walked.boxes.len()); }
   if walked.channel == Val::Unknown {
      return Err(format!("the frame at the label call {:#x} is not placed", row.site));
   }
   Ok(walked)
}

/// The `on_click` the row's call `boxed` boxes, and where its closure keeps
/// the channel id: the one 8-byte store of it into the struct since the call
/// before, as the slots hold other values until then.
fn on_click(
   ix: &Index<'_>,
   stores: &[(isize, Val)],
   channel: Val,
   (site, helper, captures, since): (usize, usize, isize, Range<usize>),
) -> Found<(Closure, usize)> {
   let callers = ix.call_sites(helper);
   if callers != [site] {
      return Err(format!("{helper:#x} has {} callers", callers.len()));
   }
   let vtable = boxed_vtable(ix, helper)?;
   let (size, call) =
      closure_slots(ix, vtable).ok_or_else(|| format!("{vtable:#x} is no closure vtable"))?;
   let fits = captures..captures.saturating_add_unsigned(size) - 7;
   let offsets = stores[since]
      .iter()
      .filter(|&&(at, value)| value == channel && fits.contains(&at))
      .map(|&(at, _)| at - captures)
      .collect::<Vec<_>>();
   let [offset] = offsets[..] else {
      return Err(format!("{site:#x} stores the channel id {} times", offsets.len()));
   };
   if let Isa::X86_64 { .. } = ix.isa
      && let Some(args) = stack_arity(ix, &ix.func(body(ix, call))?)
   {
      return Err(format!("{call:#x} reads {args} arguments"));
   }
   let offset = usize::try_from(offset).map_err(|_| "the channel id sits below the struct")?;
   Ok((Closure { site, vtable, call }, offset))
}

/// Where `call` jumps when it only reorders its arguments for the closure's
/// body, which Windows builds give no unwind entry, or else `call` itself.
fn body(ix: &Index<'_>, call: usize) -> usize {
   let steps = op::decode_head(ix.image, ix.isa, call, call + SHIM_STEPS * 4, SHIM_STEPS);
   let moves = steps
      .iter()
      .take_while(|step| matches!(step.op, Op::Move { .. }))
      .count();
   match steps.get(moves).map(|step| step.op) {
      Some(Op::Jump(target)) => target,
      _ => call,
   }
}

/// The one closure vtable `helper` loads, which no other function loads but
/// unwind funclets.
fn boxed_vtable(ix: &Index<'_>, helper: usize) -> Found<usize> {
   let steps = ix.func(helper)?.flat_steps();
   if steps.len() > HELPER_STEPS {
      return Err(format!("{helper:#x} is no closure box"));
   }
   let mut vtables = steps
      .iter()
      .filter_map(|step| {
         match step.op {
            Op::Addr { target, .. } if closure_slots(ix, target).is_some() => Some(target),
            _ => None,
         }
      })
      .collect::<Vec<_>>();
   // A landing pad loads it again to store the box when dropping the old
   // value unwinds.
   vtables.dedup();
   let [vtable] = vtables[..] else {
      return Err(format!("{helper:#x} loads {} closure vtables", vtables.len()));
   };
   // Windows builds keep that landing pad in a funclet, which no code calls.
   let loaders = ix.flat_loaders(vtable..vtable + 1);
   if let Some(other) = loaders
      .iter()
      .find(|func| func.start != helper && !ix.call_sites(func.start).is_empty())
   {
      return Err(format!("{vtable:#x} is loaded by {:#x}", other.start));
   }
   Ok(vtable)
}

/// A closure vtable's size and `call`, when its `call_mut` holds that too.
fn closure_slots(ix: &Index<'_>, vtable: usize) -> Option<(usize, usize)> {
   let read = |offset: usize| ix.image.read_usize(vtable + offset);
   let (drop, size, align) = (read(0)?, read(8)?, read(0x10)?);
   let (call_once, call_mut, call) = (read(0x18)?, read(CALL_MUT)?, read(CALL)?);
   ((drop == 0 || ix.image.is_code(drop))
      && (8..=MAX_CLOSURE).contains(&size)
      && align.is_power_of_two()
      && align <= 16
      && ix.image.is_code(call_once)
      && call_mut == call
      && ix.image.is_code(call))
   .then_some((size, call))
}

/// The vtable `helper` passes the push with the boxed listener, which no
/// other function loads.
fn pushed_vtable(ix: &Index<'_>, helper: usize) -> Found<usize> {
   let vtable_reg = ix.isa.arg(2).ok_or("no argument registers")?;
   let steps = ix.func(helper)?.flat_steps();
   if steps.len() > HELPER_STEPS {
      return Err(format!("{helper:#x} is no listener push"));
   }
   let vtable = steps
      .iter()
      .rev()
      .find_map(|step| {
         match step.op {
            Op::Addr { reg, target } if reg == vtable_reg => Some(target),
            _ => None,
         }
      })
      .ok_or_else(|| format!("{helper:#x} passes no vtable"))?;
   let loader = ix.loaders(vtable..vtable + 1).one("voice listener vtable load")?;
   if loader.start != helper {
      return Err(format!("{vtable:#x} is loaded by {:#x}", loader.start));
   }
   Ok(vtable)
}

/// The listener's `call`, checked to compare the event's button with its
/// own, test the hitbox, and hand its captured channel on.
fn listener(ix: &Index<'_>, vtable: usize) -> Found<usize> {
   let (size, call) =
      closure_slots(ix, vtable).ok_or_else(|| format!("{vtable:#x} is no closure vtable"))?;
   if size != LISTENER_SIZE || ix.image.read_usize(vtable + 0x10) != Some(LISTENER_ALIGN) {
      return Err(format!("{vtable:#x} is not the listener closure's vtable"));
   }
   let isa = ix.isa;
   let regs = [0, 1, 3].map(|index| isa.arg(index));
   let [Some(data), Some(event), Some(hitbox)] = regs else {
      return Err("no argument registers".to_owned());
   };
   let func = ix.func(call)?;
   let steps = func.flat_steps();
   if steps.len() > CALL_STEPS {
      return Err(format!("{call:#x} is no listener closure"));
   }
   let event_button = steps
      .iter()
      .find_map(|step| {
         match step.op {
            Op::Load {
               base, offset, size: 1, ..
            } if base == event => Some(offset),
            _ => None,
         }
      })
      .ok_or_else(|| format!("{call:#x} reads no button"))?;
   if event_button != EVENT_BUTTON {
      return Err(format!("{call:#x} reads the button at {event_button:#x}"));
   }
   let hover = steps
      .iter()
      .position(|step| step.op == Op::Move { dst: data, src: hitbox })
      .and_then(|moved| {
         steps
            .iter()
            .skip(moved + 1)
            .take(HOVER_REACH)
            .position(|step| matches!(step.op, Op::Call(_)))
            .map(|call| moved + 1 + call)
      })
      .ok_or_else(|| format!("{call:#x} tests no hitbox"))?;
   let (mut captured_button, mut channel) = (false, None);
   flow::follow(isa, &steps, data, |step, holds| {
      match step.op {
         Op::Load {
            base,
            offset: CAPTURED_BUTTON,
            size: 1,
            ..
         } if holds(base) => captured_button = true,
         Op::Load {
            reg,
            base,
            offset: 0,
            size: 8,
         } if reg == data && holds(base) => channel = Some(step.at),
         _ => {},
      }
   });
   let channel = channel.ok_or_else(|| format!("{call:#x} hands on no channel"))?;
   let hands_on = steps
      .iter()
      .skip_while(|step| step.at != channel)
      .any(|step| {
         match step.op {
            Op::Call(_) => true,
            Op::Jump(target) => !(func.start..func.end).contains(&target),
            _ => false,
         }
      });
   if !captured_button || !hands_on || steps[hover].at > channel {
      return Err(format!("{call:#x} is not the voice row's listener"));
   }
   Ok(call)
}
